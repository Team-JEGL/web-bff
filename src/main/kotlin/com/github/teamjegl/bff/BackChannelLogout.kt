package com.github.teamjegl.bff

import com.nimbusds.jose.RemoteKeySourceException
import com.nimbusds.jwt.SignedJWT
import org.slf4j.LoggerFactory
import org.springframework.dao.DataAccessException
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.data.redis.core.script.DefaultRedisScript
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.http.ResponseEntity
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.core.oidc.user.OidcUser
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtException
import org.springframework.security.oauth2.jwt.JwtIssuerValidator
import org.springframework.security.oauth2.jwt.JwtTypeValidator
import org.springframework.security.oauth2.jwt.JwtValidators
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder
import org.springframework.stereotype.Component
import org.springframework.util.MultiValueMap
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.client.RestTemplate
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant
import java.util.HexFormat

internal const val BACKCHANNEL_LOGOUT_PATH = "/api/v1/auth/backchannel-logout"
private const val LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"

@RestController
class BackChannelLogoutHttp(
    private val tokens: LogoutTokens,
    private val revocations: SessionRevocations,
) {
    private val log = LoggerFactory.getLogger(javaClass)

    @PostMapping(BACKCHANNEL_LOGOUT_PATH, consumes = [MediaType.APPLICATION_FORM_URLENCODED_VALUE])
    fun logout(
        @RequestBody(required = false) form: MultiValueMap<String, String>?,
    ): ResponseEntity<Map<String, String>> {
        val token =
            try {
                form?.get("logout_token")?.singleOrNull()?.let(tokens::validate)
            } catch (_: LogoutKeysUnavailable) {
                return error(HttpStatus.SERVICE_UNAVAILABLE, "DEPENDENCY_UNAVAILABLE")
            }
        if (token == null) return error(HttpStatus.BAD_REQUEST, "LOGOUT_TOKEN_INVALID")
        return try {
            revocations.revoke(token)
            ResponseEntity.ok().build()
        } catch (failure: DataAccessException) {
            log.warn("code=LOGOUT_REVOCATION_REDIS_UNAVAILABLE exception={}", failure.javaClass.simpleName)
            error(HttpStatus.SERVICE_UNAVAILABLE, "DEPENDENCY_UNAVAILABLE")
        }
    }

    private fun error(
        status: HttpStatus,
        code: String,
    ): ResponseEntity<Map<String, String>> =
        ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(mapOf("error" to code))
}

data class LogoutToken(
    val id: String,
    val issuedAt: Instant,
    val sid: String?,
    val subject: String?,
)

private class LogoutKeysUnavailable(
    cause: JwtException,
) : RuntimeException(cause)

@Component
class LogoutTokens(
    registration: ClientRegistration,
    private val policy: BffPolicy,
) {
    private val decoder =
        NimbusJwtDecoder
            .withJwkSetUri(requireNotNull(registration.providerDetails.jwkSetUri))
            .jwsAlgorithm(SignatureAlgorithm.RS256)
            .validateType(false)
            .restOperations(RestTemplate(oidcRequestFactory()))
            .build()
            .apply {
                setJwtValidator(
                    JwtValidators.createDefaultWithValidators(
                        JwtIssuerValidator(policy.issuer.toString()),
                        JwtTypeValidator("logout+jwt", "JWT").apply { setAllowEmpty(true) },
                    ),
                )
            }

    fun validate(token: String): LogoutToken? {
        val jwt =
            try {
                decoder.decode(token)
            } catch (failure: JwtException) {
                if (failure.cause is RemoteKeySourceException) throw LogoutKeysUnavailable(failure)
                return null
            }
        if (policy.clientId !in jwt.audience.orEmpty() || !validTime(jwt, Instant.now())) return null

        // Check the signed JSON because claim conversion can remove explicit nulls.
        val claims = SignedJWT.parse(token).payload.toJSONObject()
        val events = claims["events"] as? Map<*, *>
        if (events?.get(LOGOUT_EVENT) !is Map<*, *> || "nonce" in claims) return null

        val sid = claims["sid"].nonBlankString()
        val subject = claims["sub"].nonBlankString()
        val id = claims["jti"].nonBlankString()
        val invalidTarget = ("sid" in claims && sid == null) || ("sub" in claims && subject == null)
        val hasTarget = sid != null || subject != null
        return if (!invalidTarget && hasTarget && id != null) LogoutToken(id, requireNotNull(jwt.issuedAt), sid, subject) else null
    }

    private fun validTime(
        jwt: Jwt,
        now: Instant,
    ): Boolean {
        val issuedAt = jwt.issuedAt ?: return false
        val expiresAt = jwt.expiresAt ?: return false
        return expiresAt.isAfter(issuedAt) && expiresAt.isAfter(now) &&
            issuedAt in now.minus(MAX_AGE)..now.plus(CLOCK_SKEW)
    }

    private companion object {
        val MAX_AGE: Duration = Duration.ofMinutes(5)
        val CLOCK_SKEW: Duration = Duration.ofSeconds(60)
    }
}

@Component
class SessionRevocations(
    private val redis: StringRedisTemplate,
    policy: BffPolicy,
) {
    private val log = LoggerFactory.getLogger(javaClass)

    // Use the same Redis slot for replay and revocation keys so both writes are atomic.
    private val namespace = "web-bff:logout:{${digest("${policy.issuer}|${policy.clientId}")}}"
    private val revocationTtl = policy.sessionLifetime.plusMinutes(5)

    fun revoke(token: LogoutToken) {
        val target = token.sid?.let { key("sid", it) } ?: key("sub", requireNotNull(token.subject))
        val sidHash = token.sid?.let(::digest) ?: "1"
        val result =
            redis.execute(
                REVOKE,
                listOf(key("jti", token.id), target),
                token.issuedAt.epochSecond.toString(),
                revocationTtl.toMillis().toString(),
                REPLAY_TTL.toMillis().toString(),
                sidHash,
            )
        if (result == SID_MISMATCH) log.warn("Back-channel logout jti reused with a different sid: jtiHash={}", digest(token.id))
    }

    // Check existing and newly saved Spring Sessions against the same revocation records.
    fun isRevoked(
        user: OidcUser,
        sid: String?,
    ): Boolean {
        val subjectKey = key("sub", requireNotNull(user.subject))
        val sidKey = sid?.let { key("sid", it) }
        val values = redis.opsForValue().multiGet(listOfNotNull(subjectKey, sidKey)).orEmpty()
        val revokedAt = values.firstOrNull()?.toLong()
        return values.getOrNull(1) != null ||
            (revokedAt != null && requireNotNull(user.idToken.issuedAt).epochSecond <= revokedAt)
    }

    internal fun revocationKeys(
        user: OidcUser,
        sid: String?,
    ): Pair<String, String?> = key("sub", requireNotNull(user.subject)) to sid?.let { key("sid", it) }

    private fun key(
        kind: String,
        value: String,
    ): String = "$namespace:$kind:${digest(value)}"

    private companion object {
        const val SID_MISMATCH = 2L
        val REPLAY_TTL: Duration = Duration.ofDays(1)
        val REVOKE =
            DefaultRedisScript(
                """
                local processed = redis.call('GET', KEYS[1])
                if processed then
                    -- The value '1' marks subject-based revocations and records from older versions.
                    if processed ~= '1' and ARGV[4] ~= '1' and processed ~= ARGV[4] then return 2 end
                    return 0
                end
                local previous = redis.call('GET', KEYS[2])
                if not previous or tonumber(ARGV[1]) >= tonumber(previous) then
                    redis.call('SET', KEYS[2], ARGV[1], 'PX', ARGV[2])
                end
                redis.call('SET', KEYS[1], ARGV[4], 'PX', ARGV[3])
                return 1
                """.trimIndent(),
                Long::class.javaObjectType,
            )
    }
}

private fun Any?.nonBlankString(): String? = (this as? String)?.takeUnless(String::isBlank)

private fun digest(value: String): String = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.toByteArray()))
