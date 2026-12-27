package com.github.teamjegl.bff

import com.nimbusds.jwt.SignedJWT
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtException
import org.springframework.security.oauth2.jwt.JwtValidators
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder
import org.springframework.stereotype.Component
import java.io.Serializable
import java.util.UUID

internal const val SESSION_USER = "bff.user"
private const val USER_ID_VERSION = 7

data class SessionUser(
    val userId: UUID,
    val roles: List<String>,
    val mfaAuthenticated: Boolean,
) : Serializable {
    private companion object {
        private const val serialVersionUID = 1L
    }
}

@Component
class UserTokens(
    registration: ClientRegistration,
    private val policy: BffPolicy,
) {
    private val decoder =
        NimbusJwtDecoder
            .withJwkSetUri(requireNotNull(registration.providerDetails.jwkSetUri))
            .build()
            .apply { setJwtValidator(JwtValidators.createDefaultWithIssuer(policy.issuer.toString())) }

    internal fun registrationToken(value: String): String {
        val jwt = decoder.decode(value)
        require(jwt.subject == "web-bff" && jwt.getClaimAsString("client_id") == "web-bff")
        require(jwt.audience == listOf("auth-service") && !jwt.hasClaim("roles"))
        require(jwt.getClaimAsString("scope") == REGISTER_SCOPE && jwt.expiresAt?.isAfter(java.time.Instant.now()) == true)
        return value
    }

    fun validate(
        token: String,
        subject: String?,
    ) {
        val jwt =
            try {
                decoder.decode(token)
            } catch (_: JwtException) {
                throw OAuth2AuthenticationException("invalid_token")
            }
        val userId = subject?.let { runCatching { UUID.fromString(it) }.getOrNull() }
        val validSubject = userId?.version() == USER_ID_VERSION && userId.toString() == subject && jwt.subject == subject
        val hasAudience = policy.accessTokenAudience in jwt.audience.orEmpty()
        if (!validSubject || !hasAudience || !validUserClaims(jwt)) {
            throw OAuth2AuthenticationException("invalid_token")
        }
    }

    private fun validUserClaims(jwt: Jwt): Boolean {
        val clientMatches = jwt.getClaimAsString("client_id") == policy.clientId
        val hasSession = jwt.expiresAt != null && !jwt.getClaimAsString("sid").isNullOrBlank()
        val roleClaims = jwt.claims["roles"] as? List<*>
        val methods = jwt.claims["amr"] as? List<*>
        val validRoles = roleClaims?.all { it is String } == true
        val validMethods = methods?.all { it is String } == true
        val validIdentity = clientMatches && hasSession
        return validIdentity && validRoles && validMethods
    }

    fun sessionUser(token: String): SessionUser {
        val claims = SignedJWT.parse(token).jwtClaimsSet
        return SessionUser(
            UUID.fromString(claims.subject),
            claims.getStringListClaim("roles"),
            "mfa" in claims.getStringListClaim("amr"),
        )
    }
}
