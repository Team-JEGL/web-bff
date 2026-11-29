package com.github.teamjegl.bff

import com.nimbusds.jwt.SignedJWT
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.jwt.JwtException
import org.springframework.security.oauth2.jwt.JwtValidators
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder
import org.springframework.stereotype.Component
import java.io.Serializable
import java.util.UUID

internal const val SESSION_USER = "bff.user"

data class SessionUser(
    val userId: UUID,
    val roles: List<String>,
    val mfaAuthenticated: Boolean,
) : Serializable

@Component
class UserTokens(
    registration: ClientRegistration,
    private val policy: BffPolicy,
) {
    private val decoder =
        NimbusJwtDecoder
            .withJwkSetUri(registration.providerDetails.jwkSetUri)
            .build()
            .apply { setJwtValidator(JwtValidators.createDefaultWithIssuer(policy.issuer.toString())) }

    fun validate(token: String, subject: String) {
        val jwt =
            try {
                decoder.decode(token)
            } catch (_: JwtException) {
                throw OAuth2AuthenticationException("invalid_token")
            }
        val userId = runCatching { UUID.fromString(subject) }.getOrNull()
        if (userId?.version() != 7 || userId.toString() != subject ||
            jwt.subject != subject || jwt.getClaimAsString("client_id") != policy.clientId ||
            jwt.expiresAt == null || jwt.getClaimAsString("sid").isNullOrBlank()
        ) {
            throw OAuth2AuthenticationException("invalid_token")
        }
        val claims = SignedJWT.parse(token).jwtClaimsSet
        if (claims.getClaim("aud") !is List<*> || claims.audience.isEmpty() ||
            claims.getClaim("roles") !is List<*> || claims.getClaim("amr") !is List<*>
        ) {
            throw OAuth2AuthenticationException("invalid_token")
        }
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
