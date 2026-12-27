package com.github.teamjegl.bff

import com.nimbusds.jose.jwk.JWK
import org.slf4j.LoggerFactory
import org.springframework.http.MediaType
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.security.oauth2.client.endpoint.NimbusJwtClientAuthenticationParametersConverter
import org.springframework.security.oauth2.client.endpoint.OAuth2RefreshTokenGrantRequest
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.stereotype.Component
import org.springframework.util.LinkedMultiValueMap
import org.springframework.web.client.RestClient
import org.springframework.web.client.RestClientException
import org.springframework.web.util.UriComponentsBuilder
import java.net.URI
import java.util.function.Function

@Component
class IssuerLogout(
    registration: ClientRegistration,
    clientKey: Function<ClientRegistration, JWK>,
    private val policy: BffPolicy,
    private val refresh: ProfileTokenRefresh,
) {
    private val log = LoggerFactory.getLogger(javaClass)
    private val revocationUri = endpoint(registration, "revocation_endpoint")
    private val assertion = NimbusJwtClientAuthenticationParametersConverter<OAuth2RefreshTokenGrantRequest>(clientKey)
    private val client = RestClient.builder().requestFactory(oidcRequestFactory()).build()
    val redirectUri: URI =
        UriComponentsBuilder
            .fromUri(endpoint(registration, "end_session_endpoint"))
            .queryParam("client_id", "{client}")
            .queryParam("post_logout_redirect_uri", "{redirect}")
            .encode()
            .buildAndExpand(registration.clientId, policy.postLogoutRedirectUri.toString())
            .toUri()

    // The OP requires an active refresh grant to look up a session. Delete it before RFC 7009.
    fun finish(
        authorizedClient: OAuth2AuthorizedClient?,
        subject: String,
    ): URI? {
        if ("auth.session:manage" !in policy.scopes) {
            revoke(authorizedClient)
            return redirectUri
        }
        val stored = authorizedClient ?: return null
        return terminate(stored, subject)
    }

    private fun terminate(
        stored: OAuth2AuthorizedClient,
        subject: String,
    ): URI? {
        var current = stored
        return try {
            val sid = accessTokenSid(stored)?.takeIf { Regex(UUID7_PATTERN).matches(it) } ?: return null
            if (stored.accessToken.expiresAt?.isAfter(
                    java.time.Instant
                        .now()
                        .plusSeconds(30),
                ) != true
            ) {
                val rotated = refresh.rotate(stored, subject, sid) as? RefreshOutcome.Rotated ?: return null
                current = rotated.client
            }
            val status =
                client
                    .delete()
                    .uri(URI.create("${policy.issuer}/api/v1/sessions/$sid"))
                    .headers { it.setBearerAuth(current.accessToken.tokenValue) }
                    .exchange { _, response -> response.statusCode.value() }
            policy.postLogoutRedirectUri.takeIf { status == 204 }
        } catch (_: RestClientException) {
            null
        } finally {
            revoke(current)
        }
    }

    private fun revoke(authorizedClient: OAuth2AuthorizedClient?) {
        val refresh = authorizedClient?.refreshToken ?: return
        val grant =
            OAuth2RefreshTokenGrantRequest(
                authorizedClient.clientRegistration,
                authorizedClient.accessToken,
                refresh,
            )
        val body = LinkedMultiValueMap<String, String>()
        body.set("token", refresh.tokenValue)
        body.set("token_type_hint", "refresh_token")
        body.set("client_id", authorizedClient.clientRegistration.clientId)
        body.addAll(requireNotNull(assertion.convert(grant)))
        try {
            client
                .post()
                .uri(revocationUri)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(body)
                .retrieve()
                .toBodilessEntity()
        } catch (_: RestClientException) {
            log.warn("Identity provider refresh-token revocation failed during logout")
        }
    }

    private fun endpoint(
        registration: ClientRegistration,
        name: String,
    ): URI = URI.create(requireNotNull(registration.providerDetails.configurationMetadata[name]) as String)
}
