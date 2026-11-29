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
    policy: BffPolicy,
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

    fun revoke(authorizedClient: OAuth2AuthorizedClient?) {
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
