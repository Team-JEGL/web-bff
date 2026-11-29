package com.github.teamjegl.bff

import com.nimbusds.jose.jwk.JWK
import org.springframework.http.HttpStatusCode
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.security.oauth2.client.endpoint.NimbusJwtClientAuthenticationParametersConverter
import org.springframework.security.oauth2.client.endpoint.OAuth2RefreshTokenGrantRequest
import org.springframework.security.oauth2.client.endpoint.RestClientRefreshTokenTokenResponseClient
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.OAuth2AuthorizationException
import org.springframework.security.oauth2.core.OAuth2ErrorCodes
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter
import org.springframework.stereotype.Component
import org.springframework.web.client.RestClient
import org.springframework.web.client.RestClientException
import java.time.Instant
import java.util.function.Function

internal class ProfileRefreshUnavailable : RuntimeException()

@Component
class ProfileTokenRefresh(
    clientKey: Function<ClientRegistration, JWK>,
    private val userTokens: UserTokens,
) {
    private val exchange =
        RestClientRefreshTokenTokenResponseClient().apply {
            val assertion = NimbusJwtClientAuthenticationParametersConverter<OAuth2RefreshTokenGrantRequest>(clientKey)
            addParametersConverter { requireNotNull(assertion.convert(it)) }
            setRestClient(
                RestClient
                    .builder()
                    .requestFactory(oidcRequestFactory())
                    .configureMessageConverters { it.addCustomConverter(OAuth2AccessTokenResponseHttpMessageConverter()) }
                    .defaultStatusHandler(HttpStatusCode::is5xxServerError) { _, _ -> throw ProfileRefreshUnavailable() }
                    .defaultStatusHandler(OAuth2ErrorResponseErrorHandler())
                    .build(),
            )
        }

    fun rotate(
        client: OAuth2AuthorizedClient,
        subject: String,
    ): OAuth2AuthorizedClient? {
        val refresh = client.refreshToken ?: throw ProfileRefreshUnavailable()
        val result = requestRotation(OAuth2RefreshTokenGrantRequest(client.clientRegistration, client.accessToken, refresh)) ?: return null
        return try {
            userTokens.validate(result.accessToken.tokenValue, subject)
            val rotated = result.refreshToken
            if (rotated == null || rotated.tokenValue == refresh.tokenValue ||
                result.accessToken.expiresAt?.isAfter(Instant.now()) != true
            ) {
                throw ProfileRefreshUnavailable()
            } else {
                OAuth2AuthorizedClient(client.clientRegistration, client.principalName, result.accessToken, rotated)
            }
        } catch (_: OAuth2AuthenticationException) {
            null
        }
    }

    private fun requestRotation(grant: OAuth2RefreshTokenGrantRequest): OAuth2AccessTokenResponse? =
        try {
            exchange.getTokenResponse(grant)
        } catch (failure: OAuth2AuthorizationException) {
            if (failure.error.errorCode != OAuth2ErrorCodes.INVALID_GRANT) throw ProfileRefreshUnavailable()
            null
        } catch (_: RestClientException) {
            throw ProfileRefreshUnavailable()
        }
}
