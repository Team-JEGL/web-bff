package com.github.teamjegl.bff

import com.nimbusds.jose.jwk.JWK
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.security.oauth2.client.endpoint.NimbusJwtClientAuthenticationParametersConverter
import org.springframework.security.oauth2.client.endpoint.OAuth2RefreshTokenGrantRequest
import org.springframework.security.oauth2.client.endpoint.RestClientRefreshTokenTokenResponseClient
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.OAuth2AuthorizationException
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter
import org.springframework.stereotype.Component
import org.springframework.web.client.RestClient
import org.springframework.web.client.RestClientException
import java.time.Instant
import java.util.function.Function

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
                    .defaultStatusHandler(OAuth2ErrorResponseErrorHandler())
                    .build(),
            )
        }

    fun rotate(
        client: OAuth2AuthorizedClient,
        subject: String,
    ): OAuth2AuthorizedClient? {
        val refresh = client.refreshToken ?: return null
        return try {
            val result =
                exchange.getTokenResponse(
                    OAuth2RefreshTokenGrantRequest(client.clientRegistration, client.accessToken, refresh),
                )
            userTokens.validate(result.accessToken.tokenValue, subject)
            val rotated = result.refreshToken
            if (rotated == null || rotated.tokenValue == refresh.tokenValue ||
                result.accessToken.expiresAt?.isAfter(Instant.now()) != true
            ) {
                null
            } else {
                OAuth2AuthorizedClient(client.clientRegistration, client.principalName, result.accessToken, rotated)
            }
        } catch (_: OAuth2AuthenticationException) {
            null
        } catch (_: OAuth2AuthorizationException) {
            null
        } catch (_: RestClientException) {
            null
        }
    }
}
