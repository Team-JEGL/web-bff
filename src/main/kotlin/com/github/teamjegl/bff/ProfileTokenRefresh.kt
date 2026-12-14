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
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.UnknownHostException
import java.net.http.HttpConnectTimeoutException
import java.nio.channels.UnresolvedAddressException
import java.time.Instant
import java.util.function.Function

internal sealed interface RefreshOutcome {
    data class Rotated(
        val client: OAuth2AuthorizedClient,
    ) : RefreshOutcome

    data object Reauthenticate : RefreshOutcome

    data object RetryLater : RefreshOutcome
}

private class UnclearRefreshOutcome : RuntimeException()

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
                    .defaultStatusHandler(HttpStatusCode::is5xxServerError) { _, _ -> throw UnclearRefreshOutcome() }
                    .defaultStatusHandler(OAuth2ErrorResponseErrorHandler())
                    .build(),
            )
        }

    internal fun rotate(
        client: OAuth2AuthorizedClient,
        subject: String,
    ): RefreshOutcome {
        val refresh = client.refreshToken ?: return RefreshOutcome.Reauthenticate
        val result =
            when (val response = requestRotation(OAuth2RefreshTokenGrantRequest(client.clientRegistration, client.accessToken, refresh))) {
                is RotationResponse.Received -> response.tokens
                RotationResponse.Reauthenticate -> return RefreshOutcome.Reauthenticate
                RotationResponse.RetryLater -> return RefreshOutcome.RetryLater
            }
        return try {
            userTokens.validate(result.accessToken.tokenValue, subject)
            val rotated = result.refreshToken
            if (rotated == null || rotated.tokenValue == refresh.tokenValue ||
                result.accessToken.expiresAt?.isAfter(Instant.now()) != true
            ) {
                RefreshOutcome.Reauthenticate
            } else {
                RefreshOutcome.Rotated(OAuth2AuthorizedClient(client.clientRegistration, client.principalName, result.accessToken, rotated))
            }
        } catch (_: OAuth2AuthenticationException) {
            RefreshOutcome.Reauthenticate
        }
    }

    private fun requestRotation(grant: OAuth2RefreshTokenGrantRequest): RotationResponse =
        try {
            RotationResponse.Received(exchange.getTokenResponse(grant))
        } catch (_: UnclearRefreshOutcome) {
            RotationResponse.Reauthenticate
        } catch (failure: OAuth2AuthorizationException) {
            when (failure.error.errorCode) {
                OAuth2ErrorCodes.INVALID_GRANT -> {
                    RotationResponse.Reauthenticate
                }

                INVALID_TOKEN_RESPONSE -> {
                    if (isPreSendConnectFailure(failure)) RotationResponse.RetryLater else RotationResponse.Reauthenticate
                }

                else -> {
                    RotationResponse.RetryLater
                }
            }
        } catch (failure: RestClientException) {
            // Only keep the refresh token when the request clearly failed before reaching the IdP.
            if (isPreSendConnectFailure(failure)) RotationResponse.RetryLater else RotationResponse.Reauthenticate
        }

    private fun isPreSendConnectFailure(failure: Throwable): Boolean {
        var current: Throwable? = failure
        var depth = 0
        while (current != null && depth < MAX_CAUSE_DEPTH) {
            if (PRE_SEND_FAILURE_TYPES.any { it.isInstance(current) }) return true
            current = current.cause
            depth++
        }
        return false
    }

    private sealed interface RotationResponse {
        data class Received(
            val tokens: OAuth2AccessTokenResponse,
        ) : RotationResponse

        data object Reauthenticate : RotationResponse

        data object RetryLater : RotationResponse
    }

    private companion object {
        const val MAX_CAUSE_DEPTH = 16
        const val INVALID_TOKEN_RESPONSE = "invalid_token_response"
        val PRE_SEND_FAILURE_TYPES =
            listOf(
                ConnectException::class.java,
                HttpConnectTimeoutException::class.java,
                UnknownHostException::class.java,
                NoRouteToHostException::class.java,
                UnresolvedAddressException::class.java,
            )
    }
}
