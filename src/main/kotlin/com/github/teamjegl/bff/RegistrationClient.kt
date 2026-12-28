package com.github.teamjegl.bff

import com.nimbusds.jose.jwk.JWK
import org.springframework.http.MediaType
import org.springframework.security.oauth2.client.endpoint.NimbusJwtClientAuthenticationParametersConverter
import org.springframework.security.oauth2.client.endpoint.OAuth2ClientCredentialsGrantRequest
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.stereotype.Component
import org.springframework.web.client.RestClient
import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import java.net.URI
import java.net.URLEncoder
import java.util.function.Function

internal const val KEY_MISMATCH = "IDEMPOTENCY_KEY_MISMATCH"
internal const val REGISTER_SCOPE = "auth.account:register"
private const val UNPROCESSABLE_CONTENT = 422
private const val TOO_MANY_REQUESTS = 429
private const val RESPONSE_LIMIT = 16384

internal enum class AccountResult {
    ACCEPTED,
    VERIFIED,
    INVALID,
    INVALID_TOKEN,
    MISMATCH,
    LIMITED,
    UNAVAILABLE,
}

@Component
internal class RegistrationClient(
    registration: ClientRegistration,
    clientKey: Function<ClientRegistration, JWK>,
    policy: BffPolicy,
    private val tokens: UserTokens,
    private val mapper: ObjectMapper,
) {
    private val issuer = policy.issuer
    private val http = RestClient.builder().requestFactory(oidcRequestFactory()).build()
    private val assertion = NimbusJwtClientAuthenticationParametersConverter<OAuth2ClientCredentialsGrantRequest>(clientKey)
    private val service =
        ClientRegistration
            .withClientRegistration(registration)
            .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
            .scope(REGISTER_SCOPE)
            .build()

    private fun bearer(): String {
        val fields = requireNotNull(assertion.convert(OAuth2ClientCredentialsGrantRequest(service)))
        fields.set("grant_type", "client_credentials")
        fields.set("scope", REGISTER_SCOPE)
        fields.set("client_id", service.clientId)
        val form = fields.toSingleValueMap().entries.joinToString("&") { (k, v) -> "$k=${URLEncoder.encode(v, Charsets.UTF_8)}" }
        return http
            .post()
            .uri(URI.create(service.providerDetails.tokenUri))
            .contentType(MediaType.APPLICATION_FORM_URLENCODED)
            .body(form.toByteArray())
            .exchange { _, response ->
                check(response.statusCode.value() == 200)
                val json = read(response.body)
                check(json.path("token_type").asString("").equals("Bearer", true))
                tokens.registrationToken(json.path("access_token").asString(""))
            }
    }

    private fun read(input: java.io.InputStream): JsonNode {
        val body = input.readNBytes(RESPONSE_LIMIT + 1)
        check(body.size <= RESPONSE_LIMIT)
        return mapper.readTree(body)
    }

    private fun unprocessable(
        problem: JsonNode,
        key: String?,
    ): AccountResult {
        val mismatch = key != null && problem.path("code").asString("") == KEY_MISMATCH
        return if (mismatch) AccountResult.MISMATCH else AccountResult.UNAVAILABLE
    }

    fun send(
        body: ByteArray,
        key: String?,
    ): AccountResult {
        val path = if (key == null) VERIFICATIONS else "/api/v1/accounts"
        val access = bearer()
        return http
            .post()
            .uri(URI.create("$issuer$path"))
            .headers {
                it.setBearerAuth(access)
                if (key != null) it.set("Idempotency-Key", key)
            }.contentType(MediaType.APPLICATION_JSON)
            .body(body)
            .exchange { _, response ->
                when (response.statusCode.value()) {
                    202 -> {
                        check(key != null && read(response.body).path("status").asString("") == "VERIFICATION_PENDING")
                        AccountResult.ACCEPTED
                    }

                    204 -> {
                        if (key == null) AccountResult.VERIFIED else AccountResult.UNAVAILABLE
                    }

                    400 -> {
                        val code = read(response.body).path("code").asString("")
                        if (key == null && code == "AUTH_VERIFICATION_TOKEN_INVALID") AccountResult.INVALID_TOKEN else AccountResult.INVALID
                    }

                    UNPROCESSABLE_CONTENT -> {
                        unprocessable(read(response.body), key)
                    }

                    TOO_MANY_REQUESTS -> {
                        AccountResult.LIMITED
                    }

                    else -> {
                        AccountResult.UNAVAILABLE
                    }
                }
            }
    }
}
