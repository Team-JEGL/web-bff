package com.github.teamjegl.bff

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.sun.net.httpserver.HttpServer
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import org.springframework.http.HttpStatus
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.OAuth2AccessToken
import tools.jackson.databind.json.JsonMapper
import java.net.InetSocketAddress
import java.net.URI
import java.nio.file.Path
import java.time.Duration
import java.time.Instant

class RelayDownstreamTest {
    @Test
    fun `a configured resource server requires its delegated scopes in BFF_SCOPES`() {
        assertThatThrownBy { downstream(social = "https://social.invalid", scopes = setOf("openid", SOCIAL_READ)) }
            .isInstanceOf(IllegalArgumentException::class.java)
            .hasMessageContaining("BFF_SCOPES")
            .hasMessageContaining(SOCIAL_WRITE)
        assertThatThrownBy { downstream(content = "https://content.invalid", scopes = setOf("openid", CATALOG_WRITE)) }
            .hasMessageContaining(CATALOG_READ)
        downstream(social = "https://social.invalid", scopes = setOf("openid", SOCIAL_READ, SOCIAL_WRITE))
    }

    @Test
    fun `resource server base URLs must be bare HTTP origins`() {
        for (invalid in listOf(
            "ftp://social.invalid",
            "https://social.invalid/api",
            "https://user@social.invalid",
            "https://social.invalid?x=1",
        )) {
            assertThatThrownBy { downstream(social = invalid) }.isInstanceOf(IllegalArgumentException::class.java)
        }
    }

    @Test
    fun `an unconfigured resource server answers 503 and an undelegated token is refused before any call`() {
        val relay = downstream()
        val route = RELAY_ROUTES.first { it.operationId == "getContent" }
        val call = RelayCall(route, mapOf("contentId" to "01a22161-fe80-7000-8000-00000000d001"), emptyMap(), emptyMap(), null, "/x")

        val result = relay.exchange(call, client("content-service", CATALOG_READ))
        assertThat(result.statusCode).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE)
        assertThat(result.body).isNull()

        for (token in listOf(
            client("social-service", CATALOG_READ),
            client("content-service", "$CATALOG_WRITE x$CATALOG_READ"),
            opaque(),
        )) {
            assertThatThrownBy { relay.exchange(call, token) }.isInstanceOf(DelegationMissing::class.java)
        }
    }

    @ParameterizedTest(name = "searchContents: {0} bytes, chunked={1}")
    @CsvSource(
        "20017855, false",
        "20017856, false",
        "20017857, false",
        "20017855, true",
        "20017856, true",
        "20017857, true",
    )
    fun `content search enforces the response byte limit`(
        size: Int,
        chunked: Boolean,
    ) {
        val route = RELAY_ROUTES.first { it.operationId == "searchContents" }
        val call = RelayCall(route, emptyMap(), emptyMap(), emptyMap(), null, CONTENTS)
        val page = """{"items":[]}"""
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext(CONTENTS) { exchange ->
            exchange.responseHeaders.set("Content-Type", "application/json")
            exchange.sendResponseHeaders(200, if (chunked) 0L else size.toLong())
            exchange.responseBody.use { output ->
                output.write(page.toByteArray())
                val padding = ByteArray(8192) { 32 }
                for (offset in page.length until size step padding.size) {
                    output.write(padding, 0, minOf(padding.size, size - offset))
                }
            }
        }
        server.start()
        try {
            val relay = downstream(content = "http://127.0.0.1:${server.address.port}")
            val result = relay.exchange(call, client("content-service", CATALOG_READ))
            if (size <= 20_017_856) {
                assertThat(result.statusCode).isEqualTo(HttpStatus.OK)
                assertThat(result.body).isEqualTo(page.toByteArray())
            } else {
                assertThat(result.statusCode).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE)
                assertThat(result.body).isNull()
            }
        } finally {
            server.stop(0)
        }
    }

    private fun downstream(
        social: String = "",
        content: String = "",
        scopes: Set<String> = setOf("openid", SOCIAL_READ, SOCIAL_WRITE, CATALOG_READ, CATALOG_WRITE),
    ) = RelayDownstream(social, content, policy(scopes), JsonMapper.builder().build())

    private fun policy(scopes: Set<String>) =
        BffPolicy(
            URI.create("https://issuer.invalid"),
            URI.create("https://platform.invalid"),
            URI.create("https://platform.invalid/"),
            Path.of("unused.jwk"),
            Duration.ofHours(8),
            Duration.ofMinutes(30),
            scopes,
            "user-service",
        )

    private fun client(
        audience: String,
        scope: String,
    ): OAuth2AuthorizedClient {
        val claims =
            JWTClaimsSet
                .Builder()
                .audience(listOf("user-service", audience))
                .claim("scope", scope)
                .build()
        val jwt = SignedJWT(JWSHeader(JWSAlgorithm.RS256), claims).apply { sign(RSASSASigner(KEY)) }
        return authorized(jwt.serialize())
    }

    private fun opaque() = authorized("opaque-token")

    private fun authorized(token: String): OAuth2AuthorizedClient {
        val now = Instant.now()
        return OAuth2AuthorizedClient(
            REGISTRATION,
            "user",
            OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, token, now, now.plusSeconds(900)),
        )
    }

    private companion object {
        val KEY = RSAKeyGenerator(2048).generate()
        val REGISTRATION: ClientRegistration =
            ClientRegistration
                .withRegistrationId("platform")
                .clientId("web-bff")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://platform.invalid/api/v1/auth/callback")
                .authorizationUri("https://issuer.invalid/authorize")
                .tokenUri("https://issuer.invalid/token")
                .build()
    }
}
