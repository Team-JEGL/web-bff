package com.github.teamjegl.bff

import com.sun.net.httpserver.HttpServer
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.OAuth2AccessToken
import tools.jackson.databind.JsonNode
import tools.jackson.databind.json.JsonMapper
import java.net.InetSocketAddress
import java.net.URI
import java.time.Instant

class ProfileAppearanceTest {
    private val mapper = JsonMapper.builder().build()

    @Test
    fun `a patched appearance mode is returned and read back`() {
        var mode = "SYSTEM"
        withUserService({ method, body ->
            if (method == "PATCH") {
                mode = mapper.readTree(body).at("/preferences/appearanceMode").asString()
            }
            profile(""","appearanceMode":"$mode"""")
        }) { downstream ->
            for (next in listOf("DARK", "LIGHT", "SYSTEM")) {
                val patch = """{"preferences":{"appearanceMode":"$next"}}""".toByteArray()
                val patched = downstream.exchange(HttpMethod.PATCH, listOf("\"v1\""), patch, client)
                val read = downstream.exchange(HttpMethod.GET, emptyList(), null, client)
                for (result in listOf(patched, read)) {
                    assertThat(result.statusCode).isEqualTo(HttpStatus.OK)
                    assertThat(result.headers.eTag).isEqualTo("\"v1\"")
                    assertThat(preferences(result))
                        .isEqualTo(mapper.readTree("""{"locale":"ko-KR","timeZone":"Asia/Seoul","appearanceMode":"$next"}"""))
                }
            }
        }
    }

    @Test
    fun `missing and unknown appearance modes are omitted without failing the profile`() {
        val invalid = listOf("\"AUTO\"", "\"dark\"", "\" DARK\"", "\"\"", "null", "1", "true", "{\"x\":\"DARK\"}", "[\"DARK\"]")
        for (member in listOf("") + invalid.map { ""","appearanceMode":$it""" }) {
            withUserService({ _, _ -> profile(member) }) { downstream ->
                for (method in listOf(HttpMethod.GET, HttpMethod.PATCH)) {
                    val patch = if (method == HttpMethod.PATCH) "{}".toByteArray() else null
                    val result = downstream.exchange(method, emptyList(), patch, client)
                    assertThat(result.statusCode).describedAs(member).isEqualTo(HttpStatus.OK)
                    assertThat(preferences(result))
                        .describedAs(member)
                        .isEqualTo(mapper.readTree("""{"locale":"ko-KR","timeZone":"Asia/Seoul"}"""))
                }
            }
        }
    }

    @Test
    fun `members outside the contract stay hidden`() {
        withUserService({ _, _ -> profile(""","appearanceMode":"DARK","internalFlag":"hidden"""") }) { downstream ->
            val result = downstream.exchange(HttpMethod.GET, emptyList(), null, client)
            assertThat(mapper.readTree(result.body).propertyNames()).containsExactlyInAnyOrder("userId", "preferences")
            assertThat(result.body!!.decodeToString()).doesNotContain("hidden", "actorKind", "themeSource")
        }
    }

    private fun preferences(result: ResponseEntity<ByteArray>): JsonNode = mapper.readTree(result.body).get("preferences")

    private fun profile(member: String) =
        """{"userId":"01a22161-fe80-7000-8000-00000000a001","actorKind":"HUMAN","appearance":{"themeSource":"DEFAULT"},""" +
            """"appearanceMode":"DARK","preferences":{"locale":"ko-KR","timeZone":"Asia/Seoul"$member}}"""

    private fun withUserService(
        respond: (String, ByteArray) -> String,
        block: (ProfileDownstream) -> Unit,
    ) {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/api/v1/profiles/me") { exchange ->
            val json = respond(exchange.requestMethod, exchange.requestBody.readBytes()).toByteArray()
            exchange.responseHeaders.set("Content-Type", "application/json")
            exchange.responseHeaders.set(HttpHeaders.ETAG, "\"v1\"")
            exchange.sendResponseHeaders(200, json.size.toLong())
            exchange.responseBody.use { it.write(json) }
        }
        server.start()
        try {
            block(ProfileDownstream(URI.create("http://127.0.0.1:${server.address.port}"), mapper))
        } finally {
            server.stop(0)
        }
    }

    private val client =
        Instant.now().let { now ->
            OAuth2AuthorizedClient(
                ClientRegistration
                    .withRegistrationId("platform")
                    .clientId("web-bff")
                    .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                    .redirectUri("https://platform.invalid/api/v1/auth/callback")
                    .authorizationUri("https://issuer.invalid/authorize")
                    .tokenUri("https://issuer.invalid/token")
                    .build(),
                "user",
                OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "opaque-token", now, now.plusSeconds(900)),
            )
        }
}
