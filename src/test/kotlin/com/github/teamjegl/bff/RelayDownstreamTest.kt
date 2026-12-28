package com.github.teamjegl.bff

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.OAuth2AccessToken
import org.springframework.security.oauth2.core.OAuth2RefreshToken
import tools.jackson.databind.json.JsonMapper
import tools.jackson.databind.node.ObjectNode
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.URI
import java.nio.file.Path
import java.time.Duration
import java.time.Instant
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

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
        assertThatThrownBy { downstream(community = "https://community.invalid", scopes = setOf("openid", SPACE_READ)) }
            .hasMessageContaining(SPACE_WRITE)
        downstream(community = "https://community.invalid", scopes = setOf("openid", SPACE_READ, SPACE_WRITE))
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

    @Test
    fun `contract 5xx Problems keep only the required members on every downstream path`() {
        for (status in listOf(500, 502, 503, 504)) {
            val results = exchangeAll { it.reply(status, "$PROBLEM_JSON;charset=UTF-8", serverProblem(status)) }
            for ((path, result) in results) {
                assertThat(result.statusCode.value()).describedAs(path).isEqualTo(status)
                assertThat(result.headers.contentType.toString()).describedAs(path).isEqualTo(PROBLEM_JSON)
                val body = JsonMapper.builder().build().readTree(result.body) as ObjectNode
                assertThat(body.propertyNames())
                    .describedAs(path)
                    .containsExactlyInAnyOrder("type", "title", "status", "instance", "code", "traceId")
                assertThat(body.get("status").asInt()).isEqualTo(status)
                assertThat(body.get("title").asString()).isEqualTo(HttpStatus.valueOf(status).reasonPhrase)
                assertThat(body.get("code").asString()).isEqualTo("STORAGE_FAILED")
                assertThat(body.get("traceId").asString()).isEqualTo(TRACE)
                assertThat(body.get("instance").asString()).isEqualTo(path)
                assertThat(result.body!!.decodeToString()).doesNotContain("SQL")
            }
        }
    }

    @Test
    fun `malformed 5xx token echoes and dropped connections answer a bare 503 on every downstream path`() {
        val faults =
            mapOf<String, (HttpExchange) -> Unit>(
                "wrong media type" to { it.reply(500, "application/json", serverProblem(500)) },
                "wildcard media type" to { it.reply(500, "application/*", serverProblem(500)) },
                "html" to { it.reply(502, "text/html", "<html>bad gateway</html>") },
                "invalid JSON" to { it.reply(500, PROBLEM_JSON, "stack trace") },
                "status mismatch" to { it.reply(500, PROBLEM_JSON, serverProblem(502)) },
                "missing members" to { it.reply(503, PROBLEM_JSON, """{"title":"Down","status":503}""") },
                "token echo" to { it.reply(500, PROBLEM_JSON, serverProblem(500, title = "Failed for $REFRESH_TOKEN")) },
                "dropped connection" to { it.close() },
            )
        for ((name, fault) in faults) {
            exchangeAll(fault).forEach { (path, result) -> assertBare503(result, "$name $path") }
        }
    }

    @Test
    fun `a refused connection answers a bare 503 on every downstream path`() {
        val port = ServerSocket(0).use { it.localPort }
        exchangeAll("http://127.0.0.1:$port").forEach { (path, result) -> assertBare503(result, path) }
    }

    @Test
    fun `a response slower than the read timeout answers a bare 503`() {
        val release = CountDownLatch(1)
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { exchange ->
            release.await(10, TimeUnit.SECONDS)
            exchange.close()
        }
        server.start()
        try {
            val origin = "http://127.0.0.1:${server.address.port}"
            val route = RELAY_ROUTES.first { it.operationId == "searchTags" }
            val call = RelayCall(route, emptyMap(), emptyMap(), emptyMap(), null, TAGS)
            val started = System.nanoTime()
            val result = downstream(content = origin).exchange(call, client("content-service", CATALOG_READ))
            assertBare503(result, "read timeout")
            assertThat(Duration.ofNanos(System.nanoTime() - started)).isBetween(Duration.ofSeconds(4), Duration.ofSeconds(9))
        } finally {
            release.countDown()
            server.stop(0)
        }
    }

    private fun assertBare503(
        result: ResponseEntity<ByteArray>,
        description: String,
    ) {
        assertThat(result.statusCode).describedAs(description).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE)
        assertThat(result.body).describedAs(description).isNull()
    }

    private fun exchangeAll(handler: (HttpExchange) -> Unit): Map<String, ResponseEntity<ByteArray>> {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/", handler)
        server.start()
        return try {
            exchangeAll("http://127.0.0.1:${server.address.port}")
        } finally {
            server.stop(0)
        }
    }

    /** One call per downstream path, keyed by the browser path expected as `instance`. */
    private fun exchangeAll(origin: String): Map<String, ResponseEntity<ByteArray>> {
        val relay = downstream(social = origin, content = origin, community = origin)
        val profiles = ProfileDownstream(URI.create(origin), JsonMapper.builder().build())
        val profileToken = client("user-service", "user.profile:read")

        fun call(operationId: String): RelayCall {
            val route = RELAY_ROUTES.first { it.operationId == operationId }
            return RelayCall(route, emptyMap(), emptyMap(), emptyMap(), null, route.path)
        }
        return mapOf(
            MY_SPACES to relay.exchange(call("listMySpaces"), client("community-service", SPACE_READ)),
            BLOCKS to relay.exchange(call("listMyBlocks"), client("social-service", SOCIAL_READ)),
            TAGS to relay.exchange(call("searchTags"), client("content-service", CATALOG_READ)),
            PROFILE_PATH to profiles.exchange(HttpMethod.GET, emptyList(), null, profileToken),
            IMAGE_PATH to profiles.image(IMAGE_PATH.split('/')[4], "user", profileToken),
        )
    }

    private fun HttpExchange.reply(
        status: Int,
        type: String,
        body: String,
    ) {
        responseHeaders.set("Content-Type", type)
        sendResponseHeaders(status, 0)
        responseBody.use { it.write(body.toByteArray()) }
    }

    private fun serverProblem(
        status: Int,
        title: String = "Server error",
    ) = """{"type":"urn:team-jegl:problem:storage-failed","title":"$title","status":$status,"code":"STORAGE_FAILED",""" +
        """"traceId":"$TRACE","instance":"/internal/x","detail":"SQLException: relation social.follow",""" +
        """"errors":[{"pointer":"/x","code":"SQL_ERROR","detail":"SQL"}],"host":"db-1","stackTrace":["at db"]}"""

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

    @Test
    fun `my spaces accepts a full Korean page larger than 256 KiB`() {
        val page = mySpacePage()
        assertThat(page.toByteArray().size).isGreaterThan(256 * 1024)
        val result = communityResponse("/api/v1/me/spaces", page)
        assertThat(result.statusCode).isEqualTo(HttpStatus.OK)
        assertThat(result.body).isEqualTo(page.toByteArray())
    }

    @Test
    fun `my spaces enforces its own byte limit even without Content-Length`() {
        val page = mySpacePage()
        val atLimit = page + " ".repeat(1_471_200 - page.toByteArray().size)
        for (chunked in listOf(false, true)) {
            val path = "/api/v1/me/spaces"
            assertThat(communityResponse(path, atLimit, chunked).statusCode).isEqualTo(HttpStatus.OK)
            assertBare503(communityResponse(path, "$atLimit ", chunked), path)
        }
        val invitations = "/api/v1/me/space-invitations"
        assertBare503(communityResponse(invitations, page), invitations)
    }

    private fun communityResponse(
        path: String,
        json: String,
        chunked: Boolean = false,
    ): ResponseEntity<ByteArray> {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val bytes = json.toByteArray()
        server.createContext(path) {
            it.responseHeaders.set("Content-Type", "application/json")
            it.sendResponseHeaders(200, if (chunked) 0L else bytes.size.toLong())
            it.responseBody.use { out -> out.write(bytes) }
        }
        server.start()
        try {
            val route = RELAY_ROUTES.single { it.path == path && it.method == HttpMethod.GET }
            val call = RelayCall(route, emptyMap(), emptyMap(), emptyMap(), null, path)
            return downstream(community = "http://127.0.0.1:${server.address.port}")
                .exchange(call, client("community-service", "community.space:read"))
        } finally {
            server.stop(0)
        }
    }

    private fun downstream(
        social: String = "",
        content: String = "",
        community: String = "",
        scopes: Set<String> = setOf("openid", SOCIAL_READ, SOCIAL_WRITE, CATALOG_READ, CATALOG_WRITE, SPACE_READ, SPACE_WRITE),
    ) = RelayDownstream(social, content, policy(scopes), JsonMapper.builder().build(), community)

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
                .subject("user")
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
            OAuth2RefreshToken(REFRESH_TOKEN, now),
        )
    }

    private companion object {
        const val REFRESH_TOKEN = "refresh-token-value"
        const val PROBLEM_JSON = "application/problem+json"
        const val TRACE = "0123456789abcdef0123456789abcdef"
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

private fun mySpacePage(): String {
    val owner = "01a22161-fe80-7000-8000-00000000a001"
    val user = "01a22161-fe80-7000-8000-00000000a002"
    val parent = "01a22161-fe80-7000-8000-00000000a003"
    val instant = "2026-12-01T00:00:00Z"
    val items =
        (1..100).joinToString(",") {
            val id = "01a22161-fe80-7000-8000-${it.toString().padStart(12, '0')}"
            """{"space":{"spaceId":"$id","type":"CREW","parentId":"$parent","rootChannelId":null,""" +
                """"ownerRef":{"type":"USER","id":"$owner"},"status":"ACTIVE","policyVersion":1,""" +
                """"name":"${"방".repeat(50)}","description":"${"한".repeat(1000)}","temporary":false,""" +
                """"scheduledStartAt":null,"scheduledEndAt":null,"memberCount":2,"createdAt":"$instant","updatedAt":"$instant"},""" +
                """"membership":{"spaceId":"$id","userId":"$user","role":"MEMBER","permissions":["SPACE_VIEW","MEMBER_LIST"],""" +
                """"joinedVia":"INVITATION","joinedAt":"$instant","membershipVersion":1,"policyVersion":1}}"""
        }
    return """{"items":[$items],"nextCursor":null,"hasNext":false}"""
}
