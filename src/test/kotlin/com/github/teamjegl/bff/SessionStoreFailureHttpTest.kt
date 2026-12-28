package com.github.teamjegl.bff

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.sun.net.httpserver.HttpServer
import jakarta.servlet.ServletException
import jakarta.servlet.http.HttpServletResponse
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.MethodOrderer
import org.junit.jupiter.api.Order
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestMethodOrder
import org.junit.jupiter.api.extension.ExtendWith
import org.mockito.ArgumentMatchers.any
import org.mockito.Mockito.doThrow
import org.mockito.Mockito.mockingDetails
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.system.CapturedOutput
import org.springframework.boot.test.system.OutputCaptureExtension
import org.springframework.boot.test.web.server.LocalServerPort
import org.springframework.data.redis.RedisConnectionFailureException
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizationRequestRepository
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean
import org.testcontainers.containers.GenericContainer
import org.testcontainers.junit.jupiter.Container
import org.testcontainers.junit.jupiter.Testcontainers
import org.testcontainers.utility.DockerImageName
import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.util.UUID

/**
 * Checks over real HTTP that a failed session save is a 503 Problem instead of the 401 produced by the error dispatch.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Testcontainers
@ExtendWith(OutputCaptureExtension::class)
@TestMethodOrder(MethodOrderer.OrderAnnotation::class)
class SessionStoreFailureHttpTest(
    @param:LocalServerPort private val port: Int,
    @param:Autowired private val problems: ProblemResponses,
) {
    @MockitoSpyBean
    private lateinit var sessions: AtomicRedisSessionRepository

    @MockitoSpyBean
    private lateinit var authorizationRequests: HttpSessionOAuth2AuthorizationRequestRepository

    @Test
    fun `first session request returns 503 when Redis rejects EVAL`(output: CapturedOutput) {
        withoutEval { assertUnavailable(SESSION_PATH, output) }
    }

    @Test
    fun `first login request returns 503 when Redis rejects EVAL`(output: CapturedOutput) {
        withoutEval { assertUnavailable(LOGIN_PATH, output) }
    }

    @Test
    fun `existing session request returns 503 when Redis rejects EVAL`(output: CapturedOutput) {
        val cookie =
            send(SESSION_PATH)
                .headers()
                .firstValue("Set-Cookie")
                .orElseThrow()
                .substringBefore(';')
        withoutEval { assertUnavailable(SESSION_PATH, output, cookie) }
        assertThat(output.all).doesNotContain(cookie.substringAfter('='))
    }

    @Test
    fun `wrapped Redis failure drops the abandoned response but keeps the security headers`(output: CapturedOutput) {
        val response = MockHttpServletResponse()

        SessionStoreFailureFilter(problems).doFilter(MockHttpServletRequest("GET", LOGIN_PATH), response) { _, abandoned ->
            (abandoned as HttpServletResponse).apply {
                setHeader("Cache-Control", "no-store")
                setHeader("X-Frame-Options", "DENY")
                setHeader("Set-Cookie", "__Host-session=abandoned")
                setHeader("Location", "/abandoned")
                writer.write("abandoned")
            }
            throw ServletException("wrapped", RedisConnectionFailureException("sensitive-key"))
        }

        assertThat(response.status).isEqualTo(503)
        assertThat(response.contentType).startsWith("application/problem+json")
        assertThat(response.contentAsString).contains(""""code":"DEPENDENCY_UNAVAILABLE"""").doesNotContain("abandoned")
        assertThat(response.headerNames).contains("Cache-Control", "X-Frame-Options").doesNotContain("Set-Cookie", "Location")
        assertThat(output.all).doesNotContain("sensitive-key", "abandoned")
    }

    @Test
    fun `healthy Redis keeps the session, login, and unauthenticated responses`() {
        val session = send(SESSION_PATH)
        assertThat(session.statusCode()).isEqualTo(200)
        assertThat(session.headers().firstValue("Set-Cookie")).isPresent()

        val login = send(LOGIN_PATH)
        assertThat(login.statusCode()).isEqualTo(302)
        assertThat(login.headers().firstValue("Location").orElseThrow()).startsWith("$issuer/authorize?")
        assertThat(login.headers().firstValue("Set-Cookie")).isPresent()

        val unauthenticated = send(PROFILE_PATH)
        assertThat(unauthenticated.statusCode()).isEqualTo(401)
        assertThat(unauthenticated.body()).contains(""""code":"BFF_SESSION_REQUIRED"""")
    }

    @Test
    fun `failure unrelated to Redis is not reported as an unavailable dependency`() {
        doThrow(IllegalStateException("unrelated")).`when`(authorizationRequests).saveAuthorizationRequest(any(), any(), any())

        val response = send(LOGIN_PATH)

        assertThat(response.statusCode()).isGreaterThanOrEqualTo(400).isNotEqualTo(503)
        assertThat(response.body()).doesNotContain("DEPENDENCY_UNAVAILABLE")
    }

    @Test
    fun `committed response is left untouched`() {
        val failure = RedisConnectionFailureException("unavailable")
        val response = MockHttpServletResponse()

        assertThatThrownBy {
            SessionStoreFailureFilter(problems).doFilter(MockHttpServletRequest(), response) { _, committed ->
                committed.writer.write("partial")
                committed.flushBuffer()
                throw failure
            }
        }.isSameAs(failure)

        assertThat(response.status).isEqualTo(200)
        assertThat(response.contentAsString).isEqualTo("partial")
    }

    // Runs last because the container cannot be restarted on the same port.
    @Test
    @Order(Int.MAX_VALUE)
    fun `stopped Redis returns 503 and back-channel logout keeps its own format`(output: CapturedOutput) {
        redis.stop()

        assertUnavailable(SESSION_PATH, output)
        assertUnavailable(LOGIN_PATH, output)
        assertThat(send(PROFILE_PATH).statusCode()).isEqualTo(401)

        val token = logoutToken()
        val logout =
            HttpRequest
                .newBuilder(URI("http://127.0.0.1:$port$BACKCHANNEL_LOGOUT_PATH"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("logout_token=$token"))
                .build()
        val response = http.send(logout, HttpResponse.BodyHandlers.ofString())
        assertThat(response.statusCode()).isEqualTo(503)
        assertThat(response.headers().firstValue("Content-Type").orElseThrow()).startsWith("application/json")
        assertThat(response.body()).isEqualTo("""{"error":"DEPENDENCY_UNAVAILABLE"}""")
        assertThat(output.all).doesNotContain(token)
    }

    private fun assertUnavailable(
        path: String,
        output: CapturedOutput,
        cookie: String? = null,
    ) {
        val response = send(path, cookie)

        assertThat(response.statusCode()).isEqualTo(503)
        val headers = response.headers()
        assertThat(headers.firstValue("Content-Type").orElseThrow()).startsWith("application/problem+json")
        assertThat(response.body())
            .startsWith("{")
            .endsWith("}")
            .contains(
                """"type":"urn:team-jegl:problem:dependency-unavailable"""",
                """"title":"Service Unavailable"""",
                """"status":503""",
                """"instance":"$path"""",
                """"code":"DEPENDENCY_UNAVAILABLE"""",
            ).containsPattern(""""traceId":"[0-9a-f]{32}"""")
            .doesNotContain("csrfToken")
        assertThat(headers.allValues("Cache-Control")).containsExactly("no-store")
        assertThat(headers.allValues("X-Content-Type-Options")).containsExactly("nosniff")
        assertThat(headers.allValues("X-Frame-Options")).containsExactly("DENY")
        assertThat(headers.map()).doesNotContainKeys("set-cookie", "location")
        assertThat(savedSessionIds()).isNotEmpty().allSatisfy { assertThat(output.all).doesNotContain(it) }
        assertThat(output.all).contains("code=SESSION_STORE_REDIS_UNAVAILABLE exception=")
    }

    private fun savedSessionIds(): List<String> =
        mockingDetails(sessions)
            .invocations
            .filter { it.method.name == "save" }
            .map { (it.arguments[0] as AtomicRedisSession).id }

    private fun send(
        path: String,
        cookie: String? = null,
    ): HttpResponse<String> {
        val request = HttpRequest.newBuilder(URI("http://127.0.0.1:$port$path"))
        if (cookie != null) request.header("Cookie", cookie)
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString())
    }

    private fun withoutEval(test: () -> Unit) {
        acl("-eval")
        try {
            test()
        } finally {
            acl("+eval")
        }
    }

    private fun acl(rule: String) {
        val result = redis.execInContainer("redis-cli", "ACL", "SETUSER", "default", rule)
        assertThat(result.stdout.trim()).isEqualTo("OK")
    }

    private fun logoutToken(): String =
        signTestToken(issuer, listOf("web-bff"), signingKey, JOSEObjectType("logout+jwt")) {
            subject(null)
            jwtID(UUID.randomUUID().toString())
            claim("events", mapOf("http://schemas.openid.net/event/backchannel-logout" to emptyMap<String, Any>()))
            claim("sid", UUID.randomUUID().toString())
        }

    class RedisContainer : GenericContainer<RedisContainer>(DockerImageName.parse("redis:7.4-alpine"))

    companion object {
        private const val SESSION_PATH = "/api/v1/session"
        private const val LOGIN_PATH = "/api/v1/auth/login"

        private val signingKey = RSAKeyGenerator(2048).keyID("issuer").algorithm(JWSAlgorithm.RS256).generate()
        private val keyFile = Files.createTempFile("bff-test", ".jwk")
        private val http = HttpClient.newHttpClient()
        private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        private val issuer = "http://127.0.0.1:${server.address.port}"

        @Container
        @JvmField
        val redis: RedisContainer = RedisContainer().withExposedPorts(6379)

        init {
            Files.writeString(keyFile, signingKey.toJSONString())
            server.createContext("/.well-known/openid-configuration") {
                it.issuerJson(
                    """
                    {
                      "issuer": "$issuer",
                      "authorization_endpoint": "$issuer/authorize",
                      "token_endpoint": "$issuer/token",
                      "jwks_uri": "$issuer/jwks",
                      "revocation_endpoint": "$issuer/revoke",
                      "end_session_endpoint": "$issuer/end-session",
                      "response_types_supported": ["code"],
                      "subject_types_supported": ["public"],
                      "id_token_signing_alg_values_supported": ["RS256"]
                    }
                    """.trimIndent(),
                )
            }
            server.createContext("/jwks") { it.issuerJson(JWKSet(signingKey.toPublicJWK()).toString()) }
            server.start()
        }

        @JvmStatic
        @DynamicPropertySource
        fun properties(registry: DynamicPropertyRegistry) {
            mapOf(
                "spring.data.redis.host" to { redis.host },
                "spring.data.redis.port" to { redis.firstMappedPort },
                "bff.issuer" to { issuer },
                "bff.user-service-base-url" to { issuer },
                "bff.signing-jwk" to { keyFile.toString() },
                "bff.browser-origin" to { "https://platform.invalid" },
                "bff.session-lifetime" to { "8h" },
                "bff.idle-timeout" to { "30m" },
                "bff.scopes" to { "openid,auth.account:read,auth.session:manage" },
                "bff.access-token-audience" to { "auth-service" },
                "bff.post-logout-redirect-uri" to { "https://platform.invalid/" },
            ).forEach { (name, supplier) -> registry.add(name) { supplier() } }
        }

        @JvmStatic
        @AfterAll
        fun stopIssuer() {
            server.stop(0)
            Files.deleteIfExists(keyFile)
        }
    }
}
