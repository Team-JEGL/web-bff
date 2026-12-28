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
import org.mockito.ArgumentMatchers.anyString
import org.mockito.Mockito.doCallRealMethod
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
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean
import org.testcontainers.containers.GenericContainer
import org.testcontainers.junit.jupiter.Container
import org.testcontainers.junit.jupiter.Testcontainers
import org.testcontainers.utility.DockerImageName
import java.net.InetSocketAddress
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.util.Base64
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger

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
        withoutEval { assertUnavailable(send(SESSION_PATH), SESSION_PATH, output, "COMMAND") }
    }

    @Test
    fun `first login request returns 503 when Redis rejects EVAL`(output: CapturedOutput) {
        withoutEval { assertUnavailable(send(LOGIN_PATH), LOGIN_PATH, output, "COMMAND") }
    }

    @Test
    fun `existing session request returns 503 when Redis rejects EVAL`(output: CapturedOutput) {
        val cookie = sessionCookie(send(SESSION_PATH))
        withoutEval { assertUnavailable(send(SESSION_PATH, cookie), SESSION_PATH, output, "COMMAND") }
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
            throw ServletException("wrapped", SessionStoreException(RedisConnectionFailureException("sensitive-key")))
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
        val failure = SessionStoreException(RedisConnectionFailureException("unavailable"))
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

    @Test
    fun `Redis failure outside the session store is not reported as a session failure`(output: CapturedOutput) {
        doThrow(RedisConnectionFailureException("other store"))
            .`when`(authorizationRequests)
            .saveAuthorizationRequest(any(), any(), any())

        val response = send(LOGIN_PATH)

        assertThat(response.statusCode()).isGreaterThanOrEqualTo(400).isNotEqualTo(503)
        assertThat(response.body()).doesNotContain("DEPENDENCY_UNAVAILABLE")
        assertThat(output.all).doesNotContain("SESSION_STORE_FAILED")
    }

    @Test
    fun `save failure during the error dispatch returns 503 for the requested path`(output: CapturedOutput) {
        val placeholder = sessions.createSession()
        doCallRealMethod()
            .doThrow(RedisConnectionFailureException("sensitive-key"))
            .`when`(sessions)
            .save(any<AtomicRedisSession>() ?: placeholder)

        // An exception no longer reaches the error dispatch, but `sendError` for the unacceptable type does.
        val response = send(SESSION_PATH, headers = mapOf("Accept" to "text/plain"))

        assertUnavailable(response, SESSION_PATH, output, "CONNECTION")
    }

    @Test
    fun `read failure during the error dispatch of a rejected URL returns an uncached 503`(output: CapturedOutput) {
        val cookie = sessionCookie(send(SESSION_PATH))
        doThrow(RedisConnectionFailureException("sensitive-key")).`when`(sessions).findById(anyString())
        val path = "/api/v1//session"

        val response = send(path, cookie)

        assertThat(response.statusCode()).isEqualTo(503)
        assertThat(response.body()).contains(""""code":"DEPENDENCY_UNAVAILABLE"""", """"instance":"$path"""")
        assertThat(response.headers().allValues("Cache-Control")).containsExactly("no-store")
        assertThat(output.all).contains("code=SESSION_STORE_FAILED failure=CONNECTION").doesNotContain("sensitive-key")
    }

    @Test
    fun `callback save failure returns 503 without a signed-in cookie`(output: CapturedOutput) {
        val (anonymous, callback) = startLogin()
        failSaves()

        assertUnavailable(send(callback, anonymous), CALLBACK_PATH, output, "CONNECTION")
        assertThat(output.all).doesNotContain(accessToken)
    }

    @Test
    fun `logout keeps its 503 and the session when the session cannot be deleted`(output: CapturedOutput) {
        val cookie = signIn()
        val headers = writeHeaders(cookie)
        failDeletes()

        val response = send(LOGOUT_PATH, cookie, "POST", headers = headers)

        assertThat(response.statusCode()).isEqualTo(503)
        assertThat(response.body()).contains(""""code":"DEPENDENCY_UNAVAILABLE"""", """"instance":"$LOGOUT_PATH"""")
        assertThat(sessions.findById(sessionId(cookie))).isNotNull()
        assertThat(output.all).doesNotContain("SESSION_STORE_FAILED", "sensitive-key", sessionId(cookie))
    }

    @Test
    fun `session read failure keeps the existing security log`(output: CapturedOutput) {
        val cookie = signIn()
        doThrow(RedisConnectionFailureException("sensitive-key")).`when`(sessions).findById(anyString())

        val response = send(PROFILE_PATH, cookie)

        assertThat(response.statusCode()).isEqualTo(503)
        assertThat(output.all)
            .contains("code=SESSION_REVOCATION_REDIS_UNAVAILABLE exception=RedisConnectionFailureException")
            .doesNotContain("SESSION_STORE_FAILED", "sensitive-key")
    }

    @Test
    fun `unusable session that cannot be deleted returns 503 without a cookie`(output: CapturedOutput) {
        val cookie = signIn()
        val stored = requireNotNull(sessions.findById(sessionId(cookie)))
        stored.removeAttribute(HttpSessionOAuth2AuthorizedClientRepository::class.java.name + ".AUTHORIZED_CLIENTS")
        sessions.save(stored)
        failDeletes()

        assertUnavailable(send(PROFILE_PATH, cookie), PROFILE_PATH, output, "CONNECTION")
    }

    @Test
    fun `change applied downstream still returns 503 when the session save fails`(output: CapturedOutput) {
        val cookie = signIn()
        val headers = writeHeaders(cookie) + mapOf("Content-Type" to MERGE_PATCH, "If-Match" to "\"profile-1\"")
        val before = profileChanges.get()
        failSaves()

        val response = send(PROFILE_PATH, cookie, "PATCH", """{"bio":null}""", headers)

        assertUnavailable(response, PROFILE_PATH, output, "CONNECTION")
        assertThat(profileChanges.get()).isEqualTo(before + 1)
        assertThat(output.all).doesNotContain(accessToken)
    }

    // Runs last because the container cannot be restarted on the same port.
    @Test
    @Order(Int.MAX_VALUE)
    fun `stopped Redis returns 503 and back-channel logout keeps its own format`(output: CapturedOutput) {
        redis.stop()

        assertUnavailable(send(SESSION_PATH), SESSION_PATH, output, "CONNECTION")
        assertUnavailable(send(LOGIN_PATH), LOGIN_PATH, output, "CONNECTION")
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
        response: HttpResponse<String>,
        path: String,
        output: CapturedOutput,
        failure: String,
    ) {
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
        assertThat(headers.map()).doesNotContainKeys("set-cookie", "location", "etag")
        assertThat(savedSessionIds()).isNotEmpty().allSatisfy { assertThat(output.all).doesNotContain(it) }
        assertThat(output.all).contains("code=SESSION_STORE_FAILED failure=$failure").doesNotContain("sensitive-key")
    }

    private fun savedSessionIds(): List<String> =
        mockingDetails(sessions)
            .invocations
            .filter { it.method.name == "save" }
            .map { (it.arguments[0] as AtomicRedisSession).id }

    private fun send(
        path: String,
        cookie: String? = null,
        method: String = "GET",
        body: String = "",
        headers: Map<String, String> = emptyMap(),
    ): HttpResponse<String> {
        val request = HttpRequest.newBuilder(URI("http://127.0.0.1:$port$path"))
        if (cookie != null) request.header("Cookie", cookie)
        headers.forEach { (name, value) -> request.header(name, value) }
        request.method(method, HttpRequest.BodyPublishers.ofString(body))
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString())
    }

    private fun sessionCookie(response: HttpResponse<String>): String =
        response
            .headers()
            .firstValue("Set-Cookie")
            .orElseThrow()
            .substringBefore(';')

    private fun sessionId(cookie: String): String = Base64.getDecoder().decode(cookie.substringAfter('=')).decodeToString()

    private fun startLogin(): Pair<String, String> {
        val login = send(LOGIN_PATH)
        val query = URI(login.headers().firstValue("Location").orElseThrow()).query
        nonce = query.substringAfter("nonce=").substringBefore('&')
        val state = URLEncoder.encode(query.substringAfter("state=").substringBefore('&'), Charsets.UTF_8)
        return sessionCookie(login) to "$CALLBACK_PATH?code=mock-code&state=$state"
    }

    private fun signIn(): String {
        val (anonymous, callback) = startLogin()
        val response = send(callback, anonymous)
        assertThat(response.headers().firstValue("Location")).hasValue("/")
        return sessionCookie(response)
    }

    private fun writeHeaders(cookie: String): Map<String, String> {
        val csrf = send(SESSION_PATH, cookie).body().substringAfter(""""csrfToken":"""").substringBefore('"')
        return mapOf("Origin" to "https://platform.invalid", "X-CSRF-Token" to csrf)
    }

    private fun failSaves() {
        val placeholder = sessions.createSession()
        doThrow(RedisConnectionFailureException("sensitive-key")).`when`(sessions).save(any<AtomicRedisSession>() ?: placeholder)
    }

    private fun failDeletes() {
        doThrow(RedisConnectionFailureException("sensitive-key")).`when`(sessions).deleteById(anyString())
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
        private const val CALLBACK_PATH = "/api/v1/auth/callback"
        private const val LOGOUT_PATH = "/api/v1/auth/logout"

        @Volatile
        private var nonce = ""

        @Volatile
        private var accessToken = ""

        private val profileChanges = AtomicInteger()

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
            server.createContext("/token") { it.issuerJson(tokens()) }
            server.createContext("/api/v1/profiles/me") {
                if (it.requestMethod == "PATCH") profileChanges.incrementAndGet()
                it.responseHeaders.set("ETag", "\"profile-2\"")
                it.issuerJson("""{"userId":"$SESSION_TEST_SUBJECT","nickname":"player"}""")
            }
            server.start()
        }

        private fun tokens(): String {
            val sid = UUID.randomUUID().toString()
            accessToken =
                signTestToken(issuer, listOf("auth-service"), signingKey, null) {
                    claim("client_id", "web-bff")
                    claim("roles", listOf("USER"))
                    claim("amr", listOf("pwd"))
                    claim("sid", sid)
                }
            val id =
                signTestToken(issuer, listOf("web-bff"), signingKey, null) {
                    claim("nonce", nonce)
                    claim("sid", sid)
                }
            return """
                {"access_token":"$accessToken","refresh_token":"mock-refresh","id_token":"$id","token_type":"Bearer","expires_in":900}
                """.trimIndent()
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
