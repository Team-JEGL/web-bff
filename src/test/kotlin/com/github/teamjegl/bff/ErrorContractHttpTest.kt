package com.github.teamjegl.bff

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.anyString
import org.mockito.Mockito.doThrow
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.web.server.LocalServerPort
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizationRequestRepository
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean
import org.testcontainers.containers.GenericContainer
import org.testcontainers.junit.jupiter.Container
import org.testcontainers.junit.jupiter.Testcontainers
import org.testcontainers.utility.DockerImageName
import tools.jackson.databind.ObjectMapper
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.net.URLEncoder
import java.nio.file.Files
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger

private const val SESSION_PATH = "/api/v1/session"
private const val LOGIN_PATH = "/api/v1/auth/login"
private const val CALLBACK_PATH = "/api/v1/auth/callback"
private const val LOGOUT_PATH = "/api/v1/auth/logout"
private const val SENSITIVE = "sensitive-detail"
private const val TRACE = "0123456789abcdef0123456789abcdef"
private const val VERIFY = """{"token":"$PROOF"}"""

/**
 * Checks status, code and body members of the first-release operations over real HTTP, because the container's error
 * dispatch, which used to turn these answers into 401 or 403, does not run in MockMvc.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Testcontainers
class ErrorContractHttpTest(
    @param:LocalServerPort private val port: Int,
    @param:Autowired private val mapper: ObjectMapper,
    @param:Autowired private val redisClient: StringRedisTemplate,
) {
    @MockitoSpyBean
    private lateinit var sessions: AtomicRedisSessionRepository

    @MockitoSpyBean
    private lateinit var authorizationRequests: HttpSessionOAuth2AuthorizationRequestRepository

    @BeforeEach
    fun reset() {
        redisClient.keys("bff:*").forEach { redisClient.delete(it) }
        accountAnswer = { it.issuerJson("""{"status":"VERIFICATION_PENDING"}""", 202) }
        profileAnswer = null
    }

    @Test
    fun `unsupported methods answer 405 with Allow`() {
        for (browser in listOf(anonymous(), signedIn())) {
            for (path in listOf(SESSION_PATH, LOGIN_PATH)) {
                for (method in listOf("POST", "PUT", "PATCH", "DELETE")) {
                    val response = browser.send(method, path)
                    assertProblem(response, 405, "METHOD_NOT_ALLOWED", path)
                    assertThat(response.header("Allow")).contains("GET").doesNotContain(method)
                }
                val trace = browser.send("TRACE", path)
                assertProblem(trace, 405, "METHOD_NOT_ALLOWED", path)
                assertThat(trace.header("Allow")).contains("GET").doesNotContain("TRACE")
            }
        }
    }

    @Test
    fun `unacceptable session response answers 406`() {
        for (browser in listOf(anonymous(), signedIn())) {
            for (accept in listOf("text/plain", "not a media type")) {
                assertProblem(browser.send("GET", SESSION_PATH, "Accept" to accept), 406, "NOT_ACCEPTABLE", SESSION_PATH)
            }
        }
    }

    @Test
    fun `malformed query encoding answers 400 on login and callback`() {
        for (browser in listOf(Browser(null), anonymous(), signedIn())) {
            for (value in listOf("%ZZ", "%", "%FF")) {
                assertProblem(browser.send("GET", "$LOGIN_PATH?returnTo=$value"), 400, "BFF_RETURN_TO_INVALID", LOGIN_PATH)
                assertProblem(browser.send("GET", "$CALLBACK_PATH?code=a&state=$value"), 400, "VALIDATION_FAILED", CALLBACK_PATH)
            }
            assertProblem(browser.send("GET", "$LOGIN_PATH?returnTo=//evil.invalid"), 400, "BFF_RETURN_TO_INVALID", LOGIN_PATH)
            val rejected = browser.send("GET", "$CALLBACK_PATH?code=a&state=unknown")
            assertThat(rejected.status).isEqualTo(302)
            assertThat(rejected.header("Location")).isEqualTo(LOGIN_FAILED)
        }
    }

    @Test
    fun `logout refuses an unacceptable response before ending the session`() {
        val browser = signedIn()
        val before = issuerLogouts.get()

        for (accept in listOf("text/plain", "application/problem+json")) {
            assertProblem(browser.send("POST", LOGOUT_PATH, "Accept" to accept), 406, "NOT_ACCEPTABLE", LOGOUT_PATH)
        }

        assertThat(issuerLogouts.get()).isEqualTo(before)
        assertThat(browser.send("GET", SESSION_PATH).body).contains(""""authenticated":true""")
        val done = browser.send("POST", LOGOUT_PATH, "Accept" to "application/json")
        assertThat(done.status).isEqualTo(200)
        assertThat(done.body).isEqualTo("""{"redirectTo":"https://platform.invalid/"}""")
        assertThat(issuerLogouts.get()).isEqualTo(before + 1)
        assertThat(browser.send("GET", SESSION_PATH).body).contains(""""authenticated":false""")
    }

    @Test
    fun `unexpected failures answer 500 without the exception message`() {
        val browsers = listOf(anonymous(), signedIn())
        doThrow(IllegalStateException(SENSITIVE)).`when`(sessions).findById(anyString())
        for (browser in browsers) {
            for ((method, path) in OPERATIONS) {
                assertProblem(browser.send(method, path), 500, "INTERNAL_ERROR", path)
            }
        }
    }

    @Test
    fun `failure inside a handler answers 500 without the exception message`() {
        val browsers = listOf(Browser(null), signedIn())
        doThrow(IllegalStateException(SENSITIVE)).`when`(authorizationRequests).saveAuthorizationRequest(any(), any(), any())
        for (browser in browsers) assertProblem(browser.send("GET", LOGIN_PATH), 500, "INTERNAL_ERROR", LOGIN_PATH)
    }

    @Test
    fun `downstream 500 keeps only the verified code type and trace`() {
        val browser = signedIn()
        profileAnswer = {
            it.issuerJson(
                """
                {"type":"urn:team-jegl:problem:storage-failed","title":"$SENSITIVE","status":500,"code":"STORAGE_FAILED",
                "traceId":"$TRACE","instance":"/internal/profile","detail":"$SENSITIVE","extra":"$SENSITIVE"}
                """.trimIndent(),
                500,
                "application/problem+json",
            )
        }
        for (method in listOf("GET", "PATCH")) {
            val response = browser.send(method, PROFILE_PATH, "Content-Type" to MERGE_PATCH, body = """{"bio":null}""")
            assertProblem(response, 500, "STORAGE_FAILED", PROFILE_PATH)
            assertThat(response.body).contains(TRACE)
        }
        profileAnswer = { it.issuerJson(SENSITIVE, 500, "text/plain") }
        assertProblem(browser.send("GET", PROFILE_PATH), 503, "DEPENDENCY_UNAVAILABLE", PROFILE_PATH)
    }

    @Test
    fun `profile keeps its success, input and session answers`() {
        val browser = signedIn()
        assertThat(browser.send("GET", PROFILE_PATH).status).isEqualTo(200)
        val patched = browser.send("PATCH", PROFILE_PATH, "Content-Type" to MERGE_PATCH, body = """{"bio":null}""")
        assertThat(patched.status).isEqualTo(200)
        for (type in listOf("application/json", "text/plain", "broken")) {
            val response = browser.send("PATCH", PROFILE_PATH, "Content-Type" to type, body = """{"bio":null}""")
            assertProblem(response, 415, "UNSUPPORTED_MEDIA_TYPE", PROFILE_PATH)
        }
        val empty = browser.send("PATCH", PROFILE_PATH, "Content-Type" to MERGE_PATCH)
        assertProblem(empty, 400, "VALIDATION_FAILED", PROFILE_PATH)

        for (method in listOf("GET", "PATCH")) {
            assertProblem(anonymous().send(method, PROFILE_PATH), 401, "BFF_SESSION_REQUIRED", PROFILE_PATH)
        }
    }

    @Test
    fun `registration reports a reused key with another request as 422`() {
        val browser = anonymous()
        assertThat(browser.register(SIGNUP).status).isEqualTo(202)
        val reordered = """{"locale":"ko-KR","password":"test-private-value","email":"test@example.invalid"}"""
        assertThat(browser.register(reordered).status).isEqualTo(202)
        val calls = accountCallsSeen.get()

        val changes =
            listOf("test@example.invalid" to "other@example.invalid", "test-private-value" to "other-value", "ko-KR" to "en-US")
        for ((old, new) in changes) {
            assertProblem(browser.register(SIGNUP.replace(old, new)), 422, "IDEMPOTENCY_KEY_MISMATCH", REGISTRATIONS)
        }
        assertThat(accountCallsSeen.get()).isEqualTo(calls)
        val stored = redisClient.keys("bff:registration:*").map { redisClient.opsForValue().get(it) }
        assertThat(stored.joinToString()).doesNotContain("example.invalid", "test-private-value")
        assertThat(browser.register(SIGNUP).status).isEqualTo(202)
    }

    @Test
    fun `registration maps the auth-service 422 only for a key mismatch`() {
        accountAnswer = { it.issuerJson("""{"code":"IDEMPOTENCY_KEY_MISMATCH","detail":"$SENSITIVE"}""", 422, "application/problem+json") }
        assertProblem(anonymous().register(SIGNUP), 422, "IDEMPOTENCY_KEY_MISMATCH", REGISTRATIONS)
        for (body in listOf("""{"code":"OTHER_CODE"}""", SENSITIVE)) {
            accountAnswer = { it.issuerJson(body, 422, "application/problem+json") }
            assertProblem(anonymous().register(SIGNUP), 503, "DEPENDENCY_UNAVAILABLE", REGISTRATIONS)
        }
    }

    @Test
    fun `account operations keep their input and access answers`() {
        val browser = anonymous()
        assertThat(browser.send("POST", VERIFICATIONS, JSON, body = VERIFY).status).isEqualTo(204)
        val wrong = browser.send("POST", VERIFICATIONS, JSON, body = """{"token":"wrong-proof-value"}""")
        assertProblem(wrong, 400, "AUTH_VERIFICATION_TOKEN_INVALID", VERIFICATIONS)
        for (type in listOf("text/plain", "multipart/form-data", "multipart/form-data; boundary=x")) {
            for (path in listOf(REGISTRATIONS, VERIFICATIONS)) {
                assertProblem(browser.send("POST", path, "Content-Type" to type, body = VERIFY), 400, "VALIDATION_FAILED", path)
            }
        }
        for (path in listOf(REGISTRATIONS, VERIFICATIONS)) {
            assertProblem(signedIn().send("POST", path, JSON, body = VERIFY), 403, "BFF_FORBIDDEN", path)
        }
    }

    @Test
    fun `authentication and authorization failures stay 401 and 403`() {
        assertProblem(anonymous().send("POST", LOGOUT_PATH), 401, "BFF_SESSION_REQUIRED", LOGOUT_PATH)
        for (browser in listOf(anonymous(), signedIn())) {
            for ((method, path) in OPERATIONS.filter { it.first != "GET" }) {
                val foreign = browser.send(method, path, "Origin" to "https://evil.invalid")
                assertProblem(foreign, 403, "BFF_ORIGIN_NOT_ALLOWED", path)
                if (path == LOGOUT_PATH && !browser.authenticated) continue
                for (token in listOf("", "wrong")) {
                    assertProblem(browser.send(method, path, "X-CSRF-Token" to token), 403, "BFF_CSRF_INVALID", path)
                }
            }
        }
    }

    @Test
    fun `error path stays closed to external requests`() {
        for (method in listOf("GET", "POST")) {
            assertProblem(anonymous().send(method, "/error"), 401, "BFF_SESSION_REQUIRED", "/error")
            assertProblem(signedIn().send(method, "/error"), 403, "BFF_FORBIDDEN", "/error")
        }
    }

    @Test
    fun `requests refused by the firewall answer 400`() {
        for (browser in listOf(Browser(null), signedIn())) {
            assertProblem(browser.send("GET", "/api/v1//session"), 400, "VALIDATION_FAILED", "/api/v1//session")
            assertProblem(browser.send("FOO", SESSION_PATH), 400, "VALIDATION_FAILED", SESSION_PATH)
        }
    }

    private fun assertProblem(
        response: Answer,
        status: Int,
        code: String,
        path: String,
    ) {
        assertThat(response.status).describedAs("$path ${response.body}").isEqualTo(status)
        assertThat(response.header("Content-Type")).startsWith("application/problem+json")
        assertThat(response.headers.filter { it.first.equals("Cache-Control", true) }.map { it.second }).containsExactly("no-store")
        assertThat(response.headers.toString()).doesNotContain(SENSITIVE)
        // A TRACE answer has no visible difference in members, so one exact check covers every status.
        val problem = mapper.readTree(response.body)
        assertThat(problem.propertyNames()).containsExactlyInAnyOrder("type", "title", "status", "instance", "code", "traceId")
        assertThat(problem.path("type").asString()).isEqualTo("urn:team-jegl:problem:${code.lowercase().replace('_', '-')}")
        assertThat(problem.path("title").asString()).isNotBlank().doesNotContain(SENSITIVE)
        if (status == 500) assertThat(problem.path("title").asString()).isEqualTo("Internal Server Error")
        assertThat(problem.path("status").asInt()).isEqualTo(status)
        assertThat(problem.path("instance").asString()).isEqualTo(path)
        assertThat(problem.path("code").asString()).isEqualTo(code)
        assertThat(problem.path("traceId").asString()).matches("[0-9a-f]{32}")
    }

    private class Answer(
        val status: Int,
        val headers: List<Pair<String, String>>,
        val body: String,
    ) {
        fun header(name: String): String? = headers.firstOrNull { it.first.equals(name, true) }?.second
    }

    private inner class Browser(
        private val cookie: String?,
        val authenticated: Boolean = false,
    ) {
        private val csrf =
            cookie?.let { exchange("GET", SESSION_PATH, mapOf("Cookie" to it), "") }?.let {
                mapper.readTree(it.body).path("csrfToken").asString()
            }

        /** Sends valid Origin and CSRF headers unless the caller overrides them. */
        fun send(
            method: String,
            target: String,
            vararg headers: Pair<String, String>,
            body: String = "",
        ): Answer {
            val defaults =
                listOfNotNull(
                    "Origin" to "https://platform.invalid",
                    cookie?.let { "Cookie" to it },
                    csrf?.let { "X-CSRF-Token" to it },
                )
            return exchange(method, target, defaults.toMap() + headers, body)
        }

        fun register(body: String) = send("POST", REGISTRATIONS, JSON, "Idempotency-Key" to ACCOUNT_KEY, body = body)
    }

    // java.net.http refuses malformed targets, so requests are written by hand.
    private fun exchange(
        method: String,
        target: String,
        headers: Map<String, String>,
        body: String,
    ): Answer =
        Socket("127.0.0.1", port).use { socket ->
            socket.soTimeout = 20_000
            val lines = headers.map { (name, value) -> "$name: $value\r\n" }.joinToString("")
            val length = body.toByteArray().size
            socket
                .getOutputStream()
                .write(
                    "$method $target HTTP/1.0\r\nHost: 127.0.0.1\r\n${lines}Content-Length: $length\r\n\r\n$body".toByteArray(),
                )
            val text = socket.getInputStream().readAllBytes().decodeToString()
            val head = text.substringBefore("\r\n\r\n").split("\r\n")
            Answer(
                head.first().split(' ')[1].toInt(),
                head.drop(1).map { it.substringBefore(':') to it.substringAfter(':').trim() },
                text.substringAfter("\r\n\r\n"),
            )
        }

    private fun cookieOf(answer: Answer) = requireNotNull(answer.header("Set-Cookie")).substringBefore(';')

    private fun anonymous() = Browser(cookieOf(exchange("GET", SESSION_PATH, emptyMap(), "")))

    private fun signedIn(): Browser {
        val login = exchange("GET", LOGIN_PATH, emptyMap(), "")
        val query = URI(requireNotNull(login.header("Location"))).query
        nonce = query.substringAfter("nonce=").substringBefore('&')
        val state = URLEncoder.encode(query.substringAfter("state=").substringBefore('&'), Charsets.UTF_8)
        val callback =
            exchange("GET", "$CALLBACK_PATH?code=mock-code&state=$state", mapOf("Cookie" to cookieOf(login)), "")
        assertThat(callback.header("Location")).isEqualTo("/")
        return Browser(cookieOf(callback), true)
    }

    class RedisContainer : GenericContainer<RedisContainer>(DockerImageName.parse("redis:7.4-alpine"))

    companion object {
        private val JSON = "Content-Type" to "application/json"
        private val OPERATIONS =
            listOf(
                "GET" to SESSION_PATH,
                "GET" to LOGIN_PATH,
                "GET" to CALLBACK_PATH,
                "POST" to LOGOUT_PATH,
                "POST" to REGISTRATIONS,
                "POST" to VERIFICATIONS,
                "GET" to PROFILE_PATH,
                "PATCH" to PROFILE_PATH,
            )

        @Volatile
        private var nonce = ""

        @Volatile
        private var accountAnswer: (HttpExchange) -> Unit = {}

        @Volatile
        private var profileAnswer: ((HttpExchange) -> Unit)? = null

        private val accountCallsSeen = AtomicInteger()
        private val issuerLogouts = AtomicInteger()
        private val signingKey = RSAKeyGenerator(2048).keyID("issuer").algorithm(JWSAlgorithm.RS256).generate()
        private val keyFile = Files.createTempFile("bff-test", ".jwk")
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
                    {"issuer":"$issuer","authorization_endpoint":"$issuer/authorize","token_endpoint":"$issuer/token",
                    "jwks_uri":"$issuer/jwks","revocation_endpoint":"$issuer/revoke","response_types_supported":["code"],
                    "subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]}
                    """.trimIndent(),
                )
            }
            server.createContext("/jwks") { it.issuerJson(JWKSet(signingKey.toPublicJWK()).toString()) }
            server.createContext("/revoke") { it.issuerJson("{}") }
            server.createContext("/token") { exchange ->
                val form = exchange.requestBody.bufferedReader().use { it.readText() }
                exchange.issuerJson(if ("client_credentials" in form) serviceToken() else userTokens())
            }
            server.createContext("/api/v1/sessions/") {
                issuerLogouts.incrementAndGet()
                it.sendResponseHeaders(204, -1)
                it.close()
            }
            server.createContext("/api/v1/accounts") {
                accountCallsSeen.incrementAndGet()
                accountAnswer(it)
            }
            server.createContext(VERIFICATIONS) { exchange ->
                if (PROOF in exchange.requestBody.bufferedReader().use { it.readText() }) {
                    exchange.sendResponseHeaders(204, -1)
                    exchange.close()
                } else {
                    exchange.issuerJson("""{"code":"AUTH_VERIFICATION_TOKEN_INVALID","detail":"$SENSITIVE"}""", 400)
                }
            }
            server.createContext("/api/v1/profiles/me") {
                it.responseHeaders.set("ETag", "\"profile-1\"")
                profileAnswer?.invoke(it) ?: it.issuerJson("""{"userId":"$SESSION_TEST_SUBJECT","nickname":"player"}""")
            }
            server.start()
        }

        private fun serviceToken(): String {
            val token =
                signTestToken(issuer, listOf("auth-service"), signingKey, null) {
                    subject("web-bff")
                    claim("client_id", "web-bff")
                    claim("scope", REGISTER_SCOPE)
                }
            return """{"access_token":"$token","token_type":"Bearer","expires_in":900}"""
        }

        private fun userTokens(): String {
            val sid = "01a22161-fe80-7000-8000-" + UUID.randomUUID().toString().takeLast(12)
            val access =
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
            return """{"access_token":"$access","refresh_token":"mock-refresh","id_token":"$id","token_type":"Bearer","expires_in":900}"""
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
