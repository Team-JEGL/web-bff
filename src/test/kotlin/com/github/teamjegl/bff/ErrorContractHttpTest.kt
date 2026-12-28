package com.github.teamjegl.bff

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import jakarta.servlet.DispatcherType
import jakarta.servlet.Filter
import jakarta.servlet.http.HttpServletRequest
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.anyString
import org.mockito.Mockito.doThrow
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.context.TestConfiguration
import org.springframework.boot.test.system.CapturedOutput
import org.springframework.boot.test.system.OutputCaptureExtension
import org.springframework.boot.test.web.server.LocalServerPort
import org.springframework.boot.web.servlet.FilterRegistrationBean
import org.springframework.context.annotation.Bean
import org.springframework.core.Ordered
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizationRequestRepository
import org.springframework.session.web.http.SessionRepositoryFilter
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
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

private const val SESSION_PATH = "/api/v1/session"
private const val LOGIN_PATH = "/api/v1/auth/login"
private const val CALLBACK_PATH = "/api/v1/auth/callback"
private const val LOGOUT_PATH = "/api/v1/auth/logout"
private const val SENSITIVE = "sensitive-detail"
private const val PROBE = "X-Test-Probe"
private const val RECORDS = "bff:registration:*"
private const val TRACE = "0123456789abcdef0123456789abcdef"
private const val VERIFY = """{"token":"$PROOF"}"""

/**
 * Checks status, code and body members of the first-release operations over real HTTP, because the container's error
 * dispatch, which used to turn these answers into 401 or 403, does not run in MockMvc.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Testcontainers
@ExtendWith(OutputCaptureExtension::class)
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
        val revoked = issuerRevocations.get()

        val refused =
            listOf(
                "text/plain",
                "application/problem+json",
                "application/json;q=0",
                "application/json;q=0, */*;q=1",
                "*/*;q=1, application/json;q=0.0",
                "application/*;q=0, */*",
                "*/*;q=0",
                "application/json;profile=v2",
                "application/*;profile=v2, */*;q=0",
                "application/json;charset=ISO-8859-1",
            )
        for (accept in refused) {
            assertProblem(browser.send("POST", LOGOUT_PATH, "Accept" to accept), 406, "NOT_ACCEPTABLE", LOGOUT_PATH)
        }

        assertThat(issuerLogouts.get()).isEqualTo(before)
        assertThat(issuerRevocations.get()).isEqualTo(revoked)
        assertThat(browser.send("GET", SESSION_PATH).body).contains(""""authenticated":true""")
        val done = browser.send("POST", LOGOUT_PATH, "Accept" to "application/json")
        assertThat(done.status).isEqualTo(200)
        assertThat(done.body).isEqualTo("""{"redirectTo":"https://platform.invalid/"}""")
        assertThat(issuerLogouts.get()).isEqualTo(before + 1)
        assertThat(browser.send("GET", SESSION_PATH).body).contains(""""authenticated":false""")
    }

    @Test
    fun `logout accepts every range that covers JSON`() {
        val accepted =
            listOf(
                null,
                "*/*",
                "application/*",
                "application/json",
                "application/json;charset=UTF-8",
                "application/json; charset=\"utf-8\"",
                "application/json;profile=v2;q=0, */*",
                "*/*;q=0, application/json;q=0.1",
                "text/html, */*;q=0.1",
            )
        for (accept in accepted) {
            val headers = listOfNotNull(accept?.let { "Accept" to it }).toTypedArray()
            assertThat(signedIn().send("POST", LOGOUT_PATH, *headers).status).describedAs(accept).isEqualTo(200)
        }
    }

    @Test
    fun `unexpected failures answer 500 without the exception message`(output: CapturedOutput) {
        val browsers = listOf(anonymous(), signedIn())
        doThrow(IllegalStateException(SENSITIVE)).`when`(sessions).findById(anyString())
        for (browser in browsers) {
            for ((method, path) in OPERATIONS) {
                val response = browser.send(method, path)
                assertProblem(response, 500, "INTERNAL_ERROR", path)
                assertLogged(output, "UNHANDLED_FAILURE", response)
            }
        }
    }

    @Test
    fun `failure inside a handler answers 500 without the exception message`(output: CapturedOutput) {
        val browsers = listOf(Browser(null), signedIn())
        doThrow(IllegalStateException(SENSITIVE)).`when`(authorizationRequests).saveAuthorizationRequest(any(), any(), any())
        for (browser in browsers) {
            val response = browser.send("GET", LOGIN_PATH)
            assertProblem(response, 500, "INTERNAL_ERROR", LOGIN_PATH)
            assertLogged(output, "UNHANDLED_FAILURE", response)
        }
    }

    @Test
    fun `failure during the error dispatch keeps the original status`(output: CapturedOutput) {
        val browser = anonymous()
        doThrow(IllegalStateException(SENSITIVE)).`when`(sessions).findById(anyString())
        val response = browser.send("GET", "/api/v1//session")
        assertProblem(response, 400, "VALIDATION_FAILED", "/api/v1//session")
        assertLogged(output, "ERROR_DISPATCH_FAILED", response)
    }

    @Test
    fun `failure inside an async dispatch answers 500 without the exception message`(output: CapturedOutput) {
        val response = anonymous().send("GET", SESSION_PATH, PROBE to "async-failure")
        assertProblem(response, 500, "INTERNAL_ERROR", SESSION_PATH)
        assertLogged(output, "UNHANDLED_FAILURE", response)
    }

    @Test
    fun `failure after the response started closes the connection and hides the message`(output: CapturedOutput) {
        val response = exchange("GET", SESSION_PATH, mapOf(PROBE to "committed"), "", "HTTP/1.1")
        assertThat(response.status).isEqualTo(200)
        // Without the last chunk the client can tell that the body is incomplete.
        assertThat(response.body).contains("partial").doesNotContain("\r\n0\r\n", SENSITIVE)
        assertThat(output.all).contains("code=RESPONSE_ABORTED exception=java.lang.IllegalStateException").doesNotContain(SENSITIVE)
    }

    @Test
    fun `malformed relay query stays a client error`() {
        assertProblem(signedIn().send("GET", "$TAGS?query=%ZZ"), 400, "VALIDATION_FAILED", TAGS)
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
        val calls = accountCallsSeen.get()
        assertThat(browser.register(SIGNUP).status).isEqualTo(202)
        val reordered = """{"locale":"ko-KR","password":"test-private-value","email":"test@example.invalid"}"""
        assertThat(browser.register(reordered).status).isEqualTo(202)
        assertThat(accountCallsSeen.get()).isEqualTo(calls + 1)

        val changes =
            listOf("test@example.invalid" to "other@example.invalid", "test-private-value" to "other-value", "ko-KR" to "en-US")
        for ((old, new) in changes) {
            assertProblem(browser.register(SIGNUP.replace(old, new)), 422, "IDEMPOTENCY_KEY_MISMATCH", REGISTRATIONS)
        }
        assertThat(record()).doesNotContain("example.invalid", "test-private-value", ACCOUNT_KEY)
        assertThat(browser.register(SIGNUP).status).isEqualTo(202)
        assertThat(accountCallsSeen.get()).isEqualTo(calls + 1)
    }

    @Test
    fun `equal registrations from two sessions have unrelated fingerprints`() {
        assertThat(anonymous().register(SIGNUP).status).isEqualTo(202)
        assertThat(anonymous().register(SIGNUP).status).isEqualTo(202)
        val fingerprints = redisClient.keys(RECORDS).map { requireNotNull(redisClient.opsForValue().get(it)).split(':')[3] }
        assertThat(fingerprints).hasSize(2).doesNotHaveDuplicates()
    }

    @Test
    fun `a stored registration that cannot be compared is neither replayed nor called a mismatch`() {
        val browser = anonymous()
        assertThat(browser.register(SIGNUP).status).isEqualTo(202)
        val key = redisClient.keys(RECORDS).single()
        val current = record().split(':')
        val calls = accountCallsSeen.get()
        val otherKey = current.toMutableList().apply { set(2, "0".repeat(16)) }.joinToString(":")
        val otherVersion = "v0:" + current.drop(1).joinToString(":")
        val otherState = current.toMutableList().apply { set(1, "unknown") }.joinToString(":")
        val brokenFingerprint = current.toMutableList().apply { set(3, "0".repeat(63)) }.joinToString(":")
        val brokenOwner = current.dropLast(1).joinToString(":") + ":"
        val damaged = listOf(otherState, brokenFingerprint, brokenOwner)
        for (stored in listOf("accepted", "pending", "accepted:${current[3]}", otherKey, otherVersion) + damaged) {
            redisClient.opsForValue().set(key, stored)
            assertProblem(browser.register(SIGNUP), 503, "DEPENDENCY_UNAVAILABLE", REGISTRATIONS)
            assertThat(record()).isEqualTo(stored)
        }
        assertThat(accountCallsSeen.get()).isEqualTo(calls)
    }

    @Test
    fun `a request whose pending record expired cannot change the record of a later request`() {
        val late: List<Pair<Int, (HttpExchange) -> Unit>> =
            listOf(
                202 to { it.issuerJson("""{"status":"VERIFICATION_PENDING"}""", 202) },
                503 to { it.issuerJson("{}", 500) },
            )
        for ((status, answer) in late) {
            val browser = anonymous()
            var later = ""
            accountAnswer = { first ->
                accountAnswer = { it.issuerJson("""{"status":"VERIFICATION_PENDING"}""", 202) }
                redisClient.delete(redisClient.keys(RECORDS))
                assertThat(browser.register(SIGNUP).status).isEqualTo(202)
                later = record()
                answer(first)
            }
            assertThat(browser.register(SIGNUP).status).isEqualTo(status)
            assertThat(later).contains(":accepted:")
            assertThat(record()).isEqualTo(later)
            redisClient.delete(redisClient.keys(RECORDS))
        }
    }

    @Test
    fun `a registration accepted by auth-service stays pending when Redis then refuses the record`() {
        val browser = anonymous()
        val calls = accountCallsSeen.get()
        accountAnswer = {
            acl("-set")
            it.issuerJson("""{"status":"VERIFICATION_PENDING"}""", 202)
        }
        try {
            assertProblem(browser.register(SIGNUP), 503, "DEPENDENCY_UNAVAILABLE", REGISTRATIONS)
        } finally {
            acl("+set")
        }
        assertRetryAfterExpiry(browser, calls)
    }

    @Test
    fun `a lost auth-service answer blocks the key until the pending record expires`() {
        val browser = anonymous()
        val calls = accountCallsSeen.get()
        accountAnswer = { it.close() }
        assertProblem(browser.register(SIGNUP), 503, "DEPENDENCY_UNAVAILABLE", REGISTRATIONS)
        assertRetryAfterExpiry(browser, calls)
    }

    private fun assertRetryAfterExpiry(
        browser: Browser,
        calls: Int,
    ) {
        accountAnswer = { it.issuerJson("""{"status":"VERIFICATION_PENDING"}""", 202) }
        assertThat(record()).contains(":pending:")
        assertThat(redisClient.getExpire(redisClient.keys(RECORDS).single())).isBetween(1, 30)
        assertProblem(browser.register(SIGNUP), 429, "RATE_LIMITED", REGISTRATIONS)
        assertProblem(browser.register(SIGNUP.replace("ko-KR", "en-US")), 422, "IDEMPOTENCY_KEY_MISMATCH", REGISTRATIONS)
        assertThat(accountCallsSeen.get()).isEqualTo(calls + 1)
        redisClient.delete(redisClient.keys(RECORDS))
        assertThat(browser.register(SIGNUP).status).isEqualTo(202)
        assertThat(accountCallsSeen.get()).isEqualTo(calls + 2)
    }

    private fun record() = requireNotNull(redisClient.opsForValue().get(redisClient.keys(RECORDS).single()))

    private fun acl(rule: String) {
        assertThat(redis.execInContainer("redis-cli", "ACL", "SETUSER", "default", rule).stdout.trim()).isEqualTo("OK")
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
        for ((browser, denied) in listOf(anonymous() to 401, signedIn() to 403)) {
            for (path in listOf("/error?status=500", "/error/", "/error/x", "/ERROR", "/%65rror", "/error.html")) {
                assertThat(browser.send("GET", path).status).describedAs(path).isEqualTo(denied)
            }
            for (path in listOf("//error", "/error;x=1", "/./error", "/x/../error")) {
                val response = browser.send("GET", path)
                assertThat(response.status).describedAs(path).isIn(400, denied)
                assertThat(response.body).doesNotContain("INTERNAL_ERROR")
            }
        }
    }

    @Test
    fun `error path stays closed to forward and async dispatches`() {
        // The session filter does not run for a forward, so even a signed-in browser is anonymous there.
        for ((dispatch, signedInStatus) in listOf("forward" to 401, "async" to 403)) {
            for ((browser, denied) in listOf(anonymous() to 401, signedIn() to signedInStatus)) {
                val response = browser.send("GET", SESSION_PATH, PROBE to dispatch)
                assertThat(response.status).describedAs(dispatch).isEqualTo(denied)
                assertThat(response.body).contains(if (denied == 401) "BFF_SESSION_REQUIRED" else "BFF_FORBIDDEN")
            }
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

    private fun assertLogged(
        output: CapturedOutput,
        code: String,
        response: Answer,
    ) {
        val trace = mapper.readTree(response.body).path("traceId").asString()
        assertThat(output.all)
            .contains("code=$code exception=java.lang.IllegalStateException traceId=$trace")
            .doesNotContain(SENSITIVE)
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
        version: String = "HTTP/1.0",
    ): Answer =
        Socket("127.0.0.1", port).use { socket ->
            socket.soTimeout = 20_000
            val lines = headers.map { (name, value) -> "$name: $value\r\n" }.joinToString("")
            val length = body.toByteArray().size
            val head = "$method $target $version\r\nHost: 127.0.0.1\r\nConnection: close\r\n${lines}Content-Length: $length"
            socket.getOutputStream().write("$head\r\n\r\n$body".toByteArray())
            val text = socket.getInputStream().readAllBytes().decodeToString()
            val answer = text.substringBefore("\r\n\r\n").split("\r\n")
            Answer(
                answer.first().split(' ')[1].toInt(),
                answer.drop(1).map { it.substringBefore(':') to it.substringAfter(':').trim() },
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

    /** Triggers container behavior that no production path uses. It runs before every other filter. */
    @TestConfiguration(proxyBeanMethods = false)
    class Probes {
        @Bean
        fun probe() =
            FilterRegistrationBean(
                Filter { request, response, chain ->
                    when ((request as HttpServletRequest).getHeader(PROBE)) {
                        "forward" -> request.getRequestDispatcher("/error").forward(request, response)
                        "async" -> request.startAsync().dispatch("/error")
                        "async-failure" -> request.startAsync().dispatch(SESSION_PATH)
                        else -> chain.doFilter(request, response)
                    }
                },
            ).apply { order = Ordered.HIGHEST_PRECEDENCE }

        @Bean
        fun failureProbe() =
            FilterRegistrationBean(
                Filter { request, response, chain ->
                    val probe = (request as HttpServletRequest).getHeader(PROBE)
                    if (probe == "async-failure") error(SENSITIVE)
                    if (probe == "committed") {
                        response.writer.write("partial")
                        response.flushBuffer()
                        error(SENSITIVE)
                    }
                    chain.doFilter(request, response)
                },
            ).apply {
                order = SessionRepositoryFilter.DEFAULT_ORDER
                setDispatcherTypes(DispatcherType.REQUEST, DispatcherType.ASYNC)
            }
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
        private val issuerRevocations = AtomicInteger()
        private val signingKey = RSAKeyGenerator(2048).keyID("issuer").algorithm(JWSAlgorithm.RS256).generate()
        private val keyFile = Files.createTempFile("bff-test", ".jwk")
        private val serverExecutor = Executors.newCachedThreadPool()
        private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply { executor = serverExecutor }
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
            server.createContext("/revoke") {
                issuerRevocations.incrementAndGet()
                it.issuerJson("{}")
            }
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
            serverExecutor.shutdownNow()
            Files.deleteIfExists(keyFile)
        }
    }
}
