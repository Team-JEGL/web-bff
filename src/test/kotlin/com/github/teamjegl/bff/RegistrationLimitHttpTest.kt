package com.github.teamjegl.bff

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.sun.net.httpserver.HttpServer
import jakarta.servlet.http.Cookie
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.system.CapturedOutput
import org.springframework.boot.test.system.OutputCaptureExtension
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.testcontainers.containers.GenericContainer
import org.testcontainers.utility.DockerImageName
import java.net.InetSocketAddress
import java.nio.file.Files
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

private const val PROXY = "10.0.0.7"
private const val PEER = "198.51.100.10"

@AutoConfigureMockMvc
@ExtendWith(OutputCaptureExtension::class)
abstract class RegistrationLimitFixture {
    @Autowired
    protected lateinit var mvc: MockMvc

    @Autowired
    protected lateinit var redis: StringRedisTemplate

    private val csrf = Regex("""csrfToken"\s*:\s*"([^"]+)"""")

    @BeforeEach
    fun clear() {
        redis.keys("*").forEach { redis.delete(it) }
        mails.set(0)
    }

    protected inner class Browser {
        private val opened = mvc.perform(get("/api/v1/session")).andReturn().response
        private val cookie = Cookie("__Host-session", opened.getHeader("Set-Cookie")!!.substringAfter('=').substringBefore(';'))
        private val token = csrf.find(opened.contentAsString)!!.groupValues[1]

        fun send(
            path: String,
            body: String,
            peer: String,
            forwarded: List<String>,
        ): MockHttpServletResponse {
            val request =
                post(path)
                    .cookie(cookie)
                    .header("Origin", "https://platform.invalid")
                    .header("X-CSRF-Token", token)
                    .header("Idempotency-Key", ACCOUNT_KEY)
                    .contentType("application/json")
                    .content(body)
                    .with { it.apply { remoteAddr = peer } }
            forwarded.forEach { request.header("X-Forwarded-For", it) }
            return mvc.perform(request).andReturn().response
        }

        fun register(
            email: String,
            peer: String = PEER,
            vararg forwarded: String,
        ) = send(
            REGISTRATIONS,
            """{"email":"$email","password":"test-private-value","locale":"ko-KR"}""",
            peer,
            forwarded.toList(),
        )

        fun verify(peer: String = PEER) = send(VERIFICATIONS, """{"token":"$PROOF"}""", peer, emptyList())
    }

    /** Every call uses a new anonymous session. */
    protected fun register(
        email: String,
        peer: String = PEER,
        vararg forwarded: String,
    ) = Browser().register(email, peer, *forwarded)

    protected fun assertLimited(response: MockHttpServletResponse) {
        assertThat(response.status).isEqualTo(429)
        assertThat(response.getHeader("Retry-After")).isEqualTo("60")
        assertThat(response.contentType).startsWith("application/problem+json")
        assertThat(response.contentAsString.replace(Regex(""""traceId":"[0-9a-f]{32}""""), "TRACE"))
            .contains("TRACE", "\"code\":\"RATE_LIMITED\"", "\"title\":\"Too Many Requests\"", "\"status\":429")
            .doesNotContain("detail", "example.invalid")
    }

    protected fun assertUnavailable(response: MockHttpServletResponse) {
        assertThat(response.status).isEqualTo(503)
        assertThat(response.contentType).startsWith("application/problem+json")
        assertThat(response.contentAsString).contains("DEPENDENCY_UNAVAILABLE")
    }

    protected fun counter(scope: String) = redis.keys("bff:{registration-limit}:$scope:*").single()

    protected fun millisLeft(key: String) = redis.getExpire(key, TimeUnit.MILLISECONDS)

    companion object {
        internal val mails = AtomicInteger()
        internal val container: GenericContainer<*> =
            GenericContainer(DockerImageName.parse("redis:7.4-alpine")).withExposedPorts(6379).apply { start() }
        private val signingKey = RSAKeyGenerator(2048).keyID("issuer").generate()
        private val clientKey = RSAKeyGenerator(2048).keyID("test-client").algorithm(JWSAlgorithm.RS256).generate()
        private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply { executor = Executors.newCachedThreadPool() }
        private val issuer = "http://127.0.0.1:${server.address.port}"
        private val keyFile =
            Files.createTempFile("bff-limit-test", ".jwk").also {
                Files.writeString(it, clientKey.toJSONString())
                it.toFile().deleteOnExit()
            }

        init {
            server.createContext("/.well-known/openid-configuration") {
                it.issuerJson(
                    """
                    {"issuer":"$issuer","authorization_endpoint":"$issuer/authorize","token_endpoint":"$issuer/token",
                    "jwks_uri":"$issuer/jwks","revocation_endpoint":"$issuer/revoke","response_types_supported":["code"],"subject_types_supported":["public"],
                    "id_token_signing_alg_values_supported":["RS256"]}
                    """.trimIndent(),
                )
            }
            server.createContext("/jwks") { it.issuerJson(JWKSet(signingKey.toPublicJWK()).toString()) }
            server.createContext("/token") {
                val token =
                    signTestToken(issuer, listOf("auth-service"), signingKey, null) {
                        subject("web-bff")
                        claim("client_id", "web-bff")
                        claim("scope", REGISTER_SCOPE)
                    }
                it.issuerJson("""{"access_token":"$token","token_type":"Bearer","expires_in":900}""")
            }
            server.createContext("/api/v1/accounts") {
                mails.incrementAndGet()
                it.issuerJson("""{"status":"VERIFICATION_PENDING"}""", 202)
            }
            server.createContext(VERIFICATIONS) {
                it.sendResponseHeaders(204, -1)
                it.close()
            }
            server.start()
        }

        @JvmStatic
        @DynamicPropertySource
        fun properties(registry: DynamicPropertyRegistry) {
            mapOf(
                "spring.data.redis.host" to container.host,
                "spring.data.redis.port" to container.firstMappedPort,
                "bff.issuer" to issuer,
                "bff.user-service-base-url" to issuer,
                "bff.signing-jwk" to keyFile.toString(),
                "bff.browser-origin" to "https://platform.invalid",
                "bff.session-lifetime" to "8h",
                "bff.idle-timeout" to "30m",
                "bff.scopes" to "openid,auth.account:read,auth.session:manage",
                "bff.access-token-audience" to "auth-service",
                "bff.post-logout-redirect-uri" to "https://platform.invalid/",
            ).forEach { (name, value) -> registry.add(name) { value } }
        }
    }
}

@SpringBootTest(
    properties = [
        "BFF_TRUSTED_PROXIES=10.0.0.0/24,fd00::7",
        "BFF_REGISTRATION_SOURCE_LIMIT=6",
        "BFF_REGISTRATION_TOTAL_LIMIT=12",
        "BFF_VERIFICATION_SOURCE_LIMIT=12",
    ],
)
class RegistrationLimitHttpTest : RegistrationLimitFixture() {
    @Test
    fun `new sessions and spellings of one address share the email limit`(output: CapturedOutput) {
        val spellings =
            listOf(
                "Victim@example.invalid",
                " victim@example.invalid",
                "victim@example.invalid ",
                "VICTIM@EXAMPLE.INVALID",
                "\\tvictim@example.invalid",
            )
        spellings.forEachIndexed { index, email -> assertThat(register(email, "203.0.113.$index").status).isEqualTo(202) }

        assertLimited(register("victim@example.invalid", "203.0.113.200"))
        assertThat(mails.get()).isEqualTo(5)
        assertThat(register("other@example.invalid", "203.0.113.200").status).isEqualTo(202)

        val keys = redis.keys("bff:*")
        assertThat(keys).anyMatch { "registration:email" in it }
        assertThat(keys.joinToString().lowercase()).doesNotContain("victim", "example.invalid", "203.0.113")
        assertThat(output.all.lowercase()).doesNotContain("victim", "example.invalid", "203.0.113")
    }

    @Test
    fun `new sessions and addresses share the source limit whatever an untrusted client forwards`() {
        repeat(6) { assertThat(register("user$it@example.invalid", PEER, "203.0.113.$it").status).isEqualTo(202) }
        assertLimited(register("user7@example.invalid", PEER, "203.0.113.77"))
        assertThat(register("user8@example.invalid", "203.0.113.77").status).isEqualTo(202)
        assertThat(mails.get()).isEqualTo(7)
    }

    @Test
    fun `a trusted proxy identifies the client by its own last entry only`() {
        repeat(3) { assertThat(register("a$it@example.invalid", PROXY, "203.0.113.$it, $PEER").status).isEqualTo(202) }
        // The proxy may append a separate header line instead of extending the client's.
        repeat(3) { assertThat(register("b$it@example.invalid", PROXY, "203.0.113.$it", PEER).status).isEqualTo(202) }
        assertLimited(register("c@example.invalid", PROXY, "203.0.113.9, $PEER"))
        assertThat(register("d@example.invalid", PROXY, "$PEER, 203.0.113.9").status).isEqualTo(202)
        // The same client reaching the BFF directly is still the same source.
        assertLimited(register("e@example.invalid", PEER))
    }

    @Test
    fun `an unusable last entry counts against the proxy instead of trusting earlier entries`() {
        val unusable = listOf("unknown", "", "localhost", "1", "203.0.113.5:80", "999.1.1.1")
        unusable.forEachIndexed { index, last ->
            assertThat(register("u$index@example.invalid", PROXY, "203.0.113.$index, $last").status).isEqualTo(202)
        }
        assertLimited(register("u9@example.invalid", PROXY, "203.0.113.99, unknown"))
        assertLimited(register("u9@example.invalid", PROXY))
    }

    @Test
    fun `IPv6 clients share a limit per 64 bit prefix`() {
        repeat(3) { assertThat(register("a$it@example.invalid", "2001:db8:0:1::$it").status).isEqualTo(202) }
        repeat(3) { assertThat(register("b$it@example.invalid", "fd00::7", "2001:db8:0:1:$it::1").status).isEqualTo(202) }
        assertLimited(register("c@example.invalid", "2001:db8:0:1:ffff:ffff:ffff:ffff"))
        assertThat(register("c@example.invalid", "2001:db8:0:2::1").status).isEqualTo(202)
    }

    @Test
    fun `an IPv4 address and its mapped IPv6 form are one source`() {
        repeat(6) { assertThat(register("a$it@example.invalid", "::ffff:$PEER").status).isEqualTo(202) }
        assertLimited(register("b@example.invalid", PEER))
    }

    @Test
    fun `the total covers all sources and refused requests do not use it up`() {
        repeat(5) { assertThat(register("same@example.invalid", "203.0.113.$it").status).isEqualTo(202) }
        repeat(10) { assertLimited(register("same@example.invalid", "203.0.113.$it")) }
        repeat(7) { assertThat(register("user$it@example.invalid", "192.0.2.$it").status).isEqualTo(202) }
        assertLimited(register("last@example.invalid", "192.0.2.200"))
        assertThat(mails.get()).isEqualTo(12)
        assertThat(Browser().verify("192.0.2.200").status).isEqualTo(204)
    }

    @Test
    fun `concurrent requests never exceed the limit`() {
        val browsers = List(24) { Browser() }
        val statuses =
            Executors.newFixedThreadPool(12).use { pool ->
                pool
                    .invokeAll(
                        browsers.mapIndexed {
                            i,
                            browser,
                            ->
                            Callable { browser.register("race@example.invalid", "203.0.113.$i").status }
                        },
                    ).map { it.get() }
            }
        assertThat(statuses.count { it == 202 }).isEqualTo(5)
        assertThat(statuses.count { it == 429 }).isEqualTo(19)
        assertThat(mails.get()).isEqualTo(5)
    }

    @Test
    fun `verification and registration do not use each other's limits`() {
        repeat(12) { assertThat(Browser().verify().status).isEqualTo(204) }
        assertLimited(Browser().verify())
        assertThat(Browser().verify("203.0.113.1").status).isEqualTo(204)
        repeat(6) { assertThat(register("user$it@example.invalid").status).isEqualTo(202) }
        assertLimited(register("last@example.invalid"))
    }

    @Test
    fun `a replayed registration sends no mail and uses no email limit`() {
        val browser = Browser()
        repeat(8) { assertThat(browser.register("replay@example.invalid").status).isEqualTo(202) }
        assertThat(mails.get()).isEqualTo(1)
        repeat(4) { assertThat(register("replay@example.invalid").status).isEqualTo(202) }
        assertLimited(register("replay@example.invalid"))
    }

    @Test
    fun `a counter failure refuses registration`() {
        assertThat(register("user@example.invalid").status).isEqualTo(202)
        val key = redis.keys("bff:*registration:email*").single()
        redis.delete(key)
        redis.opsForList().rightPush(key, "not a counter")
        assertUnavailable(register("user@example.invalid"))
        assertThat(mails.get()).isEqualTo(1)
    }

    @Test
    fun `a Redis outage refuses registration and verification`() {
        val browser = Browser()
        val docker = container.dockerClient
        docker.pauseContainerCmd(container.containerId).exec()
        try {
            assertUnavailable(browser.register("user@example.invalid"))
            assertUnavailable(browser.verify())
        } finally {
            docker.unpauseContainerCmd(container.containerId).exec()
        }
        assertThat(mails.get()).isZero()
        assertThat(browser.register("user@example.invalid").status).isEqualTo(202)
    }

    @Test
    fun `a new counter never exists without an expiry`() {
        val browser = Browser()
        redisCli("ACL", "SETUSER", "default", "-pexpire")
        try {
            assertThat(browser.register("user@example.invalid").status).isEqualTo(202)
            assertThat(browser.verify().status).isEqualTo(204)
        } finally {
            redisCli("ACL", "SETUSER", "default", "+pexpire")
        }
        val counters = redis.keys("bff:{registration-limit}:*")
        assertThat(counters).hasSize(6)
        assertThat(counters).allMatch { millisLeft(it) > 0 }
    }

    @Test
    fun `every counter without an expiry gets one and keeps its count`() {
        val browser = Browser()
        assertThat(browser.register("user@example.invalid").status).isEqualTo(202)
        assertThat(browser.verify().status).isEqualTo(204)
        val counters = redis.keys("bff:{registration-limit}:*")
        assertThat(counters).hasSize(6)
        counters.forEach { redis.persist(it) }
        // A new idempotency key would be a new registration; dropping the replay marker has the same effect.
        redis.keys("bff:registration:*").forEach { redis.delete(it) }

        assertThat(browser.register("user@example.invalid").status).isEqualTo(202)
        assertThat(browser.verify().status).isEqualTo(204)
        assertThat(counters).allMatch { redis.opsForValue().get(it) == "2" }
        assertThat(counters).allMatch { millisLeft(it) > 0 }
        assertThat(millisLeft(counter("registration:email"))).isBetween(3_500_000, 3_600_000)
        assertThat(millisLeft(counter("registration:session"))).isBetween(50_000, 60_000)
    }

    @Test
    fun `concurrent requests keep the limit while a counter without an expiry is repaired`() {
        repeat(2) { assertThat(register("race@example.invalid", "192.0.2.$it").status).isEqualTo(202) }
        val email = counter("registration:email")
        redis.persist(email)
        val browsers = List(24) { Browser() }
        val statuses =
            Executors.newFixedThreadPool(12).use { pool ->
                pool
                    .invokeAll(
                        browsers.mapIndexed { i, browser ->
                            Callable { browser.register("race@example.invalid", "203.0.113.$i").status }
                        },
                    ).map { it.get() }
            }
        assertThat(statuses.count { it == 202 }).isEqualTo(3)
        assertThat(statuses.count { it == 429 }).isEqualTo(21)
        assertThat(mails.get()).isEqualTo(5)
        assertThat(redis.opsForValue().get(email)).isEqualTo("5")
        assertThat(millisLeft(email)).isPositive()
    }

    @ParameterizedTest
    @CsvSource(
        "registration:email, 1.5",
        "registration:email, 01",
        "registration:email, -1",
        "registration:email, many",
        "registration:email, 9223372036854775807",
        "registration:total, 1.5",
        "registration:total, 01",
        "registration:total, -1",
        "registration:total, many",
        "registration:total, 9223372036854775807",
    )
    fun `an invalid second or third counter leaves the others unchanged`(
        scope: String,
        value: String,
    ) {
        assertThat(register("user@example.invalid").status).isEqualTo(202)
        val invalid = counter(scope)
        redis.opsForValue().set(invalid, value)
        val others = listOf("source", "email", "total").map { counter("registration:$it") } - invalid
        // Repair waits too, so a refused request changes no valid counter at all.
        others.forEach { redis.persist(it) }

        assertUnavailable(register("user@example.invalid"))
        assertThat(others).allMatch { redis.opsForValue().get(it) == "1" && millisLeft(it) == -1L }
        assertThat(redis.opsForValue().get(invalid)).isEqualTo(value)
        assertThat(millisLeft(invalid)).isBetween(3_500_000, 3_600_000)
        assertThat(mails.get()).isEqualTo(1)
    }

    private fun redisCli(vararg command: String) {
        assertThat(container.execInContainer("redis-cli", *command).stdout.trim()).isEqualTo("OK")
    }
}

@SpringBootTest(
    properties = [
        "BFF_REGISTRATION_EMAIL_LIMIT=1",
        "BFF_REGISTRATION_EMAIL_WINDOW=3s",
        "BFF_REGISTRATION_SOURCE_LIMIT=4",
    ],
)
class RegistrationLimitWithoutProxyHttpTest : RegistrationLimitFixture() {
    @Test
    fun `without a trusted proxy everyone behind one address shares its limit`() {
        repeat(4) { assertThat(register("user$it@example.invalid", PROXY, "203.0.113.$it").status).isEqualTo(202) }
        assertLimited(register("last@example.invalid", PROXY, "203.0.113.99"))
        assertThat(register("last@example.invalid", PEER).status).isEqualTo(202)
    }

    @Test
    fun `the limit recovers when its window ends even while refused requests continue`() {
        assertThat(register("user@example.invalid").status).isEqualTo(202)
        assertLimited(register("user@example.invalid"))
        Thread.sleep(1500)
        assertLimited(register("user@example.invalid"))
        Thread.sleep(1800)
        assertThat(register("user@example.invalid").status).isEqualTo(202)
        assertLimited(register("user@example.invalid"))
    }

    @Test
    fun `an exhausted counter without an expiry keeps refusing for one window only`() {
        assertThat(register("user@example.invalid").status).isEqualTo(202)
        val email = counter("registration:email")
        redis.persist(email)

        assertLimited(register("user@example.invalid"))
        assertThat(redis.opsForValue().get(email)).isEqualTo("1")
        assertThat(millisLeft(email)).isBetween(1, 3000)
        Thread.sleep(1500)
        assertLimited(register("user@example.invalid"))
        Thread.sleep(1800)
        assertThat(register("user@example.invalid").status).isEqualTo(202)
        assertLimited(register("user@example.invalid"))
    }

    @Test
    fun `an invalid counter without an expiry refuses for one window only`() {
        assertThat(register("user@example.invalid").status).isEqualTo(202)
        val email = counter("registration:email")
        redis.delete(email)
        redis.opsForList().rightPush(email, "not a counter")

        assertUnavailable(register("user@example.invalid"))
        assertThat(millisLeft(email)).isBetween(1, 3000)
        Thread.sleep(1500)
        assertUnavailable(register("user@example.invalid"))
        Thread.sleep(1800)
        assertThat(register("user@example.invalid").status).isEqualTo(202)
        assertLimited(register("user@example.invalid"))
    }
}
