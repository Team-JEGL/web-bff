package com.github.teamjegl.bff

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import jakarta.servlet.http.Cookie
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.ResultActions
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.header
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import org.testcontainers.containers.GenericContainer
import org.testcontainers.junit.jupiter.Container
import org.testcontainers.junit.jupiter.Testcontainers
import org.testcontainers.utility.DockerImageName
import java.net.InetSocketAddress
import java.net.URI
import java.net.URLDecoder
import java.nio.file.Files
import java.security.MessageDigest
import java.time.Instant
import java.util.Base64
import java.util.Date

@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class SessionHttpTest(
    @param:Autowired private val mvc: MockMvc,
) {
    @Test
    fun `anonymous session sets a secure cookie and exposes a CSRF token`() {
        val response =
            mvc
                .perform(get("/api/v1/session").secure(true))
                .andExpect(status().isOk)
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.authenticated").value(false))
                .andExpect(jsonPath("$.csrfToken").isString)
                .andReturn()
                .response

        assertThat(response.getHeader("Set-Cookie"))
            .startsWith("__Host-session=")
            .contains("HttpOnly", "Secure", "Path=/", "SameSite=Lax")
            .doesNotContain("Domain=")
    }

    @Test
    fun `login starts a PKCE transaction and rejects external return addresses`() {
        val result =
            mvc
                .perform(get("/api/v1/auth/login").param("returnTo", "/me"))
                .andExpect(status().isFound)
                .andReturn()

        assertThat(result.response.redirectedUrl)
            .startsWith("$issuer/authorize?")
            .contains("code_challenge_method=S256", "state=", "nonce=")
            .doesNotContain("code_verifier", "client_assertion")

        for (returnTo in listOf("//evil.invalid", "///evil.invalid", "/%2Fevil.invalid")) {
            mvc
                .perform(get("/api/v1/auth/login").param("returnTo", returnTo))
                .andExpect(status().isBadRequest)
                .andExpect(jsonPath("$.code").value("BFF_RETURN_TO_INVALID"))
        }

        mvc
            .perform(get("/api/v1/auth/callback").param("state", "invalid").param("code", "invalid"))
            .andExpect(status().isFound)
            .andExpect(header().string("Location", "/login?error=BFF_LOGIN_FAILED"))
    }

    @Test
    fun `logout requires a session and rejects cross-origin requests`() {
        mvc
            .perform(post("/api/v1/auth/logout").header("Origin", "https://evil.invalid"))
            .andExpect(status().isForbidden)
            .andExpect(jsonPath("$.code").value("BFF_ORIGIN_NOT_ALLOWED"))

        mvc
            .perform(post("/api/v1/auth/logout").header("Origin", "https://platform.invalid"))
            .andExpect(status().isUnauthorized)
            .andExpect(jsonPath("$.code").value("BFF_SESSION_REQUIRED"))
    }

    @Test
    fun `callback rotates the session and logout validates CSRF before revoking the refresh token`() {
        val (anonymous, callback) = attemptLogin()
        val signedIn =
            cookie(
                callback
                    .andExpect(header().string("Location", "/me"))
                    .andReturn()
                    .response
                    .getHeader("Set-Cookie"),
            )
        assertThat(signedIn.value).isNotEqualTo(anonymous.value)

        mvc
            .perform(get("/api/v1/session").cookie(anonymous))
            .andExpect(jsonPath("$.authenticated").value(false))

        val session =
            mvc
                .perform(get("/api/v1/session").cookie(signedIn))
                .andExpect(jsonPath("$.authenticated").value(true))
                .andExpect(jsonPath("$.user.userId").value(SUBJECT))
                .andExpect(jsonPath("$.user.roles[0]").value("USER"))
                .andExpect(jsonPath("$.user.mfaAuthenticated").value(true))
                .andReturn()
                .response.contentAsString
        val csrf = Regex(""""csrfToken"\s*:\s*"([^"]+)"""").find(session)!!.groupValues[1]
        assertThat(session).doesNotContain("mock-refresh", "accessToken", "idToken")

        assertInvalidCsrf(signedIn, csrf)
        val logout =
            mvc
                .perform(
                    post("/api/v1/auth/logout")
                        .cookie(signedIn)
                        .header("Sec-Fetch-Site", "same-origin")
                        .header("X-CSRF-Token", csrf),
                ).andExpect(status().isOk)
                .andExpect(jsonPath("$.redirectTo").isString)
                .andReturn()
                .response
        assertThat(logout.contentAsString).contains("client_id=web-bff", "post_logout_redirect_uri=").doesNotContain("id_token_hint")
        assertThat(logout.getHeader("Set-Cookie")).contains("Max-Age=0")
        assertThat(revoked).isEqualTo("mock-refresh")

        mvc
            .perform(get("/api/v1/session").cookie(signedIn))
            .andExpect(jsonPath("$.authenticated").value(false))
    }

    @Test
    fun `callback rejects a string audience even when it is signed by the issuer`() {
        val (_, callback) = attemptLogin("auth-service")
        callback.andExpect(header().string("Location", "/login?error=BFF_LOGIN_FAILED"))
    }

    private fun assertInvalidCsrf(
        signedIn: Cookie,
        csrf: String,
    ) {
        for (headerValue in listOf("", "wrong-token")) {
            mvc
                .perform(
                    post("/api/v1/auth/logout")
                        .cookie(signedIn)
                        .header("Origin", "https://platform.invalid")
                        .header("X-CSRF-Token", headerValue)
                        .param("_csrf", csrf),
                ).andExpect(status().isForbidden)
                .andExpect(jsonPath("$.code").value("BFF_CSRF_INVALID"))
        }
        mvc
            .perform(
                post("/api/v1/auth/logout")
                    .cookie(signedIn)
                    .header("Origin", "https://platform.invalid")
                    .param("_csrf", csrf),
            ).andExpect(status().isForbidden)
            .andExpect(jsonPath("$.code").value("BFF_CSRF_INVALID"))
    }

    private fun attemptLogin(audience: Any = listOf("auth-service")): Pair<Cookie, ResultActions> {
        val login =
            mvc
                .perform(get("/api/v1/auth/login").param("returnTo", "/me"))
                .andExpect(status().isFound)
                .andReturn()
                .response
        val anonymous = cookie(login.getHeader("Set-Cookie"))
        val authorization = form(URI.create(requireNotNull(login.redirectedUrl)).rawQuery)
        nonce = authorization.getValue("nonce")
        challenge = authorization.getValue("code_challenge")
        accessAudience = audience

        val callback =
            mvc
                .perform(
                    get("/api/v1/auth/callback")
                        .cookie(anonymous)
                        .param("state", authorization.getValue("state"))
                        .param("code", "mock-code"),
                ).andExpect(status().isFound)
        return anonymous to callback
    }

    private fun cookie(header: String?): Cookie = Cookie("__Host-session", requireNotNull(header).substringAfter('=').substringBefore(';'))

    class RedisContainer : GenericContainer<RedisContainer>(DockerImageName.parse("redis:7.4-alpine"))

    companion object {
        private const val SUBJECT = "01a22161-fe80-7000-8000-00000000a001"

        @Volatile
        private lateinit var nonce: String

        @Volatile
        private lateinit var challenge: String

        @Volatile
        private lateinit var accessAudience: Any

        @Volatile
        private var revoked: String? = null

        private val signingKey = RSAKeyGenerator(2048).keyID("issuer").generate()
        private val assertionKey = RSAKeyGenerator(2048).keyID("test-client").algorithm(JWSAlgorithm.RS256).generate()

        @Container
        @JvmField
        val redis = RedisContainer().withExposedPorts(6379)

        private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        private val issuer = "http://127.0.0.1:${server.address.port}"
        private val keyFile = Files.createTempFile("bff-test", ".jwk")

        init {
            Files.writeString(keyFile, assertionKey.toJSONString())
            server.createContext("/.well-known/openid-configuration") { exchange ->
                val metadata =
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
                    """.trimIndent().toByteArray()
                exchange.responseHeaders.set("Content-Type", "application/json")
                exchange.sendResponseHeaders(200, metadata.size.toLong())
                exchange.responseBody.use { it.write(metadata) }
            }
            server.createContext("/jwks") { it.json(JWKSet(signingKey.toPublicJWK()).toString()) }
            server.createContext("/token", ::exchangeCode)
            server.createContext("/revoke", ::revokeRefresh)
            server.start()
        }

        private fun form(data: String): Map<String, String> =
            data.split('&').associate {
                val (name, value) = it.split('=', limit = 2)
                name to URLDecoder.decode(value, Charsets.UTF_8)
            }

        private fun validAssertion(fields: Map<String, String>): Boolean {
            val assertion = SignedJWT.parse(fields.getValue("client_assertion"))
            return assertion.jwtClaimsSet.issuer == "web-bff" &&
                assertion.jwtClaimsSet.subject == "web-bff" &&
                "$issuer/token" in assertion.jwtClaimsSet.audience &&
                assertion.verify(RSASSAVerifier(assertionKey.toRSAPublicKey()))
        }

        private fun exchangeCode(exchange: HttpExchange) {
            val fields = form(exchange.requestBody.bufferedReader().use { it.readText() })
            val verifier = fields.getValue("code_verifier")
            val digest = MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray())
            val pkce = Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
            if (fields["code"] != "mock-code" || pkce != challenge || !validAssertion(fields)) {
                exchange.json("""{"error":"invalid_grant"}""", 400)
                return
            }
            val id = token(listOf("web-bff")) { claim("nonce", nonce) }
            val access =
                token(accessAudience) {
                    claim("client_id", "web-bff")
                    claim("roles", listOf("USER"))
                    claim("amr", listOf("pwd", "mfa"))
                    claim("sid", "mock-sid")
                }
            exchange.json(
                """
                {
                  "access_token": "$access",
                  "refresh_token": "mock-refresh",
                  "id_token": "$id",
                  "scope": "openid auth.account:read",
                  "token_type": "Bearer",
                  "expires_in": 900
                }
                """.trimIndent(),
            )
        }

        private fun revokeRefresh(exchange: HttpExchange) {
            val fields = form(exchange.requestBody.bufferedReader().use { it.readText() })
            if (validAssertion(fields)) revoked = fields["token"]
            exchange.json("{}", if (revoked != null) 200 else 400)
        }

        private fun token(
            audience: Any,
            claims: JWTClaimsSet.Builder.() -> Unit,
        ): String {
            val now = Instant.now()
            val payload =
                JWTClaimsSet
                    .Builder()
                    .issuer(issuer)
                    .subject(SUBJECT)
                    .issueTime(Date.from(now))
                    .expirationTime(Date.from(now.plusSeconds(900)))
                    .apply(claims)
                    .build()
            val signed =
                JWSObject(
                    JWSHeader.Builder(JWSAlgorithm.RS256).keyID(signingKey.keyID).build(),
                    Payload(payload.toJSONObject() + ("aud" to audience)),
                )
            signed.sign(RSASSASigner(signingKey))
            return signed.serialize()
        }

        private fun HttpExchange.json(
            body: String,
            status: Int = 200,
        ) {
            val bytes = body.toByteArray()
            responseHeaders.set("Content-Type", "application/json")
            sendResponseHeaders(status, bytes.size.toLong())
            responseBody.use { it.write(bytes) }
        }

        @JvmStatic
        @DynamicPropertySource
        fun properties(registry: DynamicPropertyRegistry) {
            mapOf(
                "spring.data.redis.host" to { redis.host },
                "spring.data.redis.port" to { redis.firstMappedPort },
                "bff.issuer" to { issuer },
                "bff.signing-jwk" to { keyFile.toString() },
                "bff.browser-origin" to { "https://platform.invalid" },
                "bff.session-lifetime" to { "8h" },
                "bff.idle-timeout" to { "30m" },
                "bff.scopes" to { "openid,auth.account:read" },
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
