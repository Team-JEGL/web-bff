package com.github.teamjegl.bff

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import jakarta.servlet.http.Cookie
import org.assertj.core.api.Assertions.assertThat
import org.hamcrest.Matchers.matchesPattern
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import org.mockito.ArgumentMatchers.any
import org.mockito.Mockito.doReturn
import org.mockito.Mockito.doThrow
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.system.CapturedOutput
import org.springframework.boot.test.system.OutputCaptureExtension
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc
import org.springframework.data.redis.RedisConnectionFailureException
import org.springframework.http.HttpMethod
import org.springframework.http.MediaType
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository
import org.springframework.security.oauth2.core.OAuth2AccessToken
import org.springframework.security.oauth2.core.oidc.user.OidcUser
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean
import org.springframework.test.json.JsonCompareMode
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.ResultActions
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.content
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
import java.util.Collections
import java.util.Date
import java.util.HexFormat
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
@ExtendWith(OutputCaptureExtension::class)
class SessionHttpTest(
    @param:Autowired override val mvc: MockMvc,
    @param:Autowired private val registration: ClientRegistration,
) : ProfileImageHttpTests {
    @MockitoSpyBean
    private lateinit var revocations: SessionRevocations

    @MockitoSpyBean
    private lateinit var authorizedClients: HttpSessionOAuth2AuthorizedClientRepository

    @MockitoSpyBean
    private lateinit var sessionLock: ProfileSessionLock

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
                .expectProblem(400, "BFF_RETURN_TO_INVALID", "/api/v1/auth/login")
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
            .expectProblem(403, "BFF_ORIGIN_NOT_ALLOWED", "/api/v1/auth/logout")

        mvc
            .perform(post("/api/v1/auth/logout").header("Origin", "https://platform.invalid"))
            .expectProblem(401, "BFF_SESSION_REQUIRED", "/api/v1/auth/logout")
    }

    @Test
    fun `origin validation applies to unsafe methods beyond logout`() {
        for (method in listOf(HttpMethod.POST, HttpMethod.PUT, HttpMethod.PATCH, HttpMethod.DELETE)) {
            mvc
                .perform(
                    request(method, "/api/v1/session")
                        .header("Origin", "https://evil.invalid")
                        .header("Sec-Fetch-Site", "same-origin"),
                ).expectProblem(403, "BFF_ORIGIN_NOT_ALLOWED", "/api/v1/session")
        }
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

    override fun imageLogin(
        audience: List<String>,
        scope: String,
    ): Cookie {
        imageScope = scope
        val callback = attemptLogin(audience).second
        return cookie(callback.andReturn().response.getHeader("Set-Cookie"))
    }

    override fun withImageServer(
        handler: (HttpExchange) -> Unit,
        test: () -> Unit,
    ) {
        val context = server.createContext(IMAGE_PATH, handler)
        try {
            test()
        } finally {
            server.removeContext(context)
            imageScope = null
            refreshFault = null
        }
    }

    override fun imageRefreshCount() = refreshCalls

    override fun dropImageScope() {
        imageScope = null
    }

    override fun changeImageSubject() {
        refreshFault = RefreshFault.WRONG_SUBJECT
    }

    override fun verifyImageToken(token: String) {
        val jwt = SignedJWT.parse(token)
        assertThat(jwt.verify(RSASSAVerifier(signingKey.toRSAPublicKey()))).isTrue()
        assertThat(jwt.jwtClaimsSet.subject).isEqualTo(SUBJECT)
    }

    @Test
    fun `profile reads and patches use the server token and pass entity tags`() {
        val signedIn =
            cookie(
                attemptLogin()
                    .second
                    .andReturn()
                    .response
                    .getHeader("Set-Cookie"),
            )
        val csrf = profileCsrf(signedIn)
        mvc
            .perform(get(PROFILE_PATH).cookie(signedIn).header("Authorization", "Bearer browser").param("userId", "ignored"))
            .andExpect(status().isOk)
            .andExpect(header().string("ETag", "\"profile-1\""))
            .andExpect(header().string("Cache-Control", "no-store"))
            .andExpect(header().doesNotExist("Authorization"))
            .andExpect(header().doesNotExist("Set-Cookie"))
            .andExpect(jsonPath("$.accessToken").doesNotExist())

        val change =
            patch(PROFILE_PATH)
                .cookie(signedIn)
                .header("Sec-Fetch-Site", "same-origin")
                .header("If-Match", "\"profile-1\"")
                .contentType("application/merge-patch+json")
                .content("""{"bio":null}""")
                .param("_csrf", csrf)
        mvc.perform(change).expectProblem(403, "BFF_CSRF_INVALID", PROFILE_PATH)
        mvc
            .perform(change.header("X-CSRF-Token", csrf))
            .andExpect(status().isOk)
            .andExpect(header().string("ETag", "\"profile-1\""))
        val conflict = mvc.perform(change.header("If-Match", "\"old\""))
        conflict
            .andExpect(jsonPath("$.traceId").value("0123456789abcdef0123456789abcdef"))
            .expectProblem(412, "PRECONDITION_FAILED", PROFILE_PATH)
        mvc.perform(get(PROFILE_PATH)).expectProblem(401, "BFF_SESSION_REQUIRED", PROFILE_PATH)
    }

    @Test
    fun `profile GET forwards contract 403 404 and 5xx Problems and requires an ETag on success`() {
        val callback = attemptLogin().second
        val signedIn = cookie(callback.andReturn().response.getHeader("Set-Cookie"))
        try {
            for (status in listOf(403, 404, 500, 502, 503)) {
                val code = profileCode(status)
                profileStatus = status
                mvc
                    .perform(get(PROFILE_PATH).cookie(signedIn))
                    .andExpect(jsonPath("$.traceId").value("0123456789abcdef0123456789abcdef"))
                    .expectProblem(status, code, PROFILE_PATH)
            }
            profileStatus = 200
            mvc
                .perform(get(PROFILE_PATH).cookie(signedIn))
                .expectProblem(503, "DEPENDENCY_UNAVAILABLE", PROFILE_PATH)
        } finally {
            profileStatus = null
        }
    }

    @Test
    fun `profile refreshes before expiry and stores the rotated token for logout`() {
        val callback = attemptLogin(accessLifetime = 1).second
        val signedIn = cookie(callback.andReturn().response.getHeader("Set-Cookie"))
        mvc.perform(get(PROFILE_PATH).cookie(signedIn)).andExpect(status().isOk)
        val csrf = profileCsrf(signedIn)
        mvc
            .perform(
                post("/api/v1/auth/logout")
                    .cookie(signedIn)
                    .header("Sec-Fetch-Site", "same-origin")
                    .header("X-CSRF-Token", csrf),
            ).andExpect(status().isOk)
        assertThat(revoked).isEqualTo("mock-rotated-refresh")
    }

    @Test
    fun `profile retries a downstream 401 once and keeps the session if still unauthorized`() {
        val signedIn =
            cookie(
                attemptLogin()
                    .second
                    .andReturn()
                    .response
                    .getHeader("Set-Cookie"),
            )
        try {
            rejectedProfileCalls = 1
            mvc.perform(get(PROFILE_PATH).cookie(signedIn)).andExpect(status().isOk)
            rejectedProfileCalls = 2
            mvc
                .perform(get(PROFILE_PATH).cookie(signedIn))
                .expectProblem(401, "BFF_SESSION_REQUIRED", PROFILE_PATH)
            assertThat(rejectedProfileCalls).isEqualTo(0)
            mvc.perform(get("/api/v1/session").cookie(signedIn)).andExpect(jsonPath("$.authenticated").value(true))
        } finally {
            rejectedProfileCalls = 0
        }
    }

    @Test
    fun `profile clears the session after either a rejected refresh or an invalid refreshed JWT`() {
        for (fault in listOf(RefreshFault.INVALID_GRANT, RefreshFault.WRONG_AUDIENCE)) {
            val callback = attemptLogin(accessLifetime = 1).second
            val signedIn = cookie(callback.andReturn().response.getHeader("Set-Cookie"))
            refreshFault = fault
            val calls = refreshCalls
            try {
                repeat(2) {
                    mvc
                        .perform(get(PROFILE_PATH).cookie(signedIn))
                        .expectProblem(401, "BFF_SESSION_REQUIRED", PROFILE_PATH)
                }
                assertThat(refreshCalls).isEqualTo(calls + 1)
                mvc.perform(get("/api/v1/session").cookie(signedIn)).andExpect(jsonPath("$.authenticated").value(false))
            } finally {
                refreshFault = null
            }
        }
    }

    @Test
    fun `profile requires re-authentication and never reuses a rotated token when OP response is lost or 5xx`() {
        val faults =
            listOf(
                RefreshFault.ROTATED_THEN_DISCONNECTED,
                RefreshFault.ROTATED_THEN_TIMEOUT,
                RefreshFault.DISCONNECTED,
                RefreshFault.TIMEOUT,
                RefreshFault.SERVER_ERROR,
            )
        for (fault in faults) {
            spentRefreshTokens.clear()
            reusedRefreshTokens.clear()
            val callback = attemptLogin(accessLifetime = 1).second
            val signedIn = cookie(callback.andReturn().response.getHeader("Set-Cookie"))
            refreshFault = fault
            val calls = refreshCalls
            try {
                mvc
                    .perform(get(PROFILE_PATH).cookie(signedIn))
                    .expectProblem(401, "BFF_SESSION_REQUIRED", PROFILE_PATH)
                mvc.perform(get("/api/v1/session").cookie(signedIn)).andExpect(jsonPath("$.authenticated").value(false))
            } finally {
                refreshFault = null
            }
            mvc
                .perform(get(PROFILE_PATH).cookie(signedIn))
                .expectProblem(401, "BFF_SESSION_REQUIRED", PROFILE_PATH)
            assertThat(refreshCalls).isEqualTo(calls + 1)
            assertThat(reusedRefreshTokens).isEmpty()
        }
    }

    private fun profileCsrf(signedIn: Cookie): String {
        val session =
            mvc
                .perform(get("/api/v1/session").cookie(signedIn))
                .andReturn()
                .response.contentAsString
        return Regex("""csrfToken"\s*:\s*"([^"]+)"""").find(session)!!.groupValues[1]
    }

    @Test
    fun `profile bounds a stalled downstream response without blocking other requests on the same session`() {
        val signedIn =
            cookie(
                attemptLogin()
                    .second
                    .andReturn()
                    .response
                    .getHeader("Set-Cookie"),
            )
        val stall = ProfileStall()
        stalledProfile = stall
        try {
            Executors.newSingleThreadExecutor().use { executor ->
                val first = executor.submit<ResultActions> { mvc.perform(get(PROFILE_PATH).cookie(signedIn)) }
                assertThat(stall.entered.await(3, TimeUnit.SECONDS)).isTrue()
                mvc.perform(get(PROFILE_PATH).cookie(signedIn)).andExpect(status().isOk)
                first.get(7, TimeUnit.SECONDS).expectProblem(503, "DEPENDENCY_UNAVAILABLE", PROFILE_PATH)
            }
        } finally {
            stalledProfile = null
            stall.release.countDown()
        }
        mvc.perform(get(PROFILE_PATH).cookie(signedIn)).andExpect(status().isOk)
    }

    @Test
    fun `callback accepts the expected audience as a string or in a multi-audience array`() {
        for (audience in listOf("auth-service", listOf("other-service", "auth-service"))) {
            val (_, callback) = attemptLogin(audience)
            callback.andExpect(header().string("Location", "/me"))
        }
    }

    @Test
    fun `callback rejects access tokens missing the expected audience`() {
        for (audience in listOf("other-service", listOf("other-service"), emptyList<String>())) {
            val (_, callback) = attemptLogin(audience)
            callback.andExpect(header().string("Location", "/login?error=BFF_LOGIN_FAILED"))
        }
    }

    @Test
    fun `callback rejects ID tokens with invalid nonce audience expiry or signature`() {
        for (invalid in IdTokenFault.entries) {
            val (anonymous, callback) = attemptLogin(idTokenFault = invalid)
            callback.andExpect(header().string("Location", "/login?error=BFF_LOGIN_FAILED"))
            mvc
                .perform(get("/api/v1/session").cookie(anonymous))
                .andExpect(jsonPath("$.authenticated").value(false))
        }
    }

    @Test
    fun `back-channel logout revokes only the session with the matching issuer sid`() {
        val sid = UUID.randomUUID().toString()
        val target = loginCookie(sid)
        val patchTarget = loginCookie(sid)
        val csrf = profileCsrf(patchTarget)
        val other = loginCookie(UUID.randomUUID().toString())
        mvc.perform(get(PROFILE_PATH).cookie(target)).andExpect(status().isOk)
        mvc.perform(get(PROFILE_PATH).cookie(other)).andExpect(status().isOk)

        postLogoutToken(logoutToken(sid = sid))
            .andExpect(status().isOk)
            .andExpect(header().string("Cache-Control", "no-store"))

        mvc.perform(get(PROFILE_PATH).cookie(target)).expectProblem(401, "BFF_SESSION_REQUIRED", PROFILE_PATH)
        mvc
            .perform(
                patch(PROFILE_PATH)
                    .cookie(patchTarget)
                    .header("Origin", "https://platform.invalid")
                    .header("X-CSRF-Token", csrf),
            ).expectProblem(401, "BFF_SESSION_REQUIRED", PROFILE_PATH)
        mvc.perform(get(PROFILE_PATH).cookie(other)).andExpect(status().isOk)
    }

    @Test
    fun `back-channel logout arriving mid-refresh prevents saving rotated tokens and downstream calls`() {
        val sid = UUID.randomUUID().toString()
        val callback = attemptLogin(accessLifetime = 1, sid = sid).second
        val target = cookie(callback.andReturn().response.getHeader("Set-Cookie"))
        val before = profileCalls.get()
        onRefresh = { postLogoutToken(logoutToken(sid = sid)).andExpect(status().isOk) }
        try {
            mvc.perform(get(PROFILE_PATH).cookie(target)).expectProblem(401, "BFF_SESSION_REQUIRED", PROFILE_PATH)
        } finally {
            onRefresh = null
        }
        assertThat(profileCalls.get()).isEqualTo(before)
        val leasePlaceholder = SessionLease("", "", "")
        val snapshotPlaceholder =
            SessionSnapshot("", SessionUser(UUID.randomUUID(), emptyList(), false), null, emptyMap(), null, null, false)
        val clientPlaceholder = mock(OAuth2AuthorizedClient::class.java)
        verify(sessionLock, never()).saveAuthorizedClientIfOwned(
            any() ?: leasePlaceholder,
            any() ?: snapshotPlaceholder,
            any() ?: "",
            any() ?: clientPlaceholder,
            any(),
        )
        mvc.perform(get("/api/v1/session").cookie(target)).andExpect(jsonPath("$.authenticated").value(false))
    }

    @Test
    fun `back-channel logout rejects an invalid signature audience missing events and nonce`() {
        val sid = UUID.randomUUID().toString()
        val target = loginCookie(sid)
        val invalidTokens =
            listOf(
                logoutToken(sid = sid, key = untrustedKey),
                logoutToken(sid = sid, audience = "other-client"),
                logoutToken(sid = sid) { claim("events", null) },
                logoutToken(sid = sid) { claim("nonce", "unexpected") },
            )

        for (invalid in invalidTokens) {
            postLogoutToken(invalid).expectLogoutError("LOGOUT_TOKEN_INVALID")
            mvc.perform(get(PROFILE_PATH).cookie(target)).andExpect(status().isOk)
        }
    }

    @Test
    fun `back-channel logout accepts an unknown subject`() {
        val delivery = logoutToken { subject(UUID.randomUUID().toString()) }
        postLogoutToken(delivery)
            .andExpect(status().isOk)
            .andExpect(header().string("Cache-Control", "no-store"))
    }

    @Test
    fun `back-channel logout distinguishes a JWKS outage from an unknown key`() {
        val unknownKey = RSAKeyGenerator(2048).keyID("unknown").generate()
        val delivery = logoutToken(sid = UUID.randomUUID().toString(), key = unknownKey)
        jwksUnavailable = true
        try {
            postLogoutToken(delivery)
                .andExpect(status().isServiceUnavailable)
                .andExpect(jsonPath("$.error").value("DEPENDENCY_UNAVAILABLE"))
        } finally {
            jwksUnavailable = false
        }
        postLogoutToken(delivery).expectLogoutError("LOGOUT_TOKEN_INVALID")
    }

    @Test
    fun `opaque access token without an ID token sid still allows session requests`() {
        val callback = attemptLogin(sid = null).second.andExpect(header().string("Location", "/me"))
        val sessionCookie = cookie(callback.andReturn().response.getHeader("Set-Cookie"))
        val now = Instant.now()
        val access = OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "opaque-token", now, now.plusSeconds(60))
        val client = OAuth2AuthorizedClient(registration, SUBJECT, access)
        doReturn(client).`when`(authorizedClients).loadAuthorizedClient<OAuth2AuthorizedClient>(any(), any(), any())

        mvc
            .perform(get("/api/v1/session").cookie(sessionCookie))
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.authenticated").value(true))
    }

    @Test
    fun `back-channel logout logs Redis write failures without exception details`(output: CapturedOutput) {
        val sid = UUID.randomUUID().toString()
        val jti = UUID.randomUUID().toString()
        val delivery = logoutToken(sid = sid) { jwtID(jti) }
        val token =
            LogoutToken(
                jti,
                SignedJWT
                    .parse(delivery)
                    .jwtClaimsSet.issueTime
                    .toInstant(),
                sid,
                null,
            )
        val failure = RedisConnectionFailureException("sensitive-key")
        doThrow(failure).`when`(revocations).revoke(token)

        postLogoutToken(delivery)
            .andExpect(status().isServiceUnavailable)
            .andExpect(jsonPath("$.error").value("DEPENDENCY_UNAVAILABLE"))
        assertThat(output.all)
            .contains("code=LOGOUT_REVOCATION_REDIS_UNAVAILABLE exception=RedisConnectionFailureException")
            .doesNotContain(delivery, sid, "sensitive-key")
    }

    @Test
    fun `session requests log Redis read failures without exception details`(output: CapturedOutput) {
        val sid = UUID.randomUUID().toString()
        val sessionCookie = loginCookie(sid)
        val failure = RedisConnectionFailureException("sensitive-key")
        val placeholderUser = mock(OidcUser::class.java)
        doThrow(failure).`when`(revocations).isRevoked(any<OidcUser>() ?: placeholderUser, any())

        mvc.perform(get(PROFILE_PATH).cookie(sessionCookie)).expectProblem(503, "DEPENDENCY_UNAVAILABLE", PROFILE_PATH)
        assertThat(output.all)
            .contains("code=SESSION_REVOCATION_REDIS_UNAVAILABLE exception=RedisConnectionFailureException")
            .doesNotContain(sid, "sensitive-key")
    }

    @Test
    fun `back-channel logout logs conflicting sid without revoking a second session`(output: CapturedOutput) {
        val sid = UUID.randomUUID().toString()
        val otherSid = UUID.randomUUID().toString()
        val target = loginCookie(sid)
        val other = loginCookie(otherSid)
        val jti = UUID.randomUUID().toString()
        val hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(jti.toByteArray()))
        val warning = "Back-channel logout jti reused with a different sid: jtiHash=$hash"
        val delivery = logoutToken(sid = sid) { jwtID(jti) }

        postLogoutToken(delivery).andExpect(status().isOk)
        mvc.perform(get(PROFILE_PATH).cookie(target)).expectProblem(401, "BFF_SESSION_REQUIRED", PROFILE_PATH)

        postLogoutToken(delivery)
            .andExpect(status().isOk)
            .andExpect(header().string("Cache-Control", "no-store"))
        assertThat(output.all).doesNotContain(warning)
        postLogoutToken(logoutToken(sid = otherSid) { jwtID(jti) }).andExpect(status().isOk)
        assertThat(output.all).contains(warning).doesNotContain(jti, sid, otherSid)
        postLogoutToken(logoutToken(sid = otherSid, key = untrustedKey) { jwtID(jti) }).expectLogoutError("LOGOUT_TOKEN_INVALID")
        mvc.perform(get(PROFILE_PATH).cookie(other)).andExpect(status().isOk)
    }

    private fun loginCookie(sid: String): Cookie =
        cookie(
            attemptLogin(sid = sid)
                .second
                .andExpect(header().string("Location", "/me"))
                .andReturn()
                .response
                .getHeader("Set-Cookie"),
        )

    private fun postLogoutToken(token: String): ResultActions =
        mvc.perform(
            post("/api/v1/auth/backchannel-logout")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .content("logout_token=$token"),
        )

    private fun ResultActions.expectLogoutError(code: String) {
        andExpect(status().isBadRequest)
            .andExpect(header().string("Cache-Control", "no-store"))
            .andExpect(content().json("""{"error":"$code"}""", JsonCompareMode.STRICT))
    }

    private fun ResultActions.expectProblem(
        statusCode: Int,
        code: String,
        path: String,
    ) {
        andExpect(status().`is`(statusCode))
            .andExpect(content().contentTypeCompatibleWith("application/problem+json"))
            .andExpect(jsonPath("$.type").value("urn:team-jegl:problem:${code.lowercase().replace('_', '-')}"))
            .andExpect(jsonPath("$.title").isNotEmpty)
            .andExpect(jsonPath("$.status").value(statusCode))
            .andExpect(jsonPath("$.instance").value(path))
            .andExpect(jsonPath("$.code").value(code))
            .andExpect(jsonPath("$.traceId").value(matchesPattern("[0-9a-f]{32}")))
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
                ).expectProblem(403, "BFF_CSRF_INVALID", "/api/v1/auth/logout")
        }
        mvc
            .perform(
                post("/api/v1/auth/logout")
                    .cookie(signedIn)
                    .header("Origin", "https://platform.invalid")
                    .param("_csrf", csrf),
            ).expectProblem(403, "BFF_CSRF_INVALID", "/api/v1/auth/logout")
    }

    private fun attemptLogin(
        audience: Any = listOf("auth-service"),
        idTokenFault: IdTokenFault? = null,
        accessLifetime: Int = 900,
        sid: String? = UUID.randomUUID().toString(),
    ): Pair<Cookie, ResultActions> {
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
        fault = idTokenFault
        accessExpiresIn = accessLifetime
        issuerSessionId = sid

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

    private enum class RefreshFault {
        INVALID_GRANT,
        WRONG_AUDIENCE,
        WRONG_SUBJECT,
        DISCONNECTED,
        TIMEOUT,
        SERVER_ERROR,
        ROTATED_THEN_DISCONNECTED,
        ROTATED_THEN_TIMEOUT,
    }

    private class ProfileStall {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
    }

    private enum class IdTokenFault {
        NONCE,
        AUDIENCE,
        EXPIRED,
        SIGNATURE,
    }

    companion object {
        private const val PROFILE_PATH = "/api/v1/me/profile"

        @Volatile
        private var imageScope: String? = null

        private const val SUBJECT = "01a22161-fe80-7000-8000-00000000a001"
        private const val LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"

        @Volatile
        private var issuerSessionId: String? = null

        @Volatile
        private lateinit var nonce: String

        @Volatile
        private lateinit var challenge: String

        @Volatile
        private lateinit var accessAudience: Any

        @Volatile
        private var fault: IdTokenFault? = null

        @Volatile
        private var jwksUnavailable = false

        @Volatile
        private var revoked: String? = null

        @Volatile
        private var accessExpiresIn = 900

        @Volatile
        private var rejectedProfileCalls = 0

        @Volatile
        private var profileStatus: Int? = null

        @Volatile
        private var refreshCalls = 0

        @Volatile
        private var refreshFault: RefreshFault? = null

        @Volatile
        private var stalledProfile: ProfileStall? = null

        @Volatile
        private var onRefresh: (() -> Unit)? = null

        private val profileCalls = AtomicInteger()
        private val spentRefreshTokens: MutableSet<String> = Collections.synchronizedSet(mutableSetOf())
        private val reusedRefreshTokens: MutableList<String> = Collections.synchronizedList(mutableListOf())

        private val signingKey = RSAKeyGenerator(2048).keyID("issuer").generate()
        private val untrustedKey = RSAKeyGenerator(2048).keyID(signingKey.keyID).generate()
        private val assertionKey = RSAKeyGenerator(2048).keyID("test-client").algorithm(JWSAlgorithm.RS256).generate()

        @Container
        @JvmField
        val redis = RedisContainer().withExposedPorts(6379)

        private val serverExecutor = Executors.newCachedThreadPool()
        private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply { executor = serverExecutor }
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
            server.createContext("/jwks") {
                if (jwksUnavailable) it.json("{}", 503) else it.json(JWKSet(signingKey.toPublicJWK()).toString())
            }
            server.createContext("/token", ::exchangeCode)
            server.createContext("/revoke", ::revokeRefresh)
            server.createContext("/api/v1/profiles/me", ::profile)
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
            if (fields["grant_type"] == "refresh_token") {
                exchangeRefresh(exchange, fields)
                return
            }
            val verifier = fields.getValue("code_verifier")
            val digest = MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray())
            val pkce = Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
            if (fields["code"] != "mock-code" || pkce != challenge || !validAssertion(fields)) {
                exchange.json("""{"error":"invalid_grant"}""", 400)
                return
            }
            val sid = issuerSessionId
            val id = idToken(fault, sid)
            val access =
                token(accessAudience) {
                    imageScope?.let { claim("scope", it) }
                    claim("client_id", "web-bff")
                    claim("roles", listOf("USER"))
                    claim("amr", listOf("pwd", "mfa"))
                    claim("sid", sid ?: "mock-sid")
                }
            exchange.json(
                """
                {
                  "access_token": "$access",
                  "refresh_token": "mock-refresh",
                  "id_token": "$id",
                  "scope": "openid auth.account:read",
                  "token_type": "Bearer",
                  "expires_in": $accessExpiresIn
                }
                """.trimIndent(),
            )
        }

        private fun exchangeRefresh(
            exchange: HttpExchange,
            fields: Map<String, String>,
        ) {
            val refresh = fields["refresh_token"]
            refreshCalls++
            if (refresh != null && refresh in spentRefreshTokens) reusedRefreshTokens += refresh
            onRefresh?.invoke()
            if (applyRefreshFault(exchange, refresh)) return
            if (refresh !in setOf("mock-refresh", "mock-rotated-refresh") ||
                !validAssertion(fields) ||
                refreshFault == RefreshFault.INVALID_GRANT
            ) {
                exchange.json("""{"error":"invalid_grant"}""", 400)
                return
            }
            val audience = if (refreshFault == RefreshFault.WRONG_AUDIENCE) listOf("another-service") else accessAudience
            val access =
                token(audience) {
                    if (refreshFault == RefreshFault.WRONG_SUBJECT) subject("01a22161-fe80-7000-8000-00000000a002")
                    jwtID(UUID.randomUUID().toString())
                    imageScope?.let { claim("scope", it) }
                    claim("client_id", "web-bff")
                    claim("roles", listOf("USER"))
                    claim("amr", listOf("pwd", "mfa"))
                    claim("sid", issuerSessionId ?: "mock-sid")
                }
            val nextRefresh = if (refresh == "mock-refresh") "mock-rotated-refresh" else "mock-next-refresh"
            exchange.json(
                """
                {"access_token":"$access","refresh_token":"$nextRefresh","token_type":"Bearer","expires_in":900}
                """.trimIndent(),
            )
        }

        private fun applyRefreshFault(
            exchange: HttpExchange,
            refresh: String?,
        ): Boolean {
            if (refreshFault == RefreshFault.ROTATED_THEN_DISCONNECTED || refreshFault == RefreshFault.ROTATED_THEN_TIMEOUT) {
                if (refresh != null) spentRefreshTokens += refresh
            }
            return when (refreshFault) {
                RefreshFault.DISCONNECTED, RefreshFault.ROTATED_THEN_DISCONNECTED -> {
                    exchange.close()
                    true
                }

                RefreshFault.TIMEOUT, RefreshFault.ROTATED_THEN_TIMEOUT -> {
                    Thread.sleep(6000)
                    exchange.close()
                    true
                }

                RefreshFault.SERVER_ERROR -> {
                    exchange.json("""{"error":"invalid_grant"}""", 503)
                    true
                }

                else -> {
                    false
                }
            }
        }

        private fun profile(exchange: HttpExchange) {
            val stall = stalledProfile
            if (stall != null && stall.entered.count > 0) {
                stall.entered.countDown()
                stall.release.await(8, TimeUnit.SECONDS)
                exchange.close()
                return
            }
            profileCalls.incrementAndGet()
            val headers = exchange.requestHeaders
            val bearer = headers.getFirst("Authorization")
            check(bearer != null && bearer.startsWith("Bearer ey") && exchange.requestURI.rawQuery == null)
            check(listOf("Cookie", "Origin", "X-CSRF-Token").none { headers.containsKey(it) })
            profileStatus?.let {
                sendProfileStatus(exchange, it)
                return
            }
            if (rejectedProfileCalls > 0) {
                rejectedProfileCalls--
                exchange.json("{}", 401)
                return
            }
            if (exchange.requestMethod == "PATCH") {
                val body = exchange.requestBody.bufferedReader().use { it.readText() }
                check(body == """{"bio":null}""" && headers.getFirst("Content-Type") == "application/merge-patch+json")
                if (headers["If-Match"].orEmpty().contains("\"old\"")) {
                    exchange.json(
                        """
                        {"type":"urn:team-jegl:problem:precondition-failed","title":"Precondition Failed","status":412,
                        "code":"PRECONDITION_FAILED","traceId":"0123456789abcdef0123456789abcdef","instance":"/api/v1/profiles/me"}
                        """.trimIndent(),
                        412,
                        "application/problem+json",
                    )
                    return
                }
                check(headers.getFirst("If-Match") == "\"profile-1\"")
            }
            exchange.responseHeaders.set("ETag", "\"profile-1\"")
            exchange.responseHeaders.set("Authorization", bearer)
            exchange.responseHeaders.set("Set-Cookie", "upstream=hidden")
            exchange.json("""{"userId":"$SUBJECT","nickname":"player","accessToken":"${bearer.substringAfter(' ')}"}""")
        }

        private fun profileCode(status: Int) =
            mapOf(403 to "AUTH_INSUFFICIENT_SCOPE", 404 to "USER_PROFILE_NOT_FOUND")[status] ?: "INTERNAL_ERROR"

        private fun sendProfileStatus(
            exchange: HttpExchange,
            status: Int,
        ) {
            if (status == 200) return exchange.json("""{"userId":"$SUBJECT","nickname":"player"}""")
            val code = profileCode(status)
            val type = code.lowercase().replace('_', '-')
            exchange.json(
                """
                {"type":"urn:team-jegl:problem:$type","title":"Profile unavailable","status":$status,
                "code":"$code","traceId":"0123456789abcdef0123456789abcdef","instance":"/api/v1/profiles/me"}
                """.trimIndent(),
                status,
                "application/problem+json",
            )
        }

        private fun revokeRefresh(exchange: HttpExchange) {
            val fields = form(exchange.requestBody.bufferedReader().use { it.readText() })
            if (validAssertion(fields)) revoked = fields["token"]
            exchange.json("{}", if (revoked != null) 200 else 400)
        }

        private fun idToken(
            fault: IdTokenFault?,
            sid: String?,
        ): String {
            val audience = if (fault == IdTokenFault.AUDIENCE) "another-client" else "web-bff"
            val key = if (fault == IdTokenFault.SIGNATURE) untrustedKey else signingKey
            return token(listOf(audience), key) {
                if (sid != null) claim("sid", sid)
                claim("nonce", if (fault == IdTokenFault.NONCE) "non-matching-nonce" else nonce)
                if (fault == IdTokenFault.EXPIRED) {
                    issueTime(Date.from(Instant.now().minusSeconds(900)))
                    expirationTime(Date.from(Instant.now().minusSeconds(600)))
                }
            }
        }

        private fun logoutToken(
            sid: String? = null,
            audience: String = "web-bff",
            key: RSAKey = signingKey,
            claims: JWTClaimsSet.Builder.() -> Unit = {},
        ): String =
            token(listOf(audience), key, JOSEObjectType("logout+jwt")) {
                subject(null)
                expirationTime(Date.from(Instant.now().plusSeconds(120)))
                jwtID(UUID.randomUUID().toString())
                claim("events", mapOf(LOGOUT_EVENT to emptyMap<String, Any>()))
                claim("sid", sid)
                claims()
            }

        private fun token(
            audience: Any,
            key: RSAKey = signingKey,
            type: JOSEObjectType? = null,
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
                    JWSHeader
                        .Builder(JWSAlgorithm.RS256)
                        .keyID(key.keyID)
                        .type(type)
                        .build(),
                    Payload(payload.toJSONObject() + ("aud" to audience)),
                )
            signed.sign(RSASSASigner(key))
            return signed.serialize()
        }

        private fun HttpExchange.json(
            body: String,
            status: Int = 200,
            mediaType: String = "application/json",
        ) {
            val bytes = body.toByteArray()
            responseHeaders.set("Content-Type", mediaType)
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
                "bff.user-service-base-url" to { issuer },
                "bff.signing-jwk" to { keyFile.toString() },
                "bff.browser-origin" to { "https://platform.invalid" },
                "bff.session-lifetime" to { "8h" },
                "bff.idle-timeout" to { "30m" },
                "bff.scopes" to { "openid,auth.account:read" },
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
