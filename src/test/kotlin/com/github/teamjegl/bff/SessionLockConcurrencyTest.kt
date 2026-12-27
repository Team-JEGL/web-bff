package com.github.teamjegl.bff

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import jakarta.servlet.http.Cookie
import org.assertj.core.api.Assertions.assertThat
import org.hamcrest.Matchers.matchesPattern
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.any
import org.mockito.Mockito.doAnswer
import org.mockito.Mockito.doReturn
import org.mockito.Mockito.mock
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.http.MediaType
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository
import org.springframework.security.oauth2.core.OAuth2AccessToken
import org.springframework.security.oauth2.core.OAuth2RefreshToken
import org.springframework.security.oauth2.core.oidc.user.OidcUser
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.ResultActions
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.content
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.header
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import org.testcontainers.containers.GenericContainer
import org.testcontainers.junit.jupiter.Container
import org.testcontainers.junit.jupiter.Testcontainers
import org.testcontainers.utility.DockerImageName
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.URI
import java.net.URLDecoder
import java.nio.file.Files
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Collections
import java.util.Date
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Concurrency, lease heartbeat, atomic CAS, logout unlock, and mid-flight revocation tests for session token refresh.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class SessionLockConcurrencyTest(
    @param:Autowired private val mvc: MockMvc,
    @param:Autowired private val registration: ClientRegistration,
    @param:Autowired private val redisTemplate: StringRedisTemplate,
    @param:Autowired private val sessionRepository: AtomicRedisSessionRepository,
    @param:Autowired private val tokenRefresh: ProfileTokenRefresh,
) {
    @MockitoSpyBean
    private lateinit var lock: ProfileSessionLock

    @MockitoSpyBean
    private lateinit var revocations: SessionRevocations

    @MockitoSpyBean
    private lateinit var authorizedClients: HttpSessionOAuth2AuthorizedClientRepository

    @BeforeEach
    fun reset() {
        accessExpiresIn = 900
        rejectedProfileCalls = 0
        rejectedToken = null
        refreshCalls.set(0)
        profileTokens.clear()
        refreshErrorCode = null
        idTokenSidOverride = null
        accessTokenSidOverride = null
        omitIdTokenSid = false
        rotatedAccessSidOverride = null
        revoked = null
        onRefresh = null
        onProfile = null
        onProfileReject = null
        stalledRevoke = null
    }

    @Test
    fun `session lock lease stays alive while a slow refresh exceeds the lease duration`() {
        accessExpiresIn = 1
        val session = login()
        val originalLease = lock.lease
        lock.lease = Duration.ofMillis(300)
        val refreshStarted = CountDownLatch(1)
        val releaseRefresh = CountDownLatch(1)
        onRefresh = {
            refreshStarted.countDown()
            releaseRefresh.await(5, TimeUnit.SECONDS)
        }
        try {
            Executors.newSingleThreadExecutor().use { executor ->
                val first =
                    executor.submit<Int> {
                        mvc
                            .perform(get(PROFILE_PATH).cookie(session))
                            .andReturn()
                            .response.status
                    }
                assertThat(refreshStarted.await(3, TimeUnit.SECONDS)).isTrue()
                // Wait well past the 300ms lease so only the background heartbeat can keep ownership alive.
                Thread.sleep(600)
                mvc.perform(get(PROFILE_PATH).cookie(session)).expectProblem(503, "DEPENDENCY_UNAVAILABLE", PROFILE_PATH)
                releaseRefresh.countDown()
                assertThat(first.get(5, TimeUnit.SECONDS)).isEqualTo(200)
            }
            assertThat(refreshCalls.get()).isEqualTo(1)
            assertThat(profileTokens).hasSize(1)
        } finally {
            releaseRefresh.countDown()
            lock.lease = originalLease
        }
    }

    @Test
    fun `atomic token save rejects a stale session version even if the lock is held`() {
        accessExpiresIn = 1
        val session = login()
        val sessionId = decodeSessionId(session)
        onRefresh = { bumpSessionVersion(sessionId, 99L) }
        mvc.perform(get(PROFILE_PATH).cookie(session)).expectProblem(503, "DEPENDENCY_UNAVAILABLE", PROFILE_PATH)
        assertThat(refreshCalls.get()).isEqualTo(1)
        assertThat(profileTokens).isEmpty()
    }

    @Test
    fun `atomic invalidation on invalid_grant does not delete a session whose lock was lost`() {
        accessExpiresIn = 1
        val session = login()
        refreshErrorCode = "invalid_grant"
        onRefresh = { takeSessionLocks() }
        try {
            mvc.perform(get(PROFILE_PATH).cookie(session)).expectProblem(503, "DEPENDENCY_UNAVAILABLE", PROFILE_PATH)
            mvc.perform(get("/api/v1/session").cookie(session)).andExpect(jsonPath("$.authenticated").value(true))
        } finally {
            releaseSessionLocks()
        }
    }

    @Test
    fun `refresh permits retry only on proved pre-send connect failure and requires re-auth on OAuth errors`() {
        val closedPort = ServerSocket(0).use { it.localPort }
        val unreachableRegistration =
            ClientRegistration
                .withClientRegistration(registration)
                .tokenUri("http://127.0.0.1:$closedPort/token")
                .build()
        val now = Instant.now()
        val unreachableClient =
            OAuth2AuthorizedClient(
                unreachableRegistration,
                SUBJECT,
                OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "expired-token", now.minusSeconds(60), now.minusSeconds(1)),
                OAuth2RefreshToken("mock-refresh", now.minusSeconds(60)),
            )
        assertThat(tokenRefresh.rotate(unreachableClient, SUBJECT)).isEqualTo(RefreshOutcome.RetryLater)

        accessExpiresIn = 1
        val session = login()
        refreshErrorCode = "invalid_client"
        mvc.perform(get(PROFILE_PATH).cookie(session)).expectProblem(401, "BFF_SESSION_REQUIRED", PROFILE_PATH)
        mvc.perform(get("/api/v1/session").cookie(session)).andExpect(jsonPath("$.authenticated").value(false))
        refreshErrorCode = null
        mvc.perform(get(PROFILE_PATH).cookie(session)).expectProblem(401, "BFF_SESSION_REQUIRED", PROFILE_PATH)
        assertThat(refreshCalls.get()).isEqualTo(1)
    }

    @Test
    fun `lease expiry mid-refresh prevents a second request from submitting the same refresh token`() {
        accessExpiresIn = 1
        val session = login()
        val refreshEntered = CountDownLatch(1)
        val releaseRefresh = CountDownLatch(1)
        onRefresh = {
            refreshEntered.countDown()
            releaseRefresh.await(5, TimeUnit.SECONDS)
        }
        try {
            Executors.newSingleThreadExecutor().use { executor ->
                val first =
                    executor.submit<Int> {
                        mvc
                            .perform(get(PROFILE_PATH).cookie(session))
                            .andReturn()
                            .response.status
                    }
                assertThat(refreshEntered.await(3, TimeUnit.SECONDS)).isTrue()
                // Simulate lease expiry mid-refresh by deleting the lock key while the first refresh is still in flight.
                releaseSessionLocks()
                // Second request acquires the lock, sees the reserved generation, invalidates, and never submits /token again.
                mvc.perform(get(PROFILE_PATH).cookie(session)).expectProblem(401, "BFF_SESSION_REQUIRED", PROFILE_PATH)
                releaseRefresh.countDown()
                assertThat(first.get(5, TimeUnit.SECONDS)).isEqualTo(401)
            }
            assertThat(refreshCalls.get()).isEqualTo(1)
            assertThat(profileTokens).isEmpty()
        } finally {
            releaseRefresh.countDown()
        }
    }

    @Test
    fun `concurrent session commit after logout never recreates a deleted Redis hash`() {
        val session = login()
        val sessionId = decodeSessionId(session)
        val stale = requireNotNull(sessionRepository.findById(sessionId))
        stale.lastAccessedTime = Instant.now().plusSeconds(10)
        stale.setAttribute("stale.attr", "should-not-resurrect")

        val csrf = sessionCsrf(session)
        mvc
            .perform(
                post("/api/v1/auth/logout")
                    .cookie(session)
                    .header("Sec-Fetch-Site", "same-origin")
                    .header("X-CSRF-Token", csrf),
            ).andExpect(status().isOk)
        assertThat(redisTemplate.hasKey(sessionRepository.sessionKey(sessionId))).isFalse()

        sessionRepository.save(stale)
        assertThat(redisTemplate.hasKey(sessionRepository.sessionKey(sessionId))).isFalse()
        assertThat(sessionRepository.findById(sessionId)).isNull()
        mvc.perform(get(PROFILE_PATH).cookie(session)).expectProblem(401, "BFF_SESSION_REQUIRED", PROFILE_PATH)
    }

    @Test
    fun `local logout between lock release and downstream re-call stops dispatch`() {
        accessExpiresIn = 1
        val session = login()
        val csrf = sessionCsrf(session)
        val sessionId = decodeSessionId(session)
        val reads = AtomicInteger()
        doAnswer { invocation ->
            val snapshot = invocation.callRealMethod()
            // 1: inside refreshUnderLock; 2: post-unlock readSession returns live snapshot right before isDispatchAuthorized.
            if (reads.incrementAndGet() == 2) {
                mvc
                    .perform(
                        post("/api/v1/auth/logout")
                            .cookie(session)
                            .header("Sec-Fetch-Site", "same-origin")
                            .header("X-CSRF-Token", csrf),
                    ).andExpect(status().isOk)
            }
            snapshot
        }.`when`(lock).readSession(sessionId)

        mvc.perform(get(PROFILE_PATH).cookie(session)).expectProblem(401, "BFF_SESSION_REQUIRED", PROFILE_PATH)
        assertThat(profileTokens).isEmpty()
        assertThat(revoked).isNotNull()
        assertThat(redisTemplate.hasKey(sessionRepository.sessionKey(sessionId))).isFalse()
    }

    @Test
    fun `local logout between initial live read and dispatch authorization stops dispatch`() {
        val session = login()
        val csrf = sessionCsrf(session)
        val sessionId = decodeSessionId(session)
        var loggedOut = false
        doAnswer { invocation ->
            val snapshot = invocation.callRealMethod()
            // Interleave local logout AFTER readSession returns the live snapshot and BEFORE isDispatchAuthorized.
            if (!loggedOut) {
                loggedOut = true
                mvc
                    .perform(
                        post("/api/v1/auth/logout")
                            .cookie(session)
                            .header("Sec-Fetch-Site", "same-origin")
                            .header("X-CSRF-Token", csrf),
                    ).andExpect(status().isOk)
            }
            snapshot
        }.`when`(lock).readSession(sessionId)

        mvc.perform(get(PROFILE_PATH).cookie(session)).expectProblem(401, "BFF_SESSION_REQUIRED", PROFILE_PATH)
        assertThat(profileTokens).isEmpty()
        assertThat(redisTemplate.hasKey(sessionRepository.sessionKey(sessionId))).isFalse()
    }

    @Test
    fun `same-cookie re-login resets stale issuer sid and prior refresh reservation`() {
        val oldSid = UUID.randomUUID().toString()
        val newSid = UUID.randomUUID().toString()
        val firstSession = login(oldSid)
        val firstId = decodeSessionId(firstSession)
        // Plant a stale refresh reservation from a prior uncertain refresh on the first session.
        sessionRepository.executeRaw { connection ->
            connection.hashCommands().hSet(
                sessionRepository.sessionKeyBytes(firstId),
                "sessionAttr:$REFRESH_RESERVED".toByteArray(Charsets.UTF_8),
                sessionRepository.serializeValue("stale-owner"),
            )
        }
        assertThat(lock.readSession(firstId)?.refreshReserved).isTrue()

        // Re-login using the SAME browser session cookie with a new issuer sid and expiring access token.
        accessExpiresIn = 1
        val secondSession = loginWithCookie(firstSession, newSid)
        val secondId = decodeSessionId(secondSession)
        assertThat(secondId).isNotEqualTo(firstId)
        val snapshot = requireNotNull(lock.readSession(secondId))
        assertThat(snapshot.refreshReserved).isFalse()
        assertThat(snapshot.issuerSid).isEqualTo(newSid)

        // Back-channel logout for the old issuer sid must not revoke the new login, and refresh uses newSid cleanly.
        postLogoutToken(logoutToken(oldSid)).andExpect(status().isOk)
        mvc.perform(get(PROFILE_PATH).cookie(secondSession)).andExpect(status().isOk)
        assertThat(refreshCalls.get()).isEqualTo(1)
    }

    @Test
    fun `same-cookie sid-less re-login removes stale issuer sid and reservation and ignores old sid logout`() {
        val oldSid = UUID.randomUUID().toString()
        val firstSession = login(oldSid)
        val firstId = decodeSessionId(firstSession)
        sessionRepository.executeRaw { connection ->
            connection.hashCommands().hSet(
                sessionRepository.sessionKeyBytes(firstId),
                "sessionAttr:$REFRESH_RESERVED".toByteArray(Charsets.UTF_8),
                sessionRepository.serializeValue("stale-owner"),
            )
        }
        assertThat(lock.readSession(firstId)?.issuerSid).isEqualTo(oldSid)
        assertThat(lock.readSession(firstId)?.refreshReserved).isTrue()

        // Re-login with neither ID token nor loaded access token carrying a sid.
        omitIdTokenSid = true
        val now = Instant.now()
        val jwtWithoutSid =
            signed(listOf("auth-service")) {
                claim("client_id", "web-bff")
                claim("roles", listOf("USER"))
                claim("amr", listOf("pwd", "mfa"))
            }
        val sidlessAccess = OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, jwtWithoutSid, now, now.plusSeconds(900))
        val sidlessClient = OAuth2AuthorizedClient(registration, SUBJECT, sidlessAccess)
        doReturn(sidlessClient).`when`(authorizedClients).loadAuthorizedClient<OAuth2AuthorizedClient>(any(), any(), any())
        val secondSession = loginWithCookie(firstSession, UUID.randomUUID().toString())
        val secondId = decodeSessionId(secondSession)
        assertThat(secondId).isNotEqualTo(firstId)

        val snapshot = requireNotNull(lock.readSession(secondId))
        assertThat(snapshot.issuerSid).isNull()
        assertThat(snapshot.refreshReserved).isFalse()

        postLogoutToken(logoutToken(oldSid)).andExpect(status().isOk)
        mvc
            .perform(get("/api/v1/session").cookie(secondSession))
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.authenticated").value(true))
    }

    @Test
    fun `atomic dispatch authorization rejects a session whose expiresAt has passed in Lua`() {
        val session = login()
        val sessionId = decodeSessionId(session)
        val expired = Instant.now().minusSeconds(1)
        sessionRepository.executeRaw { connection ->
            connection.hashCommands().hSet(
                sessionRepository.sessionKeyBytes(sessionId),
                "sessionAttr:$EXPIRES_AT".toByteArray(Charsets.UTF_8),
                sessionRepository.serializeValue(expired),
            )
        }
        val snapshot = requireNotNull(lock.readSession(sessionId))
        val user = mock(OidcUser::class.java)
        val idToken = mock(org.springframework.security.oauth2.core.oidc.OidcIdToken::class.java)
        doReturn(SUBJECT).`when`(user).subject
        doReturn(idToken).`when`(user).idToken
        doReturn(Instant.now().minusSeconds(60)).`when`(idToken).issuedAt
        assertThat(lock.isDispatchAuthorized(snapshot, user, snapshot.issuerSid, revocations)).isFalse()
    }

    @Test
    fun `login rejects inconsistent sid between ID token and access token`() {
        idTokenSidOverride = "sid-from-id-token"
        accessTokenSidOverride = "sid-from-access-token"
        val start =
            mvc
                .perform(get("/api/v1/auth/login").param("returnTo", "/me"))
                .andExpect(status().isFound)
                .andReturn()
                .response
        val anonymous = extractCookie(start.getHeader("Set-Cookie"))
        val authorization = parseForm(URI.create(requireNotNull(start.redirectedUrl)).rawQuery)
        nonce = authorization.getValue("nonce")
        challenge = authorization.getValue("code_challenge")
        mvc
            .perform(
                get("/api/v1/auth/callback")
                    .cookie(anonymous)
                    .param("state", authorization.getValue("state"))
                    .param("code", "mock-code"),
            ).andExpect(status().isFound)
            .andExpect(header().string("Location", LOGIN_FAILED))
    }

    @Test
    fun `refresh rejects a rotated access token whose sid differs from the bound session sid`() {
        val sid = UUID.randomUUID().toString()
        accessExpiresIn = 1
        val session = login(sid)
        rotatedAccessSidOverride = "different-rotated-sid"
        mvc.perform(get(PROFILE_PATH).cookie(session)).expectProblem(401, "BFF_SESSION_REQUIRED", PROFILE_PATH)
        assertThat(profileTokens).isEmpty()
        mvc.perform(get("/api/v1/session").cookie(session)).andExpect(jsonPath("$.authenticated").value(false))
    }

    @Test
    fun `legacy access-token-only session binds sid on rotation and honors sid revocation`() {
        val legacySid = UUID.randomUUID().toString()
        omitIdTokenSid = true
        accessExpiresIn = 1
        val session = login(legacySid)
        val sessionId = decodeSessionId(session)
        // Simulate a legacy session persisted before bff.issuerSid existed.
        sessionRepository.executeRaw { connection ->
            connection.hashCommands().hDel(
                sessionRepository.sessionKeyBytes(sessionId),
                "sessionAttr:$ISSUER_SID".toByteArray(Charsets.UTF_8),
            )
        }
        assertThat(lock.readSession(sessionId)?.issuerSid).isNull()

        mvc.perform(get(PROFILE_PATH).cookie(session)).andExpect(status().isOk)
        assertThat(lock.readSession(sessionId)?.issuerSid).isEqualTo(legacySid)

        postLogoutToken(logoutToken(legacySid)).andExpect(status().isOk)
        mvc.perform(get(PROFILE_PATH).cookie(session)).expectProblem(401, "BFF_SESSION_REQUIRED", PROFILE_PATH)
    }

    @Test
    fun `existing session with inconsistent bound sid and access token sid is rejected and invalidated`() {
        val session = login(UUID.randomUUID().toString())
        val sessionId = decodeSessionId(session)
        sessionRepository.executeRaw { connection ->
            connection.hashCommands().hSet(
                sessionRepository.sessionKeyBytes(sessionId),
                "sessionAttr:$ISSUER_SID".toByteArray(Charsets.UTF_8),
                sessionRepository.serializeValue("mismatched-bound-sid"),
            )
        }
        mvc.perform(get(PROFILE_PATH).cookie(session)).expectProblem(401, "BFF_SESSION_REQUIRED", PROFILE_PATH)
        assertThat(profileTokens).isEmpty()
        assertThat(redisTemplate.hasKey(sessionRepository.sessionKey(sessionId))).isFalse()
    }

    @Test
    fun `logout releases the session lock before calling OP revocation`() {
        val session = login()
        val csrf = sessionCsrf(session)
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        stalledRevoke = entered to release
        try {
            Executors.newSingleThreadExecutor().use { executor ->
                val logout =
                    executor.submit<ResultActions> {
                        mvc.perform(
                            post("/api/v1/auth/logout")
                                .cookie(session)
                                .header("Sec-Fetch-Site", "same-origin")
                                .header("X-CSRF-Token", csrf),
                        )
                    }
                assertThat(entered.await(3, TimeUnit.SECONDS)).isTrue()
                assertThat(redisTemplate.keys("web-bff:profile-lock:*")).isEmpty()
                mvc.perform(get(PROFILE_PATH).cookie(session)).expectProblem(401, "BFF_SESSION_REQUIRED", PROFILE_PATH)
                mvc.perform(get("/api/v1/session").cookie(session)).andExpect(jsonPath("$.authenticated").value(false))
                release.countDown()
                logout.get(5, TimeUnit.SECONDS).andExpect(status().isOk)
            }
            assertThat(revoked).isNotNull()
        } finally {
            release.countDown()
        }
    }

    @Test
    fun `a request that receives 401 after another request rotated reuses the latest token without refreshing again`() {
        val session = login()
        // Capture the initial access token via one healthy call, then make the resource server reject that old token.
        mvc.perform(get(PROFILE_PATH).cookie(session)).andExpect(status().isOk)
        val initialToken = profileTokens.single()
        profileTokens.clear()
        rejectedToken = initialToken

        val firstHitDownstream = CountDownLatch(1)
        val releaseFirst = CountDownLatch(1)
        val seen = AtomicInteger()
        onProfile = {
            if (seen.incrementAndGet() == 1) {
                firstHitDownstream.countDown()
                releaseFirst.await(5, TimeUnit.SECONDS)
            }
        }
        Executors.newSingleThreadExecutor().use { executor ->
            val first =
                executor.submit<Int> {
                    mvc
                        .perform(get(PROFILE_PATH).cookie(session))
                        .andReturn()
                        .response.status
                }
            assertThat(firstHitDownstream.await(3, TimeUnit.SECONDS)).isTrue()
            // Second request also receives 401 on the old token, rotates once, saves the new token, and succeeds.
            mvc.perform(get(PROFILE_PATH).cookie(session)).andExpect(status().isOk)
            assertThat(refreshCalls.get()).isEqualTo(1)
            releaseFirst.countDown()
            assertThat(first.get(5, TimeUnit.SECONDS)).isEqualTo(200)
        }
        assertThat(refreshCalls.get()).isEqualTo(1)
        assertThat(profileTokens).hasSize(4)
        assertThat(profileTokens[2]).isNotEqualTo(initialToken).isEqualTo(profileTokens[3])
    }

    @Test
    fun `back-channel logout arriving after a downstream 401 prevents refresh and downstream re-call`() {
        val sid = UUID.randomUUID().toString()
        val session = login(sid)
        rejectedProfileCalls = 1
        onProfileReject = { postLogoutToken(logoutToken(sid)).andExpect(status().isOk) }
        mvc.perform(get(PROFILE_PATH).cookie(session)).expectProblem(401, "BFF_SESSION_REQUIRED", PROFILE_PATH)
        assertThat(refreshCalls.get()).isZero()
        assertThat(profileTokens).hasSize(1)
        mvc.perform(get("/api/v1/session").cookie(session)).andExpect(jsonPath("$.authenticated").value(false))
    }

    @Test
    fun `back-channel logout arriving right before the downstream re-call stops the re-call`() {
        val sid = UUID.randomUUID().toString()
        accessExpiresIn = 1
        val session = login(sid)
        val snapshotPlaceholder =
            SessionSnapshot("", SessionUser(UUID.randomUUID(), emptyList(), false), null, emptyMap(), null, null, false)
        val userPlaceholder = mock(OidcUser::class.java)
        val dispatchChecks = AtomicInteger()
        doAnswer { invocation ->
            dispatchChecks.incrementAndGet()
            postLogoutToken(logoutToken(sid)).andExpect(status().isOk)
            invocation.callRealMethod()
        }.`when`(lock).isDispatchAuthorized(
            any() ?: snapshotPlaceholder,
            any() ?: userPlaceholder,
            any(),
            any() ?: revocations,
        )

        mvc.perform(get(PROFILE_PATH).cookie(session)).expectProblem(401, "BFF_SESSION_REQUIRED", PROFILE_PATH)
        assertThat(dispatchChecks.get()).isEqualTo(1)
        assertThat(profileTokens).isEmpty()
        mvc.perform(get("/api/v1/session").cookie(session)).andExpect(jsonPath("$.authenticated").value(false))
    }

    private fun bumpSessionVersion(
        sessionId: String,
        version: Long,
    ) {
        val serialized = sessionRepository.serializeValue(version)
        sessionRepository.executeRaw { connection ->
            connection.hashCommands().hSet(
                sessionRepository.sessionKeyBytes(sessionId),
                "sessionAttr:$TOKEN_VERSION".toByteArray(Charsets.UTF_8),
                serialized,
            )
        }
    }

    private fun takeSessionLocks() {
        val keys = redisTemplate.keys("web-bff:profile-lock:*")
        assertThat(keys).isNotEmpty()
        keys.forEach { redisTemplate.opsForValue().set(it, "another-request") }
    }

    private fun releaseSessionLocks() {
        redisTemplate.delete(redisTemplate.keys("web-bff:profile-lock:*"))
    }

    private fun decodeSessionId(cookie: Cookie): String = String(Base64.getDecoder().decode(cookie.value), Charsets.UTF_8)

    private fun sessionCsrf(session: Cookie): String {
        val body =
            mvc
                .perform(get("/api/v1/session").cookie(session))
                .andReturn()
                .response.contentAsString
        return Regex("""csrfToken"\s*:\s*"([^"]+)"""").find(body)!!.groupValues[1]
    }

    private fun postLogoutToken(token: String): ResultActions =
        mvc.perform(
            post("/api/v1/auth/backchannel-logout")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .content("logout_token=$token"),
        )

    private fun login(sid: String = "01a22161-fe80-7000-8000-" + UUID.randomUUID().toString().takeLast(12)): Cookie =
        loginWithCookie(null, sid)

    private fun loginWithCookie(
        existing: Cookie?,
        sid: String,
    ): Cookie {
        val loginRequest = get("/api/v1/auth/login").param("returnTo", "/me")
        if (existing != null) loginRequest.cookie(existing)
        val start =
            mvc
                .perform(loginRequest)
                .andExpect(status().isFound)
                .andReturn()
                .response
        val preLogin = existing ?: extractCookie(start.getHeader("Set-Cookie"))
        val authorization = parseForm(URI.create(requireNotNull(start.redirectedUrl)).rawQuery)
        nonce = authorization.getValue("nonce")
        challenge = authorization.getValue("code_challenge")
        issuerSessionId = sid
        val callback =
            mvc
                .perform(
                    get("/api/v1/auth/callback")
                        .cookie(preLogin)
                        .param("state", authorization.getValue("state"))
                        .param("code", "mock-code"),
                ).andExpect(status().isFound)
                .andExpect(header().string("Location", "/me"))
                .andReturn()
                .response
        return extractCookie(callback.getHeader("Set-Cookie"))
    }

    class RedisContainer : GenericContainer<RedisContainer>(DockerImageName.parse("redis:7.4-alpine"))

    companion object {
        private const val SUBJECT = "01a22161-fe80-7000-8000-00000000a001"
        private const val LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"

        @Volatile
        private var issuerSessionId: String = "mock-sid"

        @Volatile
        private lateinit var nonce: String

        @Volatile
        private lateinit var challenge: String

        @Volatile
        private var accessExpiresIn = 900

        @Volatile
        private var rejectedProfileCalls = 0

        @Volatile
        private var rejectedToken: String? = null

        @Volatile
        private var refreshErrorCode: String? = null

        @Volatile
        private var idTokenSidOverride: String? = null

        @Volatile
        private var accessTokenSidOverride: String? = null

        @Volatile
        private var omitIdTokenSid = false

        @Volatile
        private var rotatedAccessSidOverride: String? = null

        @Volatile
        private var revoked: String? = null

        @Volatile
        private var onRefresh: (() -> Unit)? = null

        @Volatile
        private var onProfile: (() -> Unit)? = null

        @Volatile
        private var onProfileReject: (() -> Unit)? = null

        @Volatile
        private var stalledRevoke: Pair<CountDownLatch, CountDownLatch>? = null

        private val refreshCalls = AtomicInteger()
        private val profileTokens: MutableList<String> = Collections.synchronizedList(mutableListOf())

        private val signingKey: RSAKey = RSAKeyGenerator(2048).keyID("issuer").generate()
        private val assertionKey: RSAKey = RSAKeyGenerator(2048).keyID("test-client").algorithm(JWSAlgorithm.RS256).generate()

        @Container
        @JvmField
        val redis = RedisContainer().withExposedPorts(6379)

        private val serverExecutor = Executors.newCachedThreadPool()
        private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply { executor = serverExecutor }
        private val issuer = "http://127.0.0.1:${server.address.port}"
        private val keyFile = Files.createTempFile("bff-lock-test", ".jwk")

        init {
            Files.writeString(keyFile, assertionKey.toJSONString())
            server.createContext("/.well-known/openid-configuration") {
                it.writeJson(
                    """
                    {"issuer":"$issuer","authorization_endpoint":"$issuer/authorize","token_endpoint":"$issuer/token",
                    "jwks_uri":"$issuer/jwks","revocation_endpoint":"$issuer/revoke","end_session_endpoint":"$issuer/end-session",
                    "response_types_supported":["code"],"subject_types_supported":["public"],
                    "id_token_signing_alg_values_supported":["RS256"]}
                    """.trimIndent(),
                )
            }
            server.createContext("/jwks") { it.writeJson(JWKSet(signingKey.toPublicJWK()).toString()) }
            server.createContext("/token", ::token)
            server.createContext("/revoke", ::revoke)
            installAccountHandlers(server)
            server.createContext("/api/v1/profiles/me", ::profile)
            server.start()
        }

        private fun token(exchange: HttpExchange) {
            val fields = parseForm(exchange.requestBody.bufferedReader().use { it.readText() })
            val refresh = fields["grant_type"] == "refresh_token"
            if (refresh) {
                refreshCalls.incrementAndGet()
                onRefresh?.invoke()
                refreshErrorCode?.let {
                    exchange.writeJson("""{"error":"$it"}""", 400)
                    return
                }
            } else {
                val digest = MessageDigest.getInstance("SHA-256").digest(fields.getValue("code_verifier").toByteArray())
                check(Base64.getUrlEncoder().withoutPadding().encodeToString(digest) == challenge)
            }
            val id =
                if (refresh) {
                    null
                } else {
                    signed(listOf("web-bff")) {
                        claim("nonce", nonce)
                        if (!omitIdTokenSid) claim("sid", idTokenSidOverride ?: issuerSessionId)
                    }
                }
            val accessSid =
                if (refresh) {
                    rotatedAccessSidOverride ?: issuerSessionId
                } else {
                    accessTokenSidOverride ?: issuerSessionId
                }
            val access =
                signed(listOf("auth-service")) {
                    claim("client_id", "web-bff")
                    claim("roles", listOf("USER"))
                    claim("amr", listOf("pwd", "mfa"))
                    claim("sid", accessSid)
                    jwtID(UUID.randomUUID().toString())
                }
            val refreshToken = "refresh-${UUID.randomUUID()}"
            exchange.writeJson(
                """
                {"access_token":"$access","refresh_token":"$refreshToken",${id?.let { "\"id_token\":\"$it\"," } ?: ""}
                "scope":"openid auth.account:read","token_type":"Bearer","expires_in":${if (refresh) 900 else accessExpiresIn}}
                """.trimIndent(),
            )
        }

        private fun profile(exchange: HttpExchange) {
            val authorization = exchange.requestHeaders.getFirst("Authorization").orEmpty()
            val bearer = authorization.removePrefix("Bearer ")
            profileTokens += bearer
            onProfile?.invoke()
            if (rejectedToken != null && bearer == rejectedToken) {
                exchange.writeJson("{}", 401)
                return
            }
            if (rejectedProfileCalls > 0) {
                rejectedProfileCalls--
                onProfileReject?.invoke()
                exchange.writeJson("{}", 401)
                return
            }
            exchange.responseHeaders.set("ETag", "\"profile-1\"")
            exchange.writeJson("""{"userId":"$SUBJECT","nickname":"player"}""")
        }

        private fun revoke(exchange: HttpExchange) {
            stalledRevoke?.let { (entered, release) ->
                entered.countDown()
                release.await(8, TimeUnit.SECONDS)
            }
            val fields = parseForm(exchange.requestBody.bufferedReader().use { it.readText() })
            revoked = fields["token"]
            exchange.writeJson("{}")
        }

        private fun logoutToken(sid: String): String =
            signed(listOf("web-bff"), JOSEObjectType("logout+jwt")) {
                subject(null)
                expirationTime(Date.from(Instant.now().plusSeconds(120)))
                jwtID(UUID.randomUUID().toString())
                claim("events", mapOf(LOGOUT_EVENT to emptyMap<String, Any>()))
                claim("sid", sid)
            }

        private fun signed(
            audience: List<String>,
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
            val jws =
                JWSObject(
                    JWSHeader
                        .Builder(JWSAlgorithm.RS256)
                        .keyID(signingKey.keyID)
                        .type(type)
                        .build(),
                    Payload(payload.toJSONObject() + ("aud" to audience)),
                )
            jws.sign(RSASSASigner(signingKey))
            return jws.serialize()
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
        fun stopServer() {
            server.stop(0)
            serverExecutor.shutdownNow()
            Files.deleteIfExists(keyFile)
        }
    }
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

private fun extractCookie(header: String?): Cookie =
    Cookie("__Host-session", requireNotNull(header).substringAfter('=').substringBefore(';'))

private fun parseForm(data: String): Map<String, String> =
    data.split('&').associate {
        val (name, value) = it.split('=', limit = 2)
        name to URLDecoder.decode(value, Charsets.UTF_8)
    }

private fun HttpExchange.writeJson(
    body: String,
    status: Int = 200,
) {
    val bytes = body.toByteArray()
    responseHeaders.set("Content-Type", "application/json")
    sendResponseHeaders(status, bytes.size.toLong())
    responseBody.use { it.write(bytes) }
}
