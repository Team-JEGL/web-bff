package com.github.teamjegl.bff

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.sun.net.httpserver.HttpServer
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`
import org.springframework.http.HttpStatus
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.mock.web.MockHttpSession
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.OAuth2AccessToken
import org.springframework.security.oauth2.core.OAuth2RefreshToken
import org.springframework.security.oauth2.core.user.DefaultOAuth2User
import tools.jackson.databind.json.JsonMapper
import java.net.InetSocketAddress
import java.time.Instant
import java.util.Date
import java.util.UUID
import java.util.concurrent.ConcurrentLinkedQueue

class RelaySessionScopeTest {
    private val mapper = JsonMapper.builder().build()
    private val session = MockHttpSession()
    private val clients = HttpSessionOAuth2AuthorizedClientRepository()
    private val refresh = mock(ProfileTokenRefresh::class.java)
    private val lock = mock(ProfileSessionLock::class.java)
    private val user = SessionUser(UUID.randomUUID(), emptyList(), false)
    private val principal = DefaultOAuth2User(emptyList(), mapOf("sub" to user.userId.toString()), "sub")
    private val authentication = OAuth2AuthenticationToken(principal, principal.authorities, "platform")

    @Test
    fun `missing social read scope leaves the same session and token usable for catalog reads without refresh`() {
        val client = authorizedClient()
        session.setAttribute(SESSION_USER, user)
        clients.saveAuthorizedClient(client, authentication, request(BLOCKS), MockHttpServletResponse())
        val snapshot = SessionSnapshot(session.id, user, null, mapOf("platform" to client), null, null, false)
        `when`(lock.readSession(session.id)).thenReturn(snapshot)

        val calls = ConcurrentLinkedQueue<String>()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { exchange ->
            exchange.use {
                calls.add(it.requestURI.path)
                val authorized = it.requestHeaders.getFirst("Authorization") == "Bearer ${client.accessToken.tokenValue}"
                val body = """{"items":[]}""".toByteArray()
                it.responseHeaders.set("Content-Type", "application/json")
                it.sendResponseHeaders(if (authorized) 200 else 401, body.size.toLong())
                it.responseBody.write(body)
            }
        }
        server.start()
        try {
            val http = controller("http://127.0.0.1:${server.address.port}")
            val denied = MockHttpServletResponse()
            assertThat(http.relay(authentication, request(BLOCKS), denied)).isNull()
            assertThat(denied.status).isEqualTo(HttpStatus.FORBIDDEN.value())
            assertThat(mapper.readTree(denied.contentAsByteArray).path("code").asString()).isEqualTo("BFF_FORBIDDEN")
            assertThat(calls).isEmpty()
            assertThat(session.isInvalid).isFalse()
            verifyNoInteractions(refresh)

            val allowed = http.relay(authentication, request(CATEGORIES), MockHttpServletResponse())
            assertThat(allowed?.statusCode).isEqualTo(HttpStatus.OK)
            assertThat(calls).containsExactly(CATEGORIES)
            verifyNoInteractions(refresh)
        } finally {
            server.stop(0)
        }
    }

    private fun request(path: String) = MockHttpServletRequest("GET", path).apply { setSession(this@RelaySessionScopeTest.session) }

    private fun controller(origin: String): RelayHttp {
        val policy = mock(BffPolicy::class.java)
        `when`(policy.scopes).thenReturn(setOf(SOCIAL_READ, SOCIAL_WRITE, CATALOG_READ, CATALOG_WRITE))
        val problems = ProblemResponses(mapper)
        val relay = SessionTokenRelay(clients, refresh, problems, lock, mock(SessionRevocations::class.java))
        return RelayHttp(relay, RelayDownstream(origin, origin, policy, mapper), problems)
    }

    private fun authorizedClient(): OAuth2AuthorizedClient {
        val registration =
            ClientRegistration
                .withRegistrationId("platform")
                .clientId("web-bff")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://platform.invalid/callback")
                .authorizationUri("https://issuer.invalid/authorize")
                .tokenUri("https://issuer.invalid/token")
                .build()
        val now = Instant.now()
        val expiry = now.plusSeconds(900)
        val claims =
            JWTClaimsSet
                .Builder()
                .subject(authentication.name)
                .audience(listOf("social-service", "content-service"))
                .claim("scope", "$SOCIAL_WRITE $CATALOG_READ $CATALOG_WRITE")
                .expirationTime(Date.from(expiry))
                .build()
        val jwt = SignedJWT(JWSHeader(JWSAlgorithm.RS256), claims)
        jwt.sign(RSASSASigner(RSAKeyGenerator(2048).generate()))
        val access = OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, jwt.serialize(), now, expiry)
        return OAuth2AuthorizedClient(registration, authentication.name, access, OAuth2RefreshToken("test-refresh", now))
    }
}
