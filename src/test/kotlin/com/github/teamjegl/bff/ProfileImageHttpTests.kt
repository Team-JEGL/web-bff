package com.github.teamjegl.bff

import com.sun.net.httpserver.HttpExchange
import jakarta.servlet.http.Cookie
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.content
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.header
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger

internal const val IMAGE_PATH = "/api/v1/profiles/01a22161-fe80-7000-8000-00000000a002/image"

/** JUnit contract tests run by SessionHttpTest with its real login, session store and mock issuer. */
interface ProfileImageHttpTests {
    val mvc: MockMvc

    fun imageLogin(
        audience: List<String> = listOf("auth-service", "user-service"),
        scope: String = "openid user.profile:read",
    ): Cookie

    fun withImageServer(
        handler: (HttpExchange) -> Unit,
        test: () -> Unit,
    )

    fun imageRefreshCount(): Int

    fun dropImageScope()

    fun changeImageSubject()

    fun verifyImageToken(token: String)

    private fun HttpExchange.error(
        status: Int,
        reason: String,
    ) {
        responseHeaders.set("X-Reason", reason)
        responseHeaders.set("Content-Type", "application/problem+json")
        sendResponseHeaders(status, 0)
        responseBody.use { it.write(reason.toByteArray()) }
    }

    @Test
    fun `image GET refreshes once and sends the signed requester token for another user without changing bytes`() {
        val bytes = ByteArray(128 * 1024) { it.toByte() }
        val tokens = Collections.synchronizedList(mutableListOf<String>())
        withImageServer({ exchange ->
            check(exchange.requestURI.toString() == IMAGE_PATH)
            check(exchange.requestHeaders.getFirst("Cookie") == null)
            tokens.add(exchange.requestHeaders.getFirst("Authorization").removePrefix("Bearer "))
            if (tokens.size == 1) {
                exchange.error(401, "private")
            } else {
                exchange.png(bytes)
            }
        }) {
            val session = imageLogin()
            val before = imageRefreshCount()
            mvc
                .perform(get(IMAGE_PATH).cookie(session).header("Authorization", "Bearer browser").param("userId", "ignored"))
                .andExpect(status().isOk)
                .andExpect(content().contentType("image/png"))
                .andExpect(content().bytes(bytes))
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
            assertThat(imageRefreshCount()).isEqualTo(before + 1)
            assertThat(tokens).hasSize(2).doesNotHaveDuplicates()
            tokens.forEach(::verifyImageToken)
        }
    }

    @Test
    fun `image GET requires a session and exact delegation before any user service call`() {
        val calls = AtomicInteger()
        withImageServer({ exchange ->
            calls.incrementAndGet()
            exchange.error(500, "unexpected")
        }) {
            mvc.perform(get(IMAGE_PATH)).andExpect(status().isUnauthorized)
            val wrongAudience = imageLogin(listOf("auth-service"))
            mvc.perform(get(IMAGE_PATH).cookie(wrongAudience)).andExpect(status().isForbidden)
            val wrongScope = imageLogin(scope = "user.profile.public:read user.profile:read-extra")
            mvc.perform(get(IMAGE_PATH).cookie(wrongScope)).andExpect(status().isForbidden)
            mvc.perform(get("/api/v1/profiles/invalid/image").cookie(wrongScope)).andExpect(status().isBadRequest)
            assertThat(calls.get()).isZero()
        }
    }

    @Test
    fun `image retry refuses a refreshed token that lost the read scope`() {
        val calls = AtomicInteger()
        withImageServer({ exchange ->
            calls.incrementAndGet()
            exchange.error(401, "private")
        }) {
            val session = imageLogin()
            dropImageScope()
            val before = imageRefreshCount()
            mvc.perform(get(IMAGE_PATH).cookie(session)).andExpect(status().isForbidden)
            assertThat(imageRefreshCount()).isEqualTo(before + 1)
            assertThat(calls.get()).isOne()
        }
    }

    @Test
    fun `image retry cannot switch the requester to the image owner`() {
        val calls = AtomicInteger()
        withImageServer({ exchange ->
            calls.incrementAndGet()
            exchange.error(401, "private")
        }) {
            val session = imageLogin()
            changeImageSubject()
            mvc.perform(get(IMAGE_PATH).cookie(session)).andExpect(status().isUnauthorized)
            assertThat(calls.get()).isOne()
        }
    }

    private fun HttpExchange.png(bytes: ByteArray) {
        responseHeaders.set("Content-Type", "image/png")
        sendResponseHeaders(200, 0)
        responseBody.use { it.write(bytes) }
    }

    @Test
    fun `image GET rechecks the same URL after unfollow and hides private and missing images alike`() {
        val calls = AtomicInteger()
        val bytes = byteArrayOf(1, 0, -1)
        withImageServer({ exchange ->
            check(exchange.requestURI.toString() == IMAGE_PATH)
            when (calls.incrementAndGet()) {
                1 -> exchange.png(bytes)
                2 -> exchange.error(404, "private")
                else -> exchange.error(404, "missing")
            }
        }) {
            val session = imageLogin()
            mvc
                .perform(get(IMAGE_PATH).cookie(session))
                .andExpect(status().isOk)
                .andExpect(content().bytes(bytes))
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
            assertThat(calls.get()).isOne()

            // The next lookup models losing follower access, then the image being absent.
            repeat(2) { index ->
                mvc
                    .perform(get(IMAGE_PATH).cookie(session))
                    .andExpect(status().isNotFound)
                    .andExpect(content().bytes(byteArrayOf()))
                    .andExpect(header().doesNotExist("Content-Type"))
                    .andExpect(header().doesNotExist("X-Reason"))
                    .andExpect(header().string("Cache-Control", "no-store"))
                    .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                assertThat(calls.get()).isEqualTo(index + 2)
            }
        }
    }
}
