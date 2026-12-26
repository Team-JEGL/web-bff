package com.github.teamjegl.bff

import com.sun.net.httpserver.HttpExchange
import jakarta.servlet.http.Cookie
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.content
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.header
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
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
        code: String = "PROFILE_IMAGE_NOT_FOUND",
    ) {
        val type = "urn:team-jegl:problem:" + code.lowercase().replace('_', '-')
        val problem =
            """{"type":"$type","title":"Problem","status":$status,"instance":"/internal/$reason","code":"$code",""" +
                """"traceId":"4bf92f3577b34da6a3ce929d0e0e4736","detail":"$reason","internal":"$reason"}"""
        responseHeaders.set("X-Reason", reason)
        responseHeaders.set("Content-Type", "application/problem+json")
        sendResponseHeaders(status, 0)
        responseBody.use { it.write(problem.toByteArray()) }
    }

    @Test
    fun `image GET rejects uppercase and non-v7 UUIDs before any user service call`() {
        val calls = AtomicInteger()
        withImageServer({ exchange ->
            calls.incrementAndGet()
            exchange.png(byteArrayOf(1))
        }) {
            val session = imageLogin()
            for (id in listOf("01A22161-FE80-7000-8000-00000000A002", "6f1c2d3e-4b5a-4c6d-8e7f-0123456789ab")) {
                val path = "/api/v1/profiles/$id/image"
                mvc
                    .perform(get(path).cookie(session))
                    .andExpect(status().isBadRequest)
                    .andExpect(jsonPath("$.code").value("VALIDATION_FAILED"))
                    .andExpect(jsonPath("$.instance").value(path))
            }
            assertThat(calls.get()).isZero()
        }
    }

    @Test
    fun `image GET forwards sanitized downstream 403 and 5xx problems`() {
        val status = AtomicInteger(403)
        withImageServer({ exchange -> exchange.error(status.get(), "policy", "AUTH_FORBIDDEN") }) {
            val session = imageLogin()
            mvc
                .perform(get(IMAGE_PATH).cookie(session))
                .andExpect(status().isForbidden)
                .andExpect(content().contentType("application/problem+json"))
                .andExpect(jsonPath("$.code").value("AUTH_FORBIDDEN"))
                .andExpect(jsonPath("$.detail").value("policy"))
                .andExpect(jsonPath("$.instance").value(IMAGE_PATH))
                .andExpect(jsonPath("$.internal").doesNotExist())
                .andExpect(header().doesNotExist("X-Reason"))
                .andExpect(header().string("Cache-Control", "no-store"))
            for (failure in listOf(500, 502, 503)) {
                status.set(failure)
                mvc
                    .perform(get(IMAGE_PATH).cookie(session))
                    .andExpect(status().`is`(failure))
                    .andExpect(content().contentType("application/problem+json"))
                    .andExpect(jsonPath("$.status").value(failure))
                    .andExpect(jsonPath("$.code").value("AUTH_FORBIDDEN"))
                    .andExpect(jsonPath("$.traceId").value("4bf92f3577b34da6a3ce929d0e0e4736"))
                    .andExpect(jsonPath("$.detail").doesNotExist())
                    .andExpect(jsonPath("$.instance").value(IMAGE_PATH))
                    .andExpect(jsonPath("$.internal").doesNotExist())
                    .andExpect(header().doesNotExist("X-Reason"))
                    .andExpect(header().string("Cache-Control", "no-store"))
                    .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                    .andExpect(header().string(CROSS_ORIGIN_RESOURCE_POLICY, "same-origin"))
            }
        }
    }

    @Test
    fun `image GET answers 503 without details for malformed 5xx and dropped connections`() {
        val faults =
            listOf<(HttpExchange) -> Unit>(
                { it.plain(500, "text/html", "<html>private</html>") },
                { it.plain(502, "application/problem+json", """{"title":"private","status":502}""") },
                { it.plain(503, "application/problem+json", "private") },
                { it.close() },
            )
        for (fault in faults) {
            withImageServer(fault) {
                val body =
                    mvc
                        .perform(get(IMAGE_PATH).cookie(imageLogin()))
                        .andExpect(status().isServiceUnavailable)
                        .andExpect(content().contentType("application/problem+json"))
                        .andExpect(jsonPath("$.code").value("DEPENDENCY_UNAVAILABLE"))
                        .andExpect(jsonPath("$.instance").value(IMAGE_PATH))
                        .andExpect(jsonPath("$.detail").doesNotExist())
                        .andReturn()
                        .response.contentAsString
                assertThat(body).doesNotContain("private")
            }
        }
    }

    private fun HttpExchange.plain(
        status: Int,
        type: String,
        body: String,
    ) {
        responseHeaders.set("Content-Type", type)
        sendResponseHeaders(status, 0)
        responseBody.use { it.write(body.toByteArray()) }
    }

    @Test
    fun `image GET answers 503 at the concurrency limit without a user service call and frees the slots`() {
        val limit = 8
        val entered = CountDownLatch(limit)
        val release = CountDownLatch(1)
        val calls = AtomicInteger()
        withImageServer({ exchange ->
            calls.incrementAndGet()
            entered.countDown()
            release.await(10, TimeUnit.SECONDS)
            exchange.png(byteArrayOf(1, 2, 3))
        }) {
            val session = imageLogin()
            Executors.newFixedThreadPool(limit).use { executor ->
                val pending =
                    (1..limit).map {
                        executor.submit<Int> {
                            mvc
                                .perform(get(IMAGE_PATH).cookie(session))
                                .andReturn()
                                .response.status
                        }
                    }
                try {
                    assertThat(entered.await(10, TimeUnit.SECONDS)).isTrue()
                    mvc
                        .perform(get(IMAGE_PATH).cookie(session))
                        .andExpect(status().isServiceUnavailable)
                        .andExpect(header().string("Retry-After", "1"))
                        .andExpect(header().string(CROSS_ORIGIN_RESOURCE_POLICY, "same-origin"))
                        .andExpect(jsonPath("$.code").value("DEPENDENCY_UNAVAILABLE"))
                    assertThat(calls.get()).isEqualTo(limit)
                } finally {
                    release.countDown()
                }
                assertThat(pending.map { it.get(10, TimeUnit.SECONDS) }).containsOnly(200)
            }
            mvc.perform(get(IMAGE_PATH).cookie(session)).andExpect(status().isOk)
            assertThat(calls.get()).isEqualTo(limit + 1)
        }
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
                .andExpect(header().string(CROSS_ORIGIN_RESOURCE_POLICY, "same-origin"))
            assertThat(calls.get()).isOne()

            // The next lookup models losing follower access, then the image being absent.
            val bodies =
                (0..1).map { index ->
                    val body =
                        mvc
                            .perform(get(IMAGE_PATH).cookie(session))
                            .andExpect(status().isNotFound)
                            .andExpect(content().contentType("application/problem+json"))
                            .andExpect(jsonPath("$.code").value("PROFILE_IMAGE_NOT_FOUND"))
                            .andExpect(jsonPath("$.instance").value(IMAGE_PATH))
                            .andExpect(jsonPath("$.detail").doesNotExist())
                            .andExpect(header().doesNotExist("X-Reason"))
                            .andExpect(header().string("Cache-Control", "no-store"))
                            .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                            .andExpect(header().string(CROSS_ORIGIN_RESOURCE_POLICY, "same-origin"))
                            .andReturn()
                            .response.contentAsString
                    assertThat(calls.get()).isEqualTo(index + 2)
                    assertThat(body).doesNotContain("private", "missing")
                    body
                }
            assertThat(bodies[0]).isEqualTo(bodies[1])
        }
    }
}
