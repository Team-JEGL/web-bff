package com.github.teamjegl.bff

import com.sun.net.httpserver.HttpServer
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.mock.http.client.MockClientHttpResponse
import org.springframework.web.client.RestClient
import tools.jackson.databind.json.JsonMapper
import tools.jackson.databind.node.ObjectNode
import java.io.IOException
import java.io.InputStream
import java.net.InetSocketAddress

private const val PROBLEM = "application/problem+json"
private val SERVER_ERRORS =
    listOf(
        HttpStatus.INTERNAL_SERVER_ERROR,
        HttpStatus.BAD_GATEWAY,
        HttpStatus.SERVICE_UNAVAILABLE,
        HttpStatus.GATEWAY_TIMEOUT,
    )

class ProfileImageResponseTest {
    private val client = RestClient.builder().requestFactory(oidcRequestFactory()).build()
    private val mapper = JsonMapper.builder().build()

    @Test
    fun `allowed types preserve every byte and replace upstream headers`() {
        val bytes = ByteArray(4096) { it.toByte() }
        for (type in listOf("image/jpeg", "image/png", "image/webp")) {
            val result = fetch(bytes, type)
            assertThat(result.statusCode).isEqualTo(HttpStatus.OK)
            assertThat(result.headers.contentType.toString()).isEqualTo(type)
            assertThat(result.body).isEqualTo(bytes)
        }
    }

    @Test
    fun `the actual byte limit holds with fixed length and chunked transfers`() {
        val limit = 5 * 1024 * 1024
        val bytes = ByteArray(limit) { it.toByte() }
        for (chunked in listOf(false, true)) {
            val result = fetch(bytes, chunked = chunked)
            assertThat(result.statusCode).isEqualTo(HttpStatus.OK)
            assertThat(result.body).isEqualTo(bytes)
            assertUnavailable(fetch(bytes.copyOf(limit + 1), chunked = chunked))
        }
    }

    @Test
    fun `empty bodies and missing or unsafe content types fail closed`() {
        assertUnavailable(fetch(byteArrayOf()))
        for (type in listOf(null, "image/*", "image/svg+xml", "text/html", "application/json", "image/png, text/html", "bad")) {
            assertUnavailable(fetch("secret".toByteArray(), type))
        }
    }

    @Test
    fun `private and absent images have identical sanitized 404 problems`() {
        val hidden = fetch(problem(404, "PROFILE_IMAGE_NOT_FOUND", "visibility FOLLOWERS denied"), PROBLEM, HttpStatus.NOT_FOUND)
        val absent = fetch(problem(404, "PROFILE_IMAGE_NOT_FOUND", "no object at s3://bucket/key"), PROBLEM, HttpStatus.NOT_FOUND)
        for (result in listOf(hidden, absent)) {
            assertThat(result.statusCode).isEqualTo(HttpStatus.NOT_FOUND)
            assertThat(result.headers.contentType.toString()).isEqualTo(PROBLEM)
            val body = mapper.readTree(result.body) as ObjectNode
            assertThat(body.propertyNames()).containsExactlyInAnyOrder("type", "title", "status", "instance", "code", "traceId")
            assertThat(body.get("instance").asString()).isEqualTo(IMAGE_PATH)
        }
        assertThat(hidden.body).isEqualTo(absent.body)
    }

    @Test
    fun `client error problems are checked and sanitized while 401 stays bare`() {
        for (status in listOf(HttpStatus.BAD_REQUEST, HttpStatus.FORBIDDEN)) {
            val result = fetch(problem(status.value(), "AUTH_FORBIDDEN", "kept detail", extra = true), PROBLEM, status)
            assertThat(result.statusCode).isEqualTo(status)
            assertThat(result.headers.contentType.toString()).isEqualTo(PROBLEM)
            val body = mapper.readTree(result.body) as ObjectNode
            assertThat(body.get("code").asString()).isEqualTo("AUTH_FORBIDDEN")
            assertThat(body.get("detail").asString()).isEqualTo("kept detail")
            assertThat(body.get("instance").asString()).isEqualTo(IMAGE_PATH)
            assertThat(body.has("internal")).isFalse()
        }
        val unauthorized = fetch("secret".toByteArray(), PROBLEM, HttpStatus.UNAUTHORIZED)
        assertThat(unauthorized.statusCode).isEqualTo(HttpStatus.UNAUTHORIZED)
        assertThat(unauthorized.body).isNull()
    }

    @Test
    fun `invalid problems, token echoes and other statuses become 503 without details`() {
        for (status in listOf(HttpStatus.BAD_REQUEST, HttpStatus.FORBIDDEN, HttpStatus.NOT_FOUND) + SERVER_ERRORS) {
            assertUnavailable(fetch("secret".toByteArray(), PROBLEM, status))
            assertUnavailable(fetch(problem(status.value(), "AUTH_FORBIDDEN", "x"), "text/html", status))
            assertUnavailable(fetch(problem(status.value() + 1, "AUTH_FORBIDDEN", "x"), PROBLEM, status))
            assertUnavailable(fetch(ByteArray(64 * 1024 + 1) { ' '.code.toByte() }, PROBLEM, status))
        }
        for (status in listOf(HttpStatus.FORBIDDEN, HttpStatus.INTERNAL_SERVER_ERROR)) {
            val echoed = problem(status.value(), "AUTH_FORBIDDEN", "token secret-token leaked")
            assertUnavailable(fetch(echoed, PROBLEM, status, secrets = listOf("secret-token")))
        }
        for (status in listOf(HttpStatus.FOUND, HttpStatus.CONFLICT)) {
            assertUnavailable(fetch(problem(status.value(), "INTERNAL_ERROR", "x"), PROBLEM, status))
        }
    }

    @Test
    fun `contract 5xx problems keep status code and traceId without extension members`() {
        for (status in SERVER_ERRORS) {
            val result = fetch(problem(status.value(), "STORAGE_FAILED", "kept detail", extra = true), PROBLEM, status)
            assertThat(result.statusCode).isEqualTo(status)
            assertThat(result.headers.contentType.toString()).isEqualTo(PROBLEM)
            val body = mapper.readTree(result.body) as ObjectNode
            assertThat(body.propertyNames())
                .containsExactlyInAnyOrder("type", "title", "status", "instance", "code", "traceId", "detail")
            assertThat(body.get("status").asInt()).isEqualTo(status.value())
            assertThat(body.get("code").asString()).isEqualTo("STORAGE_FAILED")
            assertThat(body.get("traceId").asString()).isEqualTo("4bf92f3577b34da6a3ce929d0e0e4736")
            assertThat(body.get("instance").asString()).isEqualTo(IMAGE_PATH)
        }
    }

    private fun problem(
        status: Int,
        code: String,
        detail: String,
        extra: Boolean = false,
    ): ByteArray =
        mapper.writeValueAsBytes(
            buildMap {
                put("type", "urn:team-jegl:problem:${code.lowercase().replace('_', '-')}")
                put("title", "Problem")
                put("status", status)
                put("instance", "/internal/storage/path")
                put("code", code)
                put("traceId", "4bf92f3577b34da6a3ce929d0e0e4736")
                put("detail", detail)
                if (extra) put("internal", "secret")
            },
        )

    @Test
    fun `read failure never exposes a partial body or exception details`() {
        val broken =
            object : InputStream() {
                override fun read(): Int = throw IOException("private storage path")
            }
        val response = MockClientHttpResponse(broken, HttpStatus.OK)
        response.headers.set(HttpHeaders.CONTENT_TYPE, "image/jpeg")
        assertUnavailable(profileImageResponse(response, IMAGE_PATH, mapper))
    }

    private fun assertUnavailable(result: ResponseEntity<ByteArray>) {
        assertThat(result.statusCode).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE)
        assertThat(result.body).isNull()
    }

    private fun fetch(
        bytes: ByteArray,
        type: String? = "image/png",
        status: HttpStatus = HttpStatus.OK,
        chunked: Boolean = false,
        secrets: List<String> = emptyList(),
    ): ResponseEntity<ByteArray> {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { exchange ->
            exchange.use {
                type?.let { exchange.responseHeaders.add(HttpHeaders.CONTENT_TYPE, it) }
                exchange.responseHeaders.add(HttpHeaders.CACHE_CONTROL, "public")
                exchange.responseHeaders.add(HttpHeaders.SET_COOKIE, "token=secret")
                exchange.responseHeaders.add("X-Debug", "secret")
                exchange.sendResponseHeaders(status.value(), if (chunked) 0L else bytes.size.toLong())
                exchange.responseBody.write(bytes)
            }
        }
        server.start()
        try {
            val request = client.get().uri("http://127.0.0.1:${server.address.port}/")
            val result =
                requireNotNull(
                    request.exchange { _, response ->
                        val expectedLength = if (chunked || bytes.isEmpty()) -1L else bytes.size.toLong()
                        assertThat(response.headers.contentLength).isEqualTo(expectedLength)
                        profileImageResponse(response, IMAGE_PATH, mapper, secrets)
                    },
                )
            assertThat(result.headers.cacheControl).isEqualTo("no-store")
            assertThat(result.headers.getFirst("X-Content-Type-Options")).isEqualTo("nosniff")
            assertThat(result.headers.toString()).doesNotContain("secret")
            return result
        } finally {
            server.stop(0)
        }
    }
}
