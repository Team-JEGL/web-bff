package com.github.teamjegl.bff

import com.sun.net.httpserver.HttpServer
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.mock.http.client.MockClientHttpResponse
import org.springframework.web.client.RestClient
import java.io.IOException
import java.io.InputStream
import java.net.InetSocketAddress

class ProfileImageResponseTest {
    private val client = RestClient.builder().requestFactory(oidcRequestFactory()).build()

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
    fun `private and absent images have identical responses`() {
        val hidden = fetch("private".toByteArray(), "application/problem+json", HttpStatus.NOT_FOUND)
        val absent = fetch("missing".toByteArray(), "text/html", HttpStatus.NOT_FOUND)
        assertThat(hidden.statusCode).isEqualTo(HttpStatus.NOT_FOUND)
        assertThat(hidden.body).isNull()
        assertThat(hidden).isEqualTo(absent)
    }

    @Test
    fun `only expected error statuses survive and no downstream details escape`() {
        for (status in listOf(HttpStatus.BAD_REQUEST, HttpStatus.UNAUTHORIZED, HttpStatus.FORBIDDEN)) {
            val result = fetch("secret".toByteArray(), "application/problem+json", status)
            assertThat(result.statusCode).isEqualTo(status)
            assertThat(result.body).isNull()
        }
        for (status in listOf(HttpStatus.FOUND, HttpStatus.INTERNAL_SERVER_ERROR, HttpStatus.SERVICE_UNAVAILABLE)) {
            assertUnavailable(fetch("secret".toByteArray(), status = status))
        }
    }

    @Test
    fun `read failure never exposes a partial body or exception details`() {
        val broken =
            object : InputStream() {
                override fun read(): Int = throw IOException("private storage path")
            }
        val response = MockClientHttpResponse(broken, HttpStatus.OK)
        response.headers.set(HttpHeaders.CONTENT_TYPE, "image/jpeg")
        assertUnavailable(profileImageResponse(response))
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
                        profileImageResponse(response)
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
