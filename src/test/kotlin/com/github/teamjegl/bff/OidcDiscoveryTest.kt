package com.github.teamjegl.bff

import com.sun.net.httpserver.HttpServer
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import org.springframework.security.oauth2.client.registration.ClientRegistrations
import org.springframework.web.client.ResourceAccessException
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.time.Duration
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLHandshakeException

class OidcDiscoveryTest {
    private val host = java.net.InetAddress.getByName("127.0.0.1")
    private val address = InetSocketAddress(host, ServerSocket(0, 1, host).use { it.localPort })
    private val issuer = "http://127.0.0.1:${address.port}"
    private val interval = Duration.ofMillis(30)

    private fun discover() = ClientRegistrations.fromOidcIssuerLocation(issuer)

    private fun auth(id: String = issuer): HttpServer =
        HttpServer.create(address, 0).apply {
            createContext("/.well-known/openid-configuration") {
                it.issuerJson(
                    """{"issuer":"$id","authorization_endpoint":"$issuer/authorize","token_endpoint":"$issuer/token",
                    "jwks_uri":"$issuer/jwks","response_types_supported":["code"],"subject_types_supported":["public"],
                    "id_token_signing_alg_values_supported":["RS256"]}""",
                )
            }
            start()
        }

    @Test
    fun immediateSuccess() {
        val server = auth()
        try {
            assertThat(awaitDiscovery { discover() }).isNotNull()
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun refusedConnectionRecoversInSameStartup() {
        var server: HttpServer? = null
        var attempts = 0
        try {
            awaitDiscovery(Duration.ofSeconds(5), interval) {
                attempts++
                try {
                    discover()
                } finally {
                    if (attempts == 1) server = auth()
                }
            }
            assertThat(attempts).isEqualTo(2)
        } finally {
            server?.stop(0)
        }
    }

    @Test
    fun refusedConnectionExpires() {
        assertThatThrownBy { awaitDiscovery(Duration.ofMillis(300), interval) { discover() } }
            .hasMessageContaining("OIDC discovery timed out")
    }

    @Test
    fun realDelayedAuthRecoversWithoutRestart() {
        val delay = Duration.ofMillis(29_080)
        val start = System.nanoTime()
        val ready =
            FutureTask {
                Thread.sleep(delay)
                auth().also { println("Local Auth ready after ${Duration.ofNanos(System.nanoTime() - start)}") }
            }
        Thread.startVirtualThread(ready)
        var attempts = 0
        try {
            val registration =
                awaitDiscovery {
                    attempts++
                    discover()
                }
            val elapsed = Duration.ofNanos(System.nanoTime() - start)
            println("Local discovery recovered after $elapsed ($attempts attempts)")
            assertThat(registration).isNotNull()
            assertThat(attempts).isGreaterThan(1)
            assertThat(elapsed).isGreaterThanOrEqualTo(delay)
        } finally {
            ready.get(35, TimeUnit.SECONDS).stop(0)
        }
    }

    @Test
    fun deadlineClosesStalledHttpConnection() {
        ServerSocket(0, 1, host).use { listener ->
            listener.soTimeout = 5000
            val peer =
                FutureTask {
                    listener.accept().use { socket ->
                        socket.soTimeout = 5000
                        val input = socket.getInputStream().bufferedReader()
                        val request = input.readLine()
                        while (!input.readLine().isNullOrEmpty()) {
                            // Consume headers, then deliberately withhold the response.
                        }
                        request to input.read()
                    }
                }
            Thread.startVirtualThread(peer)
            val start = System.nanoTime()
            assertThatThrownBy {
                awaitDiscovery(Duration.ofSeconds(2), interval) {
                    ClientRegistrations.fromOidcIssuerLocation("http://127.0.0.1:${listener.localPort}")
                }
            }.hasMessageContaining("OIDC discovery timed out")
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isBetween(Duration.ofSeconds(2), Duration.ofSeconds(4))
            val (request, eof) = peer.get(2, TimeUnit.SECONDS)
            assertThat(request).startsWith("GET /.well-known/openid-configuration ")
            assertThat(eof).isEqualTo(-1)
        }
    }

    @ParameterizedTest
    @ValueSource(ints = [200, 404, 503])
    fun invalidMetadataAndHttpErrorsAreFatal(status: Int) {
        val requests = AtomicInteger()
        val server = HttpServer.create(address, 0)
        server.createContext("/.well-known/openid-configuration") {
            requests.incrementAndGet()
            it.issuerJson("{}", status)
        }
        server.start()
        try {
            assertThatThrownBy { awaitDiscovery(Duration.ofSeconds(2), interval) { discover() } }
                .hasMessageContaining("OIDC discovery failed")
            assertThat(requests.get()).isOne()
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun issuerMismatchFailsImmediately() {
        val server = auth("https://wrong.invalid")
        var attempts = 0
        try {
            assertThatThrownBy {
                awaitDiscovery(Duration.ofSeconds(2), interval) {
                    attempts++
                    discover()
                }
            }.hasMessageContaining("OIDC discovery failed")
            assertThat(attempts).isOne()
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun tlsFailureIsFatal() {
        val failure = SSLHandshakeException("untrusted").apply { initCause(java.net.SocketTimeoutException()) }
        val wrapped = IllegalArgumentException(ResourceAccessException("TLS", failure))
        assertThatThrownBy { awaitDiscovery(Duration.ofSeconds(2), interval) { throw wrapped } }
            .hasRootCauseInstanceOf(java.net.SocketTimeoutException::class.java)
            .hasMessageContaining("OIDC discovery failed")
    }
}
