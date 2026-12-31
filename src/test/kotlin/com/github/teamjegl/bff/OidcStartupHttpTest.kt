package com.github.teamjegl.bff

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.sun.net.httpserver.HttpServer
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.springframework.boot.builder.SpringApplicationBuilder
import org.testcontainers.containers.GenericContainer
import org.testcontainers.utility.DockerImageName
import java.net.ConnectException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

class OidcStartupHttpTest {
    private val host = InetAddress.getByName("127.0.0.1")
    private val port = ServerSocket(0, 1, host).use { it.localPort }
    private val auth = HttpServer.create(InetSocketAddress(host, 0), 0)
    private val issuer = "http://127.0.0.1:${auth.address.port}"
    private val pending = CountDownLatch(1)
    private val release = CountDownLatch(1)

    @Test
    fun sessionEndpointOnlyOpensAfterValidatedDiscovery(
        @TempDir dir: Path,
    ) {
        auth.createContext("/.well-known/openid-configuration") {
            pending.countDown()
            check(release.await(15, TimeUnit.SECONDS))
            it.issuerJson(
                """{"issuer":"$issuer","authorization_endpoint":"$issuer/authorize","token_endpoint":"$issuer/token",
                "jwks_uri":"$issuer/jwks","revocation_endpoint":"$issuer/revoke","response_types_supported":["code"],
                "subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]}""",
            )
        }
        auth.start()
        try {
            GenericContainer(DockerImageName.parse("redis:7.4-alpine")).withExposedPorts(6379).use { redis ->
                redis.start()
                verifyStartup(dir, redis)
            }
        } finally {
            auth.stop(0)
        }
    }

    private fun verifyStartup(
        dir: Path,
        redis: GenericContainer<*>,
    ) {
        val startup = FutureTask { startBff(dir, redis) }
        Thread.startVirtualThread(startup)
        try {
            assertThat(pending.await(30, TimeUnit.SECONDS)).isTrue()
            assertThatThrownBy { session() }.isInstanceOf(ConnectException::class.java)
        } finally {
            release.countDown()
            startup.get(30, TimeUnit.SECONDS).use {
                assertThat(session()).isEqualTo(200)
            }
        }
    }

    private fun session(): Int {
        val request =
            HttpRequest
                .newBuilder(URI.create("http://127.0.0.1:$port/api/v1/session"))
                .timeout(Duration.ofSeconds(5))
                .build()
        return HttpClient.newHttpClient().use { it.send(request, HttpResponse.BodyHandlers.discarding()).statusCode() }
    }

    private fun startBff(
        dir: Path,
        redis: GenericContainer<*>,
    ) = SpringApplicationBuilder(BffApplication::class.java)
        .run(
            "--server.address=127.0.0.1",
            "--server.port=$port",
            "--spring.data.redis.host=${redis.host}",
            "--spring.data.redis.port=${redis.firstMappedPort}",
            "--bff.issuer=$issuer",
            "--bff.user-service-base-url=$issuer",
            "--bff.signing-jwk=${testKey(dir)}",
            "--bff.browser-origin=https://platform.invalid",
            "--bff.session-lifetime=8h",
            "--bff.idle-timeout=30m",
            "--bff.scopes=openid,auth.account:read,auth.session:manage",
            "--bff.access-token-audience=auth-service",
            "--bff.post-logout-redirect-uri=https://platform.invalid/",
        )

    private fun testKey(dir: Path): Path {
        val key = RSAKeyGenerator(2048).keyID("test-client").algorithm(JWSAlgorithm.RS256).generate()
        return Files.writeString(dir.resolve("client.jwk"), key.toJSONString())
    }
}
