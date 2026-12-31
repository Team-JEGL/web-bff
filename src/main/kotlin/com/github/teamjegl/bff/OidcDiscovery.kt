package com.github.teamjegl.bff

import org.slf4j.LoggerFactory
import org.springframework.web.client.ResourceAccessException
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.http.HttpTimeoutException
import java.time.Duration
import java.util.concurrent.ExecutionException
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import javax.net.ssl.SSLException

private val logger = LoggerFactory.getLogger("OidcDiscovery")

// Keep registration synchronous, including when the last HTTP call stalls.
internal fun <T> awaitDiscovery(
    timeout: Duration = Duration.ofSeconds(30),
    interval: Duration = Duration.ofSeconds(1),
    discover: () -> T,
): T {
    val task = FutureTask { retryDiscovery(interval, discover) }
    Thread.startVirtualThread(task)
    return try {
        task.waitForResult(timeout)
    } catch (failure: TimeoutException) {
        throw IllegalStateException("OIDC discovery timed out after $timeout", failure)
    } catch (failure: ExecutionException) {
        throw IllegalStateException("OIDC discovery failed", failure)
    } finally {
        task.cancel(true)
    }
}

private fun <T> retryDiscovery(
    interval: Duration,
    discover: () -> T,
): T {
    while (true) {
        try {
            return discover()
        } catch (failure: IllegalArgumentException) {
            val causes = generateSequence<Throwable>(failure) { it.cause }.toList()
            if (causes.none { it is ResourceAccessException } ||
                causes.any { it is SSLException } ||
                causes.none { it.isConnectionFailure() }
            ) {
                throw failure
            }
            logger.warn("OIDC discovery connection unavailable, retrying in {}", interval)
            Thread.sleep(interval)
        }
    }
}

private fun Throwable.isConnectionFailure() = this is ConnectException || this is SocketTimeoutException || this is HttpTimeoutException

private fun <T> FutureTask<T>.waitForResult(timeout: Duration): T =
    try {
        get(timeout.toNanos(), TimeUnit.NANOSECONDS)
    } catch (failure: InterruptedException) {
        Thread.currentThread().interrupt()
        throw IllegalStateException("OIDC discovery interrupted", failure)
    }
