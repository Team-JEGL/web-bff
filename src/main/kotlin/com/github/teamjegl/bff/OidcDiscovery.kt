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

internal val DISCOVERY_TIMEOUT: Duration = Duration.ofSeconds(60)
private val logger = LoggerFactory.getLogger("OidcDiscovery")

// Keep registration synchronous, including when the last HTTP call stalls.
internal fun <T> awaitDiscovery(
    timeout: Duration = DISCOVERY_TIMEOUT,
    interval: Duration = Duration.ofSeconds(1),
    discover: () -> T,
): T {
    val start = System.nanoTime()

    fun elapsed() = Duration.ofNanos(System.nanoTime() - start)

    val task = FutureTask { retryDiscovery(timeout, interval, ::elapsed, Thread::sleep, discover) }
    Thread.startVirtualThread(task)
    return try {
        task.waitForResult(timeout - elapsed())
    } catch (failure: TimeoutException) {
        throw IllegalStateException("OIDC discovery timed out after $timeout", failure)
    } catch (failure: ExecutionException) {
        val message = if (failure.cause is TimeoutException) "OIDC discovery timed out after $timeout" else "OIDC discovery failed"
        throw IllegalStateException(message, failure)
    } finally {
        task.cancel(true)
    }
}

internal fun <T> retryDiscovery(
    timeout: Duration,
    interval: Duration,
    elapsed: () -> Duration,
    pause: (Duration) -> Unit,
    discover: () -> T,
): T {
    while (elapsed() < timeout) {
        try {
            val result = discover()
            if (elapsed() < timeout) return result
            break
        } catch (failure: IllegalArgumentException) {
            val causes = generateSequence<Throwable>(failure) { it.cause }.toList()
            if (causes.none { it is ResourceAccessException } ||
                causes.any { it is SSLException } ||
                causes.none { it.isConnectionFailure() }
            ) {
                throw failure
            }
            logger.warn("OIDC discovery connection unavailable, retrying in {}", interval)
            pause(minOf(interval, timeout - elapsed()))
        }
    }
    throw TimeoutException()
}

private fun Throwable.isConnectionFailure() = this is ConnectException || this is SocketTimeoutException || this is HttpTimeoutException

private fun <T> FutureTask<T>.waitForResult(timeout: Duration): T =
    try {
        get(timeout.toNanos(), TimeUnit.NANOSECONDS)
    } catch (failure: InterruptedException) {
        Thread.currentThread().interrupt()
        throw IllegalStateException("OIDC discovery interrupted", failure)
    }
