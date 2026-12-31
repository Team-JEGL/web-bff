package com.github.teamjegl.bff

import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.Test
import org.springframework.web.client.ResourceAccessException
import java.net.ConnectException
import java.time.Duration
import java.util.concurrent.TimeoutException

class OidcDiscoveryBoundaryTest {
    private var now = Duration.ZERO
    private val attempts = mutableListOf<Duration>()

    private fun simulate(
        ready: Duration,
        timeout: Duration = DISCOVERY_TIMEOUT,
        latency: Duration = Duration.ZERO,
    ) = retryDiscovery(timeout, Duration.ofSeconds(1), { now }, { now += it }) {
        attempts += now
        if (now < ready) throw IllegalArgumentException(ResourceAccessException("refused", ConnectException()))
        now += latency
        now
    }

    @Test
    fun oldLimitMissesReadinessBetweenPolls() {
        assertThatThrownBy { simulate(Duration.ofMillis(29_080), Duration.ofSeconds(30)) }
            .isInstanceOf(TimeoutException::class.java)
        assertThat(attempts.last()).isEqualTo(Duration.ofSeconds(29))
    }

    @Test
    fun newLimitAllowsNextPoll() {
        assertThat(simulate(Duration.ofMillis(29_080))).isEqualTo(Duration.ofSeconds(30))
        assertThat(attempts).hasSize(31)
    }

    @Test
    fun acceptsCompletionJustBeforeDeadline() {
        val before = DISCOVERY_TIMEOUT.minusNanos(1)
        assertThat(simulate(Duration.ZERO, latency = before)).isEqualTo(before)
    }

    @Test
    fun rejectsCompletionAtDeadline() {
        assertThatThrownBy { simulate(Duration.ZERO, latency = DISCOVERY_TIMEOUT) }
            .isInstanceOf(TimeoutException::class.java)
    }

    @Test
    fun rejectsLateResponse() {
        assertThatThrownBy { simulate(Duration.ZERO, latency = DISCOVERY_TIMEOUT.plusNanos(1)) }
            .isInstanceOf(TimeoutException::class.java)
    }

    @Test
    fun neverStartsAnotherRequestAtOrAfterExpiry() {
        assertThatThrownBy { simulate(DISCOVERY_TIMEOUT.plusNanos(1)) }.isInstanceOf(TimeoutException::class.java)
        assertThat(attempts.last()).isEqualTo(DISCOVERY_TIMEOUT.minusSeconds(1))
    }
}
