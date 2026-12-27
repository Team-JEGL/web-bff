package com.github.teamjegl.bff

import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.beans.factory.annotation.Value
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter
import java.util.concurrent.Semaphore

@Component
class ContentPageFilter(
    @Value("\${bff.content-page.max-concurrent:4}") limit: Int,
    private val problems: ProblemResponses,
) : OncePerRequestFilter() {
    private val slots = Semaphore(limit.also { require(it > 0) { "bff.content-page.max-concurrent must be positive" } })

    override fun shouldNotFilter(request: HttpServletRequest): Boolean =
        when (relayRoute(request)?.first?.maxSuccessBytes) {
            CONTENT_PAGE_BYTES, MY_SPACES_PAGE_BYTES -> false
            else -> true
        }

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain,
    ) {
        if (!slots.tryAcquire()) {
            response.setHeader(HttpHeaders.RETRY_AFTER, "1")
            return problems.write(request, response, HttpStatus.SERVICE_UNAVAILABLE, "DEPENDENCY_UNAVAILABLE")
        }
        // Keep the slot until MVC finishes writing the buffered response, including slow client writes.
        try {
            filterChain.doFilter(request, response)
        } finally {
            slots.release()
        }
    }
}
