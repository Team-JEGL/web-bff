package com.github.teamjegl.bff

import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.beans.factory.annotation.Value
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter
import java.util.concurrent.Semaphore

internal const val CROSS_ORIGIN_RESOURCE_POLICY = "Cross-Origin-Resource-Policy"
private val PROFILE_IMAGE_REQUEST = PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.GET, PROFILE_IMAGE_PATH)

/**
 * Each image request buffers up to 5 MiB, so only a fixed number may run at once per instance. Runs after Spring
 * Security, so unauthenticated requests never take a slot. Excess requests fail fast with 503 and `Retry-After`.
 */
@Component
class ProfileImageFilter(
    @Value("\${bff.profile-image.max-concurrent:8}") limit: Int,
    private val problems: ProblemResponses,
) : OncePerRequestFilter() {
    private val slots = Semaphore(limit.also { require(it > 0) { "bff.profile-image.max-concurrent must be positive" } })

    override fun shouldNotFilter(request: HttpServletRequest): Boolean = !PROFILE_IMAGE_REQUEST.matches(request)

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain,
    ) {
        response.setHeader(CROSS_ORIGIN_RESOURCE_POLICY, "same-origin")
        if (!slots.tryAcquire()) {
            response.setHeader(HttpHeaders.RETRY_AFTER, "1")
            return problems.write(request, response, HttpStatus.SERVICE_UNAVAILABLE, "DEPENDENCY_UNAVAILABLE")
        }
        // Keep the slot until MVC finishes writing the buffered image, including slow client writes.
        try {
            filterChain.doFilter(request, response)
        } finally {
            slots.release()
        }
    }
}
