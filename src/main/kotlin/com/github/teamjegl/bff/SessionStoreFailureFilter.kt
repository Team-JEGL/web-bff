package com.github.teamjegl.bff

import jakarta.servlet.FilterChain
import jakarta.servlet.RequestDispatcher
import jakarta.servlet.ServletException
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletRequestWrapper
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.springframework.core.annotation.Order
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.session.web.http.SessionRepositoryFilter
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter

/**
 * Answers session store failures with the shared 503 Problem. Spring Session saves the session while the response commits or
 * after the security chain and MVC have returned, so only a filter outside [SessionRepositoryFilter] sees every failure.
 */
@Component
@Order(SessionRepositoryFilter.DEFAULT_ORDER - 1)
class SessionStoreFailureFilter(
    private val problems: ProblemResponses,
) : OncePerRequestFilter() {
    private val log = LoggerFactory.getLogger(javaClass)

    // The error dispatch reads and saves the session again, so a failure there needs the same answer.
    override fun shouldNotFilterErrorDispatch(): Boolean = false

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain,
    ) {
        try {
            filterChain.doFilter(request, response)
        } catch (failure: SessionStoreException) {
            if (response.isCommitted) throw failure
            writeUnavailable(request, response, failure)
        } catch (failure: ServletException) {
            // MVC wraps failures raised in a controller or while it writes the response body.
            val cause = generateSequence<Throwable>(failure) { it.cause }.firstNotNullOfOrNull { it as? SessionStoreException }
            if (cause == null || response.isCommitted) throw failure
            writeUnavailable(request, response, cause)
        }
    }

    private fun writeUnavailable(
        request: HttpServletRequest,
        response: HttpServletResponse,
        failure: SessionStoreException,
    ) {
        // Exception messages can contain Redis keys, so log only the fixed classification.
        log.warn("code=SESSION_STORE_FAILED failure={}", failure.failure)
        // Reset the abandoned body and session cookie, but keep no-store and the security headers.
        val kept =
            response.headerNames
                .filterNot { name -> ABANDONED_HEADERS.any { it.equals(name, ignoreCase = true) } }
                .associateWith { response.getHeaders(it).toList() }
        response.reset()
        kept.forEach { (name, values) -> values.forEach { response.addHeader(name, it) } }
        // A request rejected before the security chain reaches the error dispatch without this header.
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store")
        problems.write(OriginalUri(request), response, HttpStatus.SERVICE_UNAVAILABLE, "DEPENDENCY_UNAVAILABLE")
    }

    /** Reports the requested path instead of `/error` when the failure happens in the error dispatch. */
    private class OriginalUri(
        request: HttpServletRequest,
    ) : HttpServletRequestWrapper(request) {
        override fun getRequestURI(): String = getAttribute(RequestDispatcher.ERROR_REQUEST_URI) as? String ?: super.getRequestURI()
    }

    private companion object {
        val ABANDONED_HEADERS = listOf(HttpHeaders.SET_COOKIE, HttpHeaders.LOCATION, HttpHeaders.ETAG, HttpHeaders.CONTENT_LENGTH)
    }
}
