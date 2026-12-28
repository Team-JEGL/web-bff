package com.github.teamjegl.bff

import jakarta.servlet.FilterChain
import jakarta.servlet.ServletException
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.springframework.core.annotation.Order
import org.springframework.dao.DataAccessException
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.session.web.http.SessionRepositoryFilter
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter

/**
 * Answers Redis failures with the shared 503 Problem. Spring Session saves the session while the response commits or
 * after the security chain and MVC have returned, so only a filter outside [SessionRepositoryFilter] sees every failure.
 */
@Component
@Order(SessionRepositoryFilter.DEFAULT_ORDER - 1)
class SessionStoreFailureFilter(
    private val problems: ProblemResponses,
) : OncePerRequestFilter() {
    private val log = LoggerFactory.getLogger(javaClass)

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain,
    ) {
        try {
            filterChain.doFilter(request, response)
        } catch (failure: DataAccessException) {
            if (response.isCommitted) throw failure
            writeUnavailable(request, response, failure)
        } catch (failure: ServletException) {
            // MVC wraps failures raised in a controller or while it writes the response body.
            val cause = generateSequence<Throwable>(failure) { it.cause }.firstOrNull { it is DataAccessException }
            if (cause == null || response.isCommitted) throw failure
            writeUnavailable(request, response, cause)
        }
    }

    private fun writeUnavailable(
        request: HttpServletRequest,
        response: HttpServletResponse,
        failure: Throwable,
    ) {
        // Exception messages can contain Redis keys, so log only the type.
        log.warn("code=SESSION_STORE_REDIS_UNAVAILABLE exception={}", failure.javaClass.simpleName)
        // Reset the abandoned body and session cookie, but keep no-store and the security headers.
        val kept =
            response.headerNames
                .filterNot { name -> ABANDONED_HEADERS.any { it.equals(name, ignoreCase = true) } }
                .associateWith { response.getHeaders(it).toList() }
        response.reset()
        kept.forEach { (name, values) -> values.forEach { response.addHeader(name, it) } }
        problems.write(request, response, HttpStatus.SERVICE_UNAVAILABLE, "DEPENDENCY_UNAVAILABLE")
    }

    private companion object {
        val ABANDONED_HEADERS = listOf(HttpHeaders.SET_COOKIE, HttpHeaders.LOCATION, HttpHeaders.ETAG, HttpHeaders.CONTENT_LENGTH)
    }
}
