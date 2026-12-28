package com.github.teamjegl.bff

import jakarta.servlet.DispatcherType
import jakarta.servlet.FilterChain
import jakarta.servlet.RequestDispatcher
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.springframework.boot.webmvc.error.ErrorController
import org.springframework.core.annotation.Order
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.security.web.firewall.RequestRejectedException
import org.springframework.security.web.firewall.RequestRejectedHandler
import org.springframework.session.web.http.SessionRepositoryFilter
import org.springframework.stereotype.Component
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.filter.OncePerRequestFilter

/**
 * Answers the container's error dispatch with the shared Problem for the original status. The security chain lets only
 * [DispatcherType.ERROR] reach this path. Exception messages are never read, so they cannot reach the browser.
 */
@RestController
class ErrorDispatch(
    private val problems: ProblemResponses,
) : ErrorController {
    @RequestMapping("/error")
    fun error(
        request: HttpServletRequest,
        response: HttpServletResponse,
    ) = problems.writeDispatched(request, response)
}

/** The firewall also inspects the error dispatch, where a second `sendError` would leave the container's own page. */
@Component
class RejectedRequests(
    private val problems: ProblemResponses,
) : RequestRejectedHandler {
    override fun handle(
        request: HttpServletRequest,
        response: HttpServletResponse,
        rejected: RequestRejectedException,
    ) {
        if (request.dispatcherType == DispatcherType.ERROR) {
            problems.writeDispatched(request, response)
        } else {
            response.sendError(HttpStatus.BAD_REQUEST.value())
        }
    }
}

/**
 * Keeps the original status when the error dispatch itself fails, for example because the session that caused the
 * error is read again. Session store failures are answered earlier, by [SessionStoreFailureFilter].
 */
@Component
@Order(SessionRepositoryFilter.DEFAULT_ORDER - 2)
class FailedErrorDispatchFilter(
    private val problems: ProblemResponses,
) : OncePerRequestFilter() {
    private val log = LoggerFactory.getLogger(javaClass)

    override fun shouldNotFilter(request: HttpServletRequest): Boolean = request.dispatcherType != DispatcherType.ERROR

    override fun shouldNotFilterErrorDispatch(): Boolean = false

    @Suppress("TooGenericExceptionCaught")
    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain,
    ) {
        try {
            filterChain.doFilter(request, response)
        } catch (failure: Exception) {
            if (response.isCommitted) throw failure
            // Exception messages can contain session data, so log only the type.
            log.warn("code=ERROR_DISPATCH_FAILED exception={}", failure.javaClass.simpleName)
            response.resetBuffer()
            problems.writeDispatched(request, response)
        }
    }
}

private val CODES =
    mapOf(
        HttpStatus.BAD_REQUEST to "VALIDATION_FAILED",
        HttpStatus.UNAUTHORIZED to "BFF_SESSION_REQUIRED",
        HttpStatus.FORBIDDEN to "BFF_FORBIDDEN",
        HttpStatus.NOT_FOUND to "RESOURCE_NOT_FOUND",
        HttpStatus.METHOD_NOT_ALLOWED to "METHOD_NOT_ALLOWED",
        HttpStatus.NOT_ACCEPTABLE to "NOT_ACCEPTABLE",
        HttpStatus.UNSUPPORTED_MEDIA_TYPE to "UNSUPPORTED_MEDIA_TYPE",
        HttpStatus.INTERNAL_SERVER_ERROR to "INTERNAL_ERROR",
        HttpStatus.SERVICE_UNAVAILABLE to "DEPENDENCY_UNAVAILABLE",
    )

private fun ProblemResponses.writeDispatched(
    request: HttpServletRequest,
    response: HttpServletResponse,
) {
    val original = (request.getAttribute(RequestDispatcher.ERROR_STATUS_CODE) as? Int)?.let(HttpStatus::resolve)
    val code = original?.let(CODES::get)
    val status =
        when {
            original != null && code != null -> original
            original?.is4xxClientError == true -> HttpStatus.BAD_REQUEST
            else -> HttpStatus.INTERNAL_SERVER_ERROR
        }
    // A request rejected before the security chain has no cache header yet.
    response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store")
    write(request, response, status, code ?: CODES.getValue(status))
}
