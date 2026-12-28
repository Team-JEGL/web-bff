package com.github.teamjegl.bff

import jakarta.servlet.DispatcherType
import jakarta.servlet.FilterChain
import jakarta.servlet.RequestDispatcher
import jakarta.servlet.ServletException
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.apache.coyote.BadRequestException
import org.apache.tomcat.util.http.InvalidParameterException
import org.slf4j.LoggerFactory
import org.slf4j.event.Level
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

/** Replaces a failure after the response started. The container logs it, so it has no message, cause or stack trace. */
internal class ResponseAborted : ServletException("RESPONSE_ABORTED") {
    override fun fillInStackTrace(): Throwable = this
}

/**
 * Answers every failure no other code handled, before the container sees it: the container would log the exception
 * message, which can hold an email address or a token. Logs only a fixed code, the exception class and the trace ID.
 * Session store failures are answered earlier, by [SessionStoreFailureFilter].
 *
 * A failure in the error dispatch, for example because it reads the session again, keeps the original status. When the
 * response has already started, the failure is rethrown without details so that the container closes the connection.
 */
@Component
@Order(SessionRepositoryFilter.DEFAULT_ORDER - 2)
class UnhandledFailureFilter(
    private val problems: ProblemResponses,
) : OncePerRequestFilter() {
    private val log = LoggerFactory.getLogger(javaClass)

    override fun shouldNotFilterErrorDispatch(): Boolean = false

    override fun shouldNotFilterAsyncDispatch(): Boolean = false

    @Suppress("TooGenericExceptionCaught")
    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain,
    ) {
        try {
            filterChain.doFilter(request, response)
        } catch (failure: Exception) {
            answer(request, response, failure)
        }
    }

    private fun answer(
        request: HttpServletRequest,
        response: HttpServletResponse,
        failure: Exception,
    ) {
        // MVC wraps failures raised in a controller.
        val cause = generateSequence<Throwable>(failure) { (it as? ServletException)?.cause }.last()
        val dispatchedError = request.dispatcherType == DispatcherType.ERROR
        // The container reports malformed parameters and request bodies with these types.
        val badRequest = !dispatchedError && (cause is InvalidParameterException || cause is BadRequestException)
        val code =
            when {
                response.isCommitted -> "RESPONSE_ABORTED"
                dispatchedError -> "ERROR_DISPATCH_FAILED"
                badRequest -> "MALFORMED_REQUEST"
                else -> "UNHANDLED_FAILURE"
            }
        val traceId = newTraceId()
        log
            .atLevel(if (code == "UNHANDLED_FAILURE") Level.ERROR else Level.WARN)
            .log("code={} exception={} traceId={}", code, cause.javaClass.name, traceId)
        if (response.isCommitted) throw ResponseAborted()
        response.resetForProblem()
        when {
            dispatchedError -> problems.writeDispatched(request, response, traceId)
            badRequest -> problems.write(request, response, HttpStatus.BAD_REQUEST, "VALIDATION_FAILED", traceId = traceId)
            else -> problems.write(request, response, HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", traceId = traceId)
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
    traceId: String = newTraceId(),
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
    write(request, response, status, code ?: CODES.getValue(status), traceId = traceId)
}
