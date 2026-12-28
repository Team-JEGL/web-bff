package com.github.teamjegl.bff

import jakarta.servlet.RequestDispatcher
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.stereotype.Component
import tools.jackson.databind.ObjectMapper
import java.util.UUID

@Component
class ProblemResponses(
    private val mapper: ObjectMapper,
) {
    private val log = LoggerFactory.getLogger(javaClass)

    @Suppress("LongParameterList")
    fun write(
        request: HttpServletRequest,
        response: HttpServletResponse,
        status: HttpStatus,
        code: String,
        reason: String? = null,
        traceId: String = newTraceId(),
    ) {
        response.status = status.value()
        response.contentType = MediaType.APPLICATION_PROBLEM_JSON_VALUE
        mapper.writeValue(
            response.outputStream,
            mapOf(
                "type" to "urn:team-jegl:problem:${code.lowercase().replace('_', '-')}",
                "title" to status.reasonPhrase,
                "status" to status.value(),
                // An error dispatch runs on `/error`; report the requested path instead.
                "instance" to (request.getAttribute(RequestDispatcher.ERROR_REQUEST_URI) as? String ?: request.requestURI),
                "code" to code,
                "traceId" to traceId,
            ),
        )
        if (reason == null) {
            log.info("BFF request rejected: code={} traceId={}", code, traceId)
        } else {
            log.info("BFF request rejected: code={} traceId={} reason={}", code, traceId, reason)
        }
    }
}

internal fun newTraceId(): String = UUID.randomUUID().toString().replace("-", "")

private val ABANDONED_HEADERS = listOf(HttpHeaders.SET_COOKIE, HttpHeaders.LOCATION, HttpHeaders.ETAG, HttpHeaders.CONTENT_LENGTH)

/** Drops the abandoned body and the headers that describe it or a new session, but keeps the security headers. */
internal fun HttpServletResponse.resetForProblem() {
    val kept =
        headerNames
            .filterNot { name -> ABANDONED_HEADERS.any { it.equals(name, ignoreCase = true) } }
            .associateWith { getHeaders(it).toList() }
    reset()
    kept.forEach { (name, values) -> values.forEach { addHeader(name, it) } }
    // A request that failed before the security chain has no cache header yet.
    setHeader(HttpHeaders.CACHE_CONTROL, "no-store")
}
