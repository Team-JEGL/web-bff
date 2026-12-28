package com.github.teamjegl.bff

import jakarta.servlet.RequestDispatcher
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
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

    fun write(
        request: HttpServletRequest,
        response: HttpServletResponse,
        status: HttpStatus,
        code: String,
        reason: String? = null,
    ) {
        val traceId = UUID.randomUUID().toString().replace("-", "")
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
