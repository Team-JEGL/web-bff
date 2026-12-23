package com.github.teamjegl.bff

import org.springframework.http.CacheControl
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.http.HttpStatusCode
import org.springframework.http.InvalidMediaTypeException
import org.springframework.http.MediaType
import org.springframework.http.ResponseEntity
import org.springframework.http.client.ClientHttpResponse
import tools.jackson.core.JacksonException
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.node.ObjectNode
import java.io.IOException

// Defensive read limit based on the upload contract, independent of the JSON relay limits.
private const val MAX_IMAGE_BYTES = 5 * 1024 * 1024
private const val MAX_PROBLEM_BYTES = 64 * 1024
internal val imageTypes = listOf(MediaType.IMAGE_JPEG, MediaType.IMAGE_PNG, MediaType.parseMediaType("image/webp"))
private val problemStatuses = setOf(HttpStatus.BAD_REQUEST, HttpStatus.FORBIDDEN, HttpStatus.NOT_FOUND)

// A 404 must look the same for a hidden and a missing image, so only members that cannot describe the cause remain.
private val NOT_FOUND_FIELDS = listOf("type", "title", "status", "instance", "code", "traceId")

/**
 * Consume inside RestClient.exchange. A 400/403/404 Problem from user-service crosses the boundary only after the
 * contract check in [contractProblem], with `instance` set to the browser path and no token text. A 401 crosses
 * as a bare status for SessionTokenRelay to refresh. Anything else, including an invalid Problem, becomes 503.
 */
internal fun profileImageResponse(
    response: ClientHttpResponse,
    instance: String,
    mapper: ObjectMapper,
    secrets: List<String> = emptyList(),
): ResponseEntity<ByteArray> =
    try {
        when (val status = response.statusCode) {
            HttpStatus.OK -> readImage(response)
            HttpStatus.UNAUTHORIZED -> imageHeaders(status).build()
            in problemStatuses -> problem(response, instance, mapper, secrets)
            else -> unavailable()
        }
    } catch (_: IOException) {
        unavailable()
    } catch (_: JacksonException) {
        unavailable()
    } catch (_: InvalidMediaTypeException) {
        unavailable()
    }

private fun readImage(response: ClientHttpResponse): ResponseEntity<ByteArray> {
    val headers = response.headers
    val rawType = headers[HttpHeaders.CONTENT_TYPE]?.singleOrNull()
    val type = imageTypes.firstOrNull { it.toString().equals(rawType, ignoreCase = true) }
    if (type == null || headers.containsHeader(HttpHeaders.CONTENT_ENCODING)) return unavailable()
    val bytes = response.body.readNBytes(MAX_IMAGE_BYTES + 1)
    if (bytes.isEmpty() || bytes.size > MAX_IMAGE_BYTES) return unavailable()
    return imageHeaders(HttpStatus.OK).contentType(type).body(bytes)
}

private fun problem(
    response: ClientHttpResponse,
    instance: String,
    mapper: ObjectMapper,
    secrets: List<String>,
): ResponseEntity<ByteArray> {
    val status = response.statusCode
    val json =
        problemSource(response, mapper)
            ?.let { contractProblem(it, status.value(), instance) }
            ?.apply { if (status == HttpStatus.NOT_FOUND) retain(NOT_FOUND_FIELDS) }
            ?.let(mapper::writeValueAsString)
            ?.takeIf { json -> secrets.none { it.isNotEmpty() && json.contains(it) } }
            ?: return unavailable()
    return imageHeaders(status).contentType(MediaType.APPLICATION_PROBLEM_JSON).body(json.toByteArray())
}

private fun problemSource(
    response: ClientHttpResponse,
    mapper: ObjectMapper,
): ObjectNode? {
    if (response.headers.contentType?.isCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON) != true) return null
    val bytes = response.body.readNBytes(MAX_PROBLEM_BYTES + 1)
    return if (bytes.size > MAX_PROBLEM_BYTES) null else mapper.readTree(bytes) as? ObjectNode
}

private fun unavailable(): ResponseEntity<ByteArray> = imageHeaders(HttpStatus.SERVICE_UNAVAILABLE).build()

private fun imageHeaders(status: HttpStatusCode) =
    ResponseEntity
        .status(status)
        .cacheControl(CacheControl.noStore())
        .header("X-Content-Type-Options", "nosniff")
