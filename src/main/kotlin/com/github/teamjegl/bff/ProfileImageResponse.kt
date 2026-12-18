package com.github.teamjegl.bff

import org.springframework.http.CacheControl
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.http.HttpStatusCode
import org.springframework.http.MediaType
import org.springframework.http.ResponseEntity
import org.springframework.http.client.ClientHttpResponse
import java.io.IOException

// Defensive read limit based on the upload contract, independent of the JSON relay limits.
private const val MAX_IMAGE_BYTES = 5 * 1024 * 1024
internal val imageTypes = listOf(MediaType.IMAGE_JPEG, MediaType.IMAGE_PNG, MediaType.parseMediaType("image/webp"))

/**
 * Consume inside RestClient.exchange. Only the status crosses the boundary on error, including
 * the common hidden/missing 404 and the 401 used by SessionTokenRelay for refresh.
 */
internal fun profileImageResponse(response: ClientHttpResponse): ResponseEntity<ByteArray> =
    try {
        when (val status = response.statusCode) {
            HttpStatus.OK -> readImage(response)
            HttpStatus.BAD_REQUEST, HttpStatus.UNAUTHORIZED, HttpStatus.FORBIDDEN, HttpStatus.NOT_FOUND -> imageResponse(status)
            else -> imageResponse(HttpStatus.SERVICE_UNAVAILABLE)
        }
    } catch (_: IOException) {
        imageResponse(HttpStatus.SERVICE_UNAVAILABLE)
    }

private fun readImage(response: ClientHttpResponse): ResponseEntity<ByteArray> {
    val headers = response.headers
    val rawType = headers[HttpHeaders.CONTENT_TYPE]?.singleOrNull()
    val type = imageTypes.firstOrNull { it.toString().equals(rawType, ignoreCase = true) }
    if (type == null || headers.containsHeader(HttpHeaders.CONTENT_ENCODING)) {
        return imageResponse(HttpStatus.SERVICE_UNAVAILABLE)
    }
    val bytes = response.body.readNBytes(MAX_IMAGE_BYTES + 1)
    if (bytes.isEmpty() || bytes.size > MAX_IMAGE_BYTES) return imageResponse(HttpStatus.SERVICE_UNAVAILABLE)
    return imageHeaders(HttpStatus.OK).contentType(type).body(bytes)
}

private fun imageResponse(status: HttpStatusCode): ResponseEntity<ByteArray> = imageHeaders(status).build()

private fun imageHeaders(status: HttpStatusCode) =
    ResponseEntity
        .status(status)
        .cacheControl(CacheControl.noStore())
        .header("X-Content-Type-Options", "nosniff")
