package com.github.teamjegl.bff

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.security.core.annotation.CurrentSecurityContext
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PatchMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.RestController

internal const val PROFILE_PATH = "/api/v1/me/profile"
internal const val PROFILE_IMAGE_PATH = "/api/v1/profiles/{userId}/image"
private val imageUserId = Regex(UUID7_PATTERN)
internal const val MERGE_PATCH = "application/merge-patch+json"

@RestController
class ProfileHttp(
    private val relay: SessionTokenRelay,
    private val downstream: ProfileDownstream,
    private val problems: ProblemResponses,
) {
    @GetMapping(PROFILE_PATH)
    fun get(
        @CurrentSecurityContext(expression = "authentication") authentication: OAuth2AuthenticationToken,
        request: HttpServletRequest,
        response: HttpServletResponse,
    ): ResponseEntity<ByteArray>? = proxy(authentication, request, response)

    @GetMapping(PROFILE_IMAGE_PATH)
    fun image(
        @PathVariable userId: String,
        @CurrentSecurityContext(expression = "authentication") authentication: OAuth2AuthenticationToken,
        request: HttpServletRequest,
        response: HttpServletResponse,
    ): ResponseEntity<ByteArray>? {
        if (!imageUserId.matches(userId)) {
            problems.write(request, response, HttpStatus.BAD_REQUEST, "VALIDATION_FAILED")
            return null
        }
        return try {
            relay.relay(authentication, request, response) { downstream.image(userId, authentication.name, it) }
        } catch (_: DelegationMissing) {
            problems.write(request, response, HttpStatus.FORBIDDEN, "BFF_FORBIDDEN")
            null
        }
    }

    @PatchMapping(PROFILE_PATH, consumes = [MERGE_PATCH])
    fun patch(
        @CurrentSecurityContext(expression = "authentication") authentication: OAuth2AuthenticationToken,
        request: HttpServletRequest,
        response: HttpServletResponse,
    ): ResponseEntity<ByteArray>? {
        val patch = request.inputStream.readNBytes(MAX_PATCH_BYTES + 1)
        if (patch.isEmpty() || patch.size > MAX_PATCH_BYTES) {
            problems.write(request, response, HttpStatus.BAD_REQUEST, "VALIDATION_FAILED")
            return null
        }
        return proxy(authentication, request, response, patch)
    }

    private fun proxy(
        authentication: OAuth2AuthenticationToken,
        request: HttpServletRequest,
        response: HttpServletResponse,
        patch: ByteArray? = null,
    ): ResponseEntity<ByteArray>? {
        val method = if (patch == null) HttpMethod.GET else HttpMethod.PATCH
        val ifMatch = if (patch == null) emptyList() else request.getHeaders(HttpHeaders.IF_MATCH).toList()
        return relay.relay(authentication, request, response) { downstream.exchange(method, ifMatch, patch, it) }
    }

    private companion object {
        const val MAX_PATCH_BYTES = 16 * 1024
    }
}
