package com.github.teamjegl.bff

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.security.core.annotation.CurrentSecurityContext
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PatchMapping
import org.springframework.web.bind.annotation.RestController
import java.time.Duration
import java.time.Instant

internal const val PROFILE_PATH = "/api/v1/me/profile"
internal const val MERGE_PATCH = "application/merge-patch+json"

@RestController
class ProfileHttp(
    private val clients: HttpSessionOAuth2AuthorizedClientRepository,
    private val refresh: ProfileTokenRefresh,
    private val downstream: ProfileDownstream,
    private val problems: ProblemResponses,
) {
    @GetMapping(PROFILE_PATH)
    fun get(
        @CurrentSecurityContext(expression = "authentication") authentication: OAuth2AuthenticationToken,
        request: HttpServletRequest,
        response: HttpServletResponse,
    ): ResponseEntity<ByteArray>? = proxy(authentication, request, response)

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
        val session = request.getSession(false)
        val stored =
            clients.loadAuthorizedClient<OAuth2AuthorizedClient>(
                authentication.authorizedClientRegistrationId,
                authentication,
                request,
            )
        if (session?.getAttribute(SESSION_USER) !is SessionUser || stored == null) {
            return sessionRequired(request, response)
        }

        val method = if (patch == null) HttpMethod.GET else HttpMethod.PATCH
        val ifMatch = if (patch == null) emptyList() else request.getHeaders(HttpHeaders.IF_MATCH).toList()
        val result =
            try {
                withAccessToken(stored, { rotate(it, authentication, request, response) }) {
                    downstream.exchange(method, ifMatch, patch, it)
                }
            } catch (_: ProfileRefreshUnavailable) {
                ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).build()
            }
        return when {
            result == null -> {
                sessionRequired(request, response)
            }

            result.statusCode == HttpStatus.UNAUTHORIZED -> {
                problems.write(request, response, HttpStatus.UNAUTHORIZED, "BFF_SESSION_REQUIRED")
                null
            }

            result.statusCode == HttpStatus.SERVICE_UNAVAILABLE && result.body == null -> {
                problems.write(request, response, HttpStatus.SERVICE_UNAVAILABLE, "DEPENDENCY_UNAVAILABLE")
                null
            }

            else -> {
                result
            }
        }
    }

    private fun withAccessToken(
        stored: OAuth2AuthorizedClient,
        rotate: (OAuth2AuthorizedClient) -> OAuth2AuthorizedClient?,
        send: (OAuth2AuthorizedClient) -> ResponseEntity<ByteArray>,
    ): ResponseEntity<ByteArray>? {
        if (stored.accessToken.expiresAt?.isAfter(Instant.now().plus(REFRESH_SKEW)) != true) {
            return rotate(stored)?.let(send)
        }
        val first = send(stored)
        // The user-service security filter rejects a 401 before dispatching to the profile handler.
        return if (first.statusCode == HttpStatus.UNAUTHORIZED) rotate(stored)?.let(send) else first
    }

    private fun rotate(
        client: OAuth2AuthorizedClient,
        authentication: OAuth2AuthenticationToken,
        request: HttpServletRequest,
        response: HttpServletResponse,
    ): OAuth2AuthorizedClient? =
        refresh.rotate(client, authentication.name)?.also {
            clients.saveAuthorizedClient(it, authentication, request, response)
        }

    private fun sessionRequired(
        request: HttpServletRequest,
        response: HttpServletResponse,
    ): ResponseEntity<ByteArray>? {
        request.getSession(false)?.invalidate()
        problems.write(request, response, HttpStatus.UNAUTHORIZED, "BFF_SESSION_REQUIRED")
        return null
    }

    private companion object {
        const val MAX_PATCH_BYTES = 16 * 1024
        val REFRESH_SKEW: Duration = Duration.ofSeconds(30)
    }
}
