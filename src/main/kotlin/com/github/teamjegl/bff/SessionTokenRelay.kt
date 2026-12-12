package com.github.teamjegl.bff

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository
import org.springframework.stereotype.Component
import java.time.Duration
import java.time.Instant

/**
 * Sends one cookie-session request downstream with the session's access token. Refreshes the token 30 seconds before
 * expiry or after a first downstream 401, and maps the outcome to the BFF Problems shared by all session routes.
 *
 * A `send` result of 503 without a body means the dependency failed; it becomes `DEPENDENCY_UNAVAILABLE`.
 *
 * A refresh happens only while this request still owns the session lock, and the rotated token is kept only if it
 * still does afterwards; a lost lease answers 503 `DEPENDENCY_UNAVAILABLE` and leaves the stored session untouched.
 */
@Component
class SessionTokenRelay(
    private val clients: HttpSessionOAuth2AuthorizedClientRepository,
    private val refresh: ProfileTokenRefresh,
    private val problems: ProblemResponses,
    private val lock: ProfileSessionLock,
) {
    fun relay(
        authentication: OAuth2AuthenticationToken,
        request: HttpServletRequest,
        response: HttpServletResponse,
        send: (OAuth2AuthorizedClient) -> ResponseEntity<ByteArray>,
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

        val result =
            try {
                withAccessToken(stored, { rotate(it, authentication, request, response) }, send)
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
        // Resource-server security filters reject a 401 before dispatching to a handler, so a retry has no side effect.
        return if (first.statusCode == HttpStatus.UNAUTHORIZED) rotate(stored)?.let(send) else first
    }

    private fun rotate(
        client: OAuth2AuthorizedClient,
        authentication: OAuth2AuthenticationToken,
        request: HttpServletRequest,
        response: HttpServletResponse,
    ): OAuth2AuthorizedClient? {
        if (!lock.renew(request)) throw ProfileRefreshUnavailable()
        val rotated = refresh.rotate(client, authentication.name)
        // Checked before invalid_grant too: a request that lost the lock must not end a session another request rotated.
        if (!lock.renew(request)) throw ProfileRefreshUnavailable()
        return rotated?.also { clients.saveAuthorizedClient(it, authentication, request, response) }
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
        val REFRESH_SKEW: Duration = Duration.ofSeconds(30)
    }
}
