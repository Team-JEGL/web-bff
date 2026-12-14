package com.github.teamjegl.bff

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.springframework.dao.DataAccessException
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository
import org.springframework.security.oauth2.core.oidc.user.OidcUser
import org.springframework.stereotype.Component
import java.time.Duration
import java.time.Instant

/**
 * Sends one cookie-session request downstream with the session's access token. Refreshes the token 30 seconds before
 * expiry or after a first downstream 401, and maps the outcome to the BFF Problems shared by all session routes.
 *
 * A `send` result of 503 without a body means the dependency failed; it becomes `DEPENDENCY_UNAVAILABLE`.
 *
 * The session lock is held only for token refresh: downstream calls run outside the lock, the latest session state is
 * re-read inside the lock, revocation is re-checked before refresh, before storing rotated tokens, and before the
 * downstream re-call, and rotated tokens are stored atomically with lock ownership and session-version CAS.
 */
@Component
class SessionTokenRelay(
    private val clients: HttpSessionOAuth2AuthorizedClientRepository,
    private val refresh: ProfileTokenRefresh,
    private val problems: ProblemResponses,
    private val lock: ProfileSessionLock,
    private val revocations: SessionRevocations,
) {
    private val log = LoggerFactory.getLogger(javaClass)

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

        val outcome =
            try {
                withAccessToken(session.id, stored, authentication, send)
            } catch (failure: DataAccessException) {
                log.warn("code=SESSION_REVOCATION_REDIS_UNAVAILABLE exception={}", failure.javaClass.simpleName)
                RelayOutcome.Unavailable()
            }

        return writeOutcome(outcome, request, response)
    }

    private fun writeOutcome(
        outcome: RelayOutcome,
        request: HttpServletRequest,
        response: HttpServletResponse,
    ): ResponseEntity<ByteArray>? =
        when (outcome) {
            is RelayOutcome.Response -> {
                when {
                    outcome.entity.statusCode == HttpStatus.UNAUTHORIZED -> {
                        problems.write(request, response, HttpStatus.UNAUTHORIZED, "BFF_SESSION_REQUIRED")
                        null
                    }

                    outcome.entity.statusCode == HttpStatus.SERVICE_UNAVAILABLE && outcome.entity.body == null -> {
                        problems.write(request, response, HttpStatus.SERVICE_UNAVAILABLE, "DEPENDENCY_UNAVAILABLE")
                        null
                    }

                    else -> {
                        outcome.entity
                    }
                }
            }

            RelayOutcome.SessionRequired -> {
                sessionRequired(request, response)
            }

            is RelayOutcome.Unavailable -> {
                problems.write(request, response, HttpStatus.SERVICE_UNAVAILABLE, "DEPENDENCY_UNAVAILABLE", outcome.reason)
                null
            }
        }

    private fun withAccessToken(
        sessionId: String,
        stored: OAuth2AuthorizedClient,
        authentication: OAuth2AuthenticationToken,
        send: (OAuth2AuthorizedClient) -> ResponseEntity<ByteArray>,
    ): RelayOutcome {
        if (needsRefresh(stored)) {
            return refreshAndSend(sessionId, null, authentication, send)
        }
        val first = send(stored)
        // Resource-server security filters reject a 401 before dispatching to a handler, so a retry has no side effect.
        return if (first.statusCode == HttpStatus.UNAUTHORIZED) {
            refreshAndSend(sessionId, stored.accessToken.tokenValue, authentication, send)
        } else {
            RelayOutcome.Response(first)
        }
    }

    private fun refreshAndSend(
        sessionId: String,
        failedAccessToken: String?,
        authentication: OAuth2AuthenticationToken,
        send: (OAuth2AuthorizedClient) -> ResponseEntity<ByteArray>,
    ): RelayOutcome =
        when (val locked = lock.withLock(sessionId) { refreshUnderLock(it, failedAccessToken, authentication) }) {
            LockResult.Busy -> {
                RelayOutcome.Unavailable("SESSION_LOCK_BUSY")
            }

            LockResult.Unavailable -> {
                RelayOutcome.Unavailable()
            }

            is LockResult.Acquired -> {
                when (val refreshed = locked.value) {
                    is UnderLockResult.Ready -> {
                        if (isRevoked(authentication, refreshed.client)) {
                            RelayOutcome.SessionRequired
                        } else {
                            RelayOutcome.Response(send(refreshed.client))
                        }
                    }

                    UnderLockResult.SessionRequired -> {
                        RelayOutcome.SessionRequired
                    }

                    UnderLockResult.Unavailable -> {
                        RelayOutcome.Unavailable()
                    }
                }
            }
        }

    @Suppress("ReturnCount")
    private fun refreshUnderLock(
        lease: SessionLease,
        failedAccessToken: String?,
        authentication: OAuth2AuthenticationToken,
    ): UnderLockResult {
        val snapshot =
            try {
                lock.readSession(lease.sessionId)
            } catch (_: DataAccessException) {
                return UnderLockResult.Unavailable
            } ?: return UnderLockResult.SessionRequired

        if (snapshot.expiresAt?.isAfter(Instant.now()) == false) {
            return UnderLockResult.SessionRequired
        }
        val registrationId = authentication.authorizedClientRegistrationId
        val latest = snapshot.clients[registrationId] ?: return UnderLockResult.SessionRequired
        if (isRevoked(authentication, latest)) {
            return UnderLockResult.SessionRequired
        }
        if (!needsRefresh(latest) && (failedAccessToken == null || latest.accessToken.tokenValue != failedAccessToken)) {
            return UnderLockResult.Ready(latest)
        }
        return rotateAndPersist(lease, snapshot, registrationId, latest, authentication)
    }

    private fun rotateAndPersist(
        lease: SessionLease,
        snapshot: SessionSnapshot,
        registrationId: String,
        latest: OAuth2AuthorizedClient,
        authentication: OAuth2AuthenticationToken,
    ): UnderLockResult =
        when (val rotated = refresh.rotate(latest, authentication.name)) {
            RefreshOutcome.RetryLater -> {
                UnderLockResult.Unavailable
            }

            RefreshOutcome.Reauthenticate -> {
                when (lock.invalidateIfOwned(lease, snapshot.version)) {
                    AtomicSessionResult.UPDATED, AtomicSessionResult.SESSION_MISSING -> UnderLockResult.SessionRequired
                    AtomicSessionResult.CONFLICT, AtomicSessionResult.ERROR -> UnderLockResult.Unavailable
                }
            }

            is RefreshOutcome.Rotated -> {
                if (isRevoked(authentication, latest, rotated.client)) {
                    UnderLockResult.SessionRequired
                } else {
                    when (lock.saveAuthorizedClientIfOwned(lease, snapshot, registrationId, rotated.client)) {
                        AtomicSessionResult.UPDATED -> UnderLockResult.Ready(rotated.client)
                        AtomicSessionResult.SESSION_MISSING -> UnderLockResult.SessionRequired
                        AtomicSessionResult.CONFLICT, AtomicSessionResult.ERROR -> UnderLockResult.Unavailable
                    }
                }
            }
        }

    private fun needsRefresh(client: OAuth2AuthorizedClient): Boolean =
        client.accessToken.expiresAt?.isAfter(Instant.now().plus(REFRESH_SKEW)) != true

    private fun isRevoked(
        authentication: OAuth2AuthenticationToken,
        primary: OAuth2AuthorizedClient,
        secondary: OAuth2AuthorizedClient? = null,
    ): Boolean {
        val user = authentication.principal as? OidcUser ?: return false
        val idTokenSid = user.idToken.claims["sid"] as? String
        if (idTokenSid != null) return revocations.isRevoked(user, idTokenSid)
        val primarySid = accessTokenSid(primary)
        if (revocations.isRevoked(user, primarySid)) return true
        val secondarySid = secondary?.let(::accessTokenSid)
        return secondarySid != null && secondarySid != primarySid && revocations.isRevoked(user, secondarySid)
    }

    private fun sessionRequired(
        request: HttpServletRequest,
        response: HttpServletResponse,
    ): ResponseEntity<ByteArray>? {
        request.getSession(false)?.invalidate()
        problems.write(request, response, HttpStatus.UNAUTHORIZED, "BFF_SESSION_REQUIRED")
        return null
    }

    private sealed interface RelayOutcome {
        data class Response(
            val entity: ResponseEntity<ByteArray>,
        ) : RelayOutcome

        data object SessionRequired : RelayOutcome

        data class Unavailable(
            val reason: String? = null,
        ) : RelayOutcome
    }

    private sealed interface UnderLockResult {
        data class Ready(
            val client: OAuth2AuthorizedClient,
        ) : UnderLockResult

        data object SessionRequired : UnderLockResult

        data object Unavailable : UnderLockResult
    }

    private companion object {
        val REFRESH_SKEW: Duration = Duration.ofSeconds(30)
    }
}
