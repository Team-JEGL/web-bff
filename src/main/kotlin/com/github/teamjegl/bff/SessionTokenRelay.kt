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
 * The session lock is held only for token refresh: downstream calls run outside the lock, live session existence,
 * absolute expiry, sid consistency, and back-channel revocation are re-checked immediately before every dispatch and
 * before/after refresh, and token generations are atomically reserved before calling the IdP and persisted via CAS.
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
        val live =
            when (val verified = verifyLiveSession(sessionId, authentication)) {
                is LiveCheck.Valid -> verified.client
                LiveCheck.Invalid -> return RelayOutcome.SessionRequired
            }
        if (needsRefresh(live)) {
            return refreshAndSend(sessionId, null, authentication, send)
        }
        val first = send(live)
        // Resource-server security filters reject a 401 before dispatching to a handler, so a retry has no side effect.
        return if (first.statusCode == HttpStatus.UNAUTHORIZED) {
            refreshAndSend(sessionId, live.accessToken.tokenValue, authentication, send)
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
                        when (verifyLiveSession(sessionId, authentication, refreshed.client)) {
                            is LiveCheck.Valid -> RelayOutcome.Response(send(refreshed.client))
                            LiveCheck.Invalid -> RelayOutcome.SessionRequired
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
        val snapshot = lock.readSession(lease.sessionId) ?: return UnderLockResult.SessionRequired
        if (snapshot.expiresAt?.isAfter(Instant.now()) == false) {
            return UnderLockResult.SessionRequired
        }
        val registrationId = authentication.authorizedClientRegistrationId
        val latest = snapshot.clients[registrationId] ?: return UnderLockResult.SessionRequired
        val sid =
            when (val resolved = checkSidAndRevocation(authentication, snapshot.issuerSid, latest)) {
                is SidCheck.Active -> resolved.sid
                SidCheck.Invalid -> return UnderLockResult.SessionRequired
            }
        if (canReuseLatest(snapshot, latest, failedAccessToken)) {
            return UnderLockResult.Ready(latest)
        }
        return reserveAndRotate(lease, snapshot, registrationId, latest, authentication, sid)
    }

    @Suppress("LongParameterList")
    private fun reserveAndRotate(
        lease: SessionLease,
        snapshot: SessionSnapshot,
        registrationId: String,
        latest: OAuth2AuthorizedClient,
        authentication: OAuth2AuthenticationToken,
        boundSid: String?,
    ): UnderLockResult =
        when (lock.reserveRefreshIfOwned(lease, snapshot)) {
            ReservationResult.RESERVED -> {
                rotateAndPersist(lease, snapshot, registrationId, latest, authentication, boundSid)
            }

            ReservationResult.SESSION_MISSING,
            ReservationResult.UNCERTAIN_INVALIDATED,
            -> {
                UnderLockResult.SessionRequired
            }

            ReservationResult.CONFLICT,
            ReservationResult.ERROR,
            -> {
                UnderLockResult.Unavailable
            }
        }

    @Suppress("LongParameterList")
    private fun rotateAndPersist(
        lease: SessionLease,
        snapshot: SessionSnapshot,
        registrationId: String,
        latest: OAuth2AuthorizedClient,
        authentication: OAuth2AuthenticationToken,
        boundSid: String?,
    ): UnderLockResult =
        when (val rotated = refresh.rotate(latest, authentication.name, boundSid)) {
            RefreshOutcome.RetryLater -> {
                when (lock.releaseReservationIfOwned(lease, snapshot.version)) {
                    AtomicSessionResult.SESSION_MISSING -> UnderLockResult.SessionRequired
                    else -> UnderLockResult.Unavailable
                }
            }

            RefreshOutcome.Reauthenticate -> {
                when (lock.invalidateIfOwned(lease, snapshot.version)) {
                    AtomicSessionResult.UPDATED, AtomicSessionResult.SESSION_MISSING -> UnderLockResult.SessionRequired
                    AtomicSessionResult.CONFLICT, AtomicSessionResult.ERROR -> UnderLockResult.Unavailable
                }
            }

            is RefreshOutcome.Rotated -> {
                when (checkSidAndRevocation(authentication, boundSid, rotated.client)) {
                    SidCheck.Invalid -> {
                        UnderLockResult.SessionRequired
                    }

                    is SidCheck.Active -> {
                        when (lock.saveAuthorizedClientIfOwned(lease, snapshot, registrationId, rotated.client, boundSid)) {
                            AtomicSessionResult.UPDATED -> UnderLockResult.Ready(rotated.client)
                            AtomicSessionResult.SESSION_MISSING -> UnderLockResult.SessionRequired
                            AtomicSessionResult.CONFLICT, AtomicSessionResult.ERROR -> UnderLockResult.Unavailable
                        }
                    }
                }
            }
        }

    @Suppress("ReturnCount")
    private fun verifyLiveSession(
        sessionId: String,
        authentication: OAuth2AuthenticationToken,
        dispatchedClient: OAuth2AuthorizedClient? = null,
    ): LiveCheck {
        val snapshot = lock.readSession(sessionId) ?: return LiveCheck.Invalid
        if (snapshot.expiresAt?.isAfter(Instant.now()) == false) return LiveCheck.Invalid
        val liveClient = snapshot.clients[authentication.authorizedClientRegistrationId] ?: return LiveCheck.Invalid
        val candidate = dispatchedClient ?: liveClient
        val user = authentication.principal as? OidcUser ?: return LiveCheck.Valid(candidate)
        val sid =
            when (val resolution = resolveSessionSid(snapshot.issuerSid, user, candidate)) {
                SidResolution.Inconsistent -> return LiveCheck.Invalid
                is SidResolution.Resolved -> resolution.sid
            }
        return if (lock.isDispatchAuthorized(snapshot, user, sid, revocations)) {
            LiveCheck.Valid(candidate)
        } else {
            LiveCheck.Invalid
        }
    }

    private fun checkSidAndRevocation(
        authentication: OAuth2AuthenticationToken,
        boundSid: String?,
        client: OAuth2AuthorizedClient,
    ): SidCheck {
        val user = authentication.principal as? OidcUser ?: return SidCheck.Active(null)
        return when (val resolution = resolveSessionSid(boundSid, user, client)) {
            SidResolution.Inconsistent -> {
                SidCheck.Invalid
            }

            is SidResolution.Resolved -> {
                if (revocations.isRevoked(user, resolution.sid)) SidCheck.Invalid else SidCheck.Active(resolution.sid)
            }
        }
    }

    private fun sessionRequired(
        request: HttpServletRequest,
        response: HttpServletResponse,
    ): ResponseEntity<ByteArray>? {
        request.getSession(false)?.invalidate()
        problems.write(request, response, HttpStatus.UNAUTHORIZED, "BFF_SESSION_REQUIRED")
        return null
    }

    private sealed interface LiveCheck {
        data class Valid(
            val client: OAuth2AuthorizedClient,
        ) : LiveCheck

        data object Invalid : LiveCheck
    }

    private sealed interface SidCheck {
        data class Active(
            val sid: String?,
        ) : SidCheck

        data object Invalid : SidCheck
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
}

private val REFRESH_SKEW: Duration = Duration.ofSeconds(30)

private fun needsRefresh(client: OAuth2AuthorizedClient): Boolean =
    client.accessToken.expiresAt?.isAfter(Instant.now().plus(REFRESH_SKEW)) != true

private fun canReuseLatest(
    snapshot: SessionSnapshot,
    latest: OAuth2AuthorizedClient,
    failedAccessToken: String?,
): Boolean {
    if (snapshot.refreshReserved || needsRefresh(latest)) return false
    return failedAccessToken == null || latest.accessToken.tokenValue != failedAccessToken
}
