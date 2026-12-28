package com.github.teamjegl.bff

import org.springframework.beans.factory.DisposableBean
import org.springframework.dao.DataAccessException
import org.springframework.data.redis.connection.RedisConnection
import org.springframework.data.redis.connection.ReturnType
import org.springframework.data.redis.core.RedisCallback
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.data.redis.core.script.DefaultRedisScript
import org.springframework.http.HttpMethod
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository
import org.springframework.security.oauth2.core.oidc.user.OidcUser
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher
import org.springframework.security.web.util.matcher.OrRequestMatcher
import org.springframework.stereotype.Component
import java.time.Duration
import java.time.Instant
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** Deletes a key only while it still holds the caller's own value. */
internal val DELETE_IF_EQUAL =
    DefaultRedisScript(
        "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end",
        Long::class.javaObjectType,
    )

internal val SESSION_ID = Regex("[0-9a-f-]{36}")

internal val SESSION_TOKEN_REQUEST =
    PathPatternRequestMatcher.withDefaults().run {
        OrRequestMatcher(
            listOf(
                matcher(HttpMethod.GET, PROFILE_PATH),
                matcher(HttpMethod.GET, PROFILE_IMAGE_PATH),
                matcher(HttpMethod.PATCH, PROFILE_PATH),
                matcher(HttpMethod.POST, "/api/v1/auth/logout"),
            ) + RELAY_ROUTES.map { it.matcher },
        )
    }

internal sealed interface LockResult<out T> {
    data class Acquired<T>(
        val value: T,
    ) : LockResult<T>

    data object Busy : LockResult<Nothing>

    data object Unavailable : LockResult<Nothing>
}

internal data class SessionLease(
    val sessionId: String,
    val key: String,
    val owner: String,
)

internal data class SessionSnapshot(
    val sessionId: String,
    val user: SessionUser,
    val expiresAt: Instant?,
    val clients: Map<String, OAuth2AuthorizedClient>,
    val version: Long?,
    val issuerSid: String?,
    val refreshReserved: Boolean,
)

internal enum class ReservationResult {
    RESERVED,
    SESSION_MISSING,
    UNCERTAIN_INVALIDATED,
    CONFLICT,
    ERROR,
}

internal enum class AtomicSessionResult {
    UPDATED,
    SESSION_MISSING,
    CONFLICT,
    ERROR,
}

/**
 * Serializes refresh-token mutations for one session in Redis, keeps the lease alive with a background heartbeat
 * while a refresh is in flight, atomically reserves the current token generation before submitting a refresh token
 * (so lease expiry or failed persistence can never submit the same refresh token twice), and stores rotated tokens
 * (or deletes a failed session) atomically with lock ownership, session-version, and reservation CAS checks.
 *
 * Multi-key Lua scripts operate on the lock key and Spring Session's default `spring:session:sessions:<id>` hash,
 * targeting standalone/sentinel Redis; Redis Cluster would require hash-tag co-location across both keys.
 */
@Component
class ProfileSessionLock(
    private val redis: StringRedisTemplate,
    private val sessions: AtomicRedisSessionRepository,
) : DisposableBean {
    @Volatile
    internal var lease: Duration = DEFAULT_LEASE

    private val scheduler: ScheduledExecutorService =
        Executors.newSingleThreadScheduledExecutor { task ->
            Thread(task, "session-lock-renewer").apply { isDaemon = true }
        }

    internal fun <T> withLock(
        sessionId: String,
        action: (SessionLease) -> T,
    ): LockResult<T> {
        if (!SESSION_ID.matches(sessionId)) return LockResult.Unavailable
        val key = "$LOCK_PREFIX$sessionId"
        val owner = UUID.randomUUID().toString()
        val currentLease = lease
        val acquired =
            try {
                redis.opsForValue().setIfAbsent(key, owner, currentLease)
            } catch (_: DataAccessException) {
                return LockResult.Unavailable
            }
        if (acquired != true) return LockResult.Busy

        val leaseHandle = SessionLease(sessionId, key, owner)
        val renewal = startHeartbeat(leaseHandle, currentLease)
        try {
            return LockResult.Acquired(action(leaseHandle))
        } finally {
            renewal.cancel(false)
            try {
                redis.execute(DELETE_IF_EQUAL, listOf(key), owner)
            } catch (_: DataAccessException) {
                // The lease expires even when Redis is temporarily unreachable.
            }
        }
    }

    internal fun readSession(sessionId: String): SessionSnapshot? {
        val session = sessions.findById(sessionId) ?: return null
        val user = session.getAttribute<SessionUser>(SESSION_USER) ?: return null
        val expiresAt = session.getAttribute<Instant>(EXPIRES_AT)

        @Suppress("UNCHECKED_CAST")
        val clients =
            session
                .getAttribute<Map<String, OAuth2AuthorizedClient>>(AUTHORIZED_CLIENTS_ATTR)
                ?.toMap()
                .orEmpty()
        val version = session.getAttribute<Long>(TOKEN_VERSION)
        val issuerSid = session.getAttribute<String>(ISSUER_SID)
        val refreshReserved = session.getAttribute<String>(REFRESH_RESERVED) != null
        return SessionSnapshot(sessionId, user, expiresAt, clients, version, issuerSid, refreshReserved)
    }

    internal fun reserveRefreshIfOwned(
        lease: SessionLease,
        snapshot: SessionSnapshot,
    ): ReservationResult {
        val expectedVersion = snapshot.version?.let(sessions::serializeValue) ?: ByteArray(0)
        val ownerMarker = sessions.serializeValue(lease.owner)
        return try {
            val result =
                sessions.executeRaw(
                    RedisCallback { connection ->
                        connection.scriptingCommands().eval<Long>(
                            RESERVE_REFRESH_SCRIPT,
                            ReturnType.INTEGER,
                            2,
                            lease.key.toByteArray(Charsets.UTF_8),
                            sessions.sessionKeyBytes(lease.sessionId),
                            lease.owner.toByteArray(Charsets.UTF_8),
                            TOKEN_VERSION_FIELD,
                            expectedVersion,
                            REFRESH_RESERVED_FIELD,
                            ownerMarker,
                        )
                    },
                )
            when (result) {
                1L -> ReservationResult.RESERVED
                -1L -> ReservationResult.SESSION_MISSING
                RESULT_UNCERTAIN_INVALIDATED -> ReservationResult.UNCERTAIN_INVALIDATED
                0L -> ReservationResult.CONFLICT
                else -> ReservationResult.ERROR
            }
        } catch (_: DataAccessException) {
            ReservationResult.ERROR
        }
    }

    internal fun releaseReservationIfOwned(
        lease: SessionLease,
        expectedVersion: Long?,
    ): AtomicSessionResult {
        val expectedVersionBytes = expectedVersion?.let(sessions::serializeValue) ?: ByteArray(0)
        val ownerMarker = sessions.serializeValue(lease.owner)
        return runAtomicScript { connection ->
            connection.scriptingCommands().eval(
                RELEASE_RESERVATION_SCRIPT,
                ReturnType.INTEGER,
                2,
                lease.key.toByteArray(Charsets.UTF_8),
                sessions.sessionKeyBytes(lease.sessionId),
                lease.owner.toByteArray(Charsets.UTF_8),
                TOKEN_VERSION_FIELD,
                expectedVersionBytes,
                REFRESH_RESERVED_FIELD,
                ownerMarker,
            )
        }
    }

    internal fun saveAuthorizedClientIfOwned(
        lease: SessionLease,
        snapshot: SessionSnapshot,
        registrationId: String,
        rotated: OAuth2AuthorizedClient,
        boundSid: String?,
    ): AtomicSessionResult {
        val updatedClients = HashMap(snapshot.clients).apply { put(registrationId, rotated) }
        val serializedClients = sessions.serializeValue(updatedClients)
        val expectedVersion = snapshot.version?.let(sessions::serializeValue) ?: ByteArray(0)
        val nextVersion = sessions.serializeValue((snapshot.version ?: 0L) + 1L)
        val ownerMarker = sessions.serializeValue(lease.owner)
        val serializedSid =
            if (snapshot.issuerSid == null && !boundSid.isNullOrBlank()) {
                sessions.serializeValue(boundSid)
            } else {
                ByteArray(0)
            }
        return runAtomicScript { connection ->
            connection.scriptingCommands().eval(
                SAVE_TOKENS_SCRIPT,
                ReturnType.INTEGER,
                2,
                lease.key.toByteArray(Charsets.UTF_8),
                sessions.sessionKeyBytes(lease.sessionId),
                lease.owner.toByteArray(Charsets.UTF_8),
                AUTHORIZED_CLIENTS_FIELD,
                serializedClients,
                TOKEN_VERSION_FIELD,
                expectedVersion,
                nextVersion,
                REFRESH_RESERVED_FIELD,
                ownerMarker,
                ISSUER_SID_FIELD,
                serializedSid,
            )
        }
    }

    internal fun invalidateIfOwned(
        lease: SessionLease,
        expectedVersion: Long?,
    ): AtomicSessionResult {
        val expectedVersionBytes = expectedVersion?.let(sessions::serializeValue) ?: ByteArray(0)
        val ownerMarker = sessions.serializeValue(lease.owner)
        return runAtomicScript { connection ->
            connection.scriptingCommands().eval(
                INVALIDATE_SESSION_SCRIPT,
                ReturnType.INTEGER,
                2,
                lease.key.toByteArray(Charsets.UTF_8),
                sessions.sessionKeyBytes(lease.sessionId),
                lease.owner.toByteArray(Charsets.UTF_8),
                TOKEN_VERSION_FIELD,
                expectedVersionBytes,
                REFRESH_RESERVED_FIELD,
                ownerMarker,
            )
        }
    }

    internal fun isDispatchAuthorized(
        snapshot: SessionSnapshot,
        user: OidcUser,
        sid: String?,
        revocations: SessionRevocations,
    ): Boolean {
        val (subjectKey, sidKey) = revocations.revocationKeys(user, sid)
        val issuedAt = requireNotNull(user.idToken.issuedAt).epochSecond.toString().toByteArray(Charsets.UTF_8)
        val expectedExpiresAt = snapshot.expiresAt?.let(sessions::serializeValue) ?: ByteArray(0)
        val expiresAtMillis = snapshot.expiresAt?.toEpochMilli()?.toString() ?: ""
        val nowMillis = Instant.now().toEpochMilli().toString()
        val expiresAtBytes = expiresAtMillis.toByteArray(Charsets.UTF_8)
        val nowBytes = nowMillis.toByteArray(Charsets.UTF_8)
        return sessions.executeRaw(
            RedisCallback { connection ->
                if (sidKey != null) {
                    connection.scriptingCommands().eval<Long>(
                        AUTHORIZE_DISPATCH_WITH_SID_SCRIPT,
                        ReturnType.INTEGER,
                        3,
                        sessions.sessionKeyBytes(snapshot.sessionId),
                        subjectKey.toByteArray(Charsets.UTF_8),
                        sidKey.toByteArray(Charsets.UTF_8),
                        issuedAt,
                        EXPIRES_AT_FIELD,
                        expectedExpiresAt,
                        expiresAtBytes,
                        nowBytes,
                    )
                } else {
                    connection.scriptingCommands().eval<Long>(
                        AUTHORIZE_DISPATCH_SCRIPT,
                        ReturnType.INTEGER,
                        2,
                        sessions.sessionKeyBytes(snapshot.sessionId),
                        subjectKey.toByteArray(Charsets.UTF_8),
                        issuedAt,
                        EXPIRES_AT_FIELD,
                        expectedExpiresAt,
                        expiresAtBytes,
                        nowBytes,
                    )
                }
            },
        ) == 1L
    }

    override fun destroy() {
        scheduler.shutdownNow()
    }

    private fun startHeartbeat(
        leaseHandle: SessionLease,
        currentLease: Duration,
    ): ScheduledFuture<*> {
        val renewMillis = maxOf(currentLease.toMillis() / RENEW_DIVISOR, MIN_RENEW_MILLIS)
        val lost = AtomicBoolean(false)
        val futureRef = AtomicReference<ScheduledFuture<*>?>()
        val future =
            scheduler.scheduleWithFixedDelay(
                {
                    if (lost.get()) {
                        futureRef.get()?.cancel(false)
                        return@scheduleWithFixedDelay
                    }
                    try {
                        val extended =
                            redis.execute(
                                RENEW,
                                listOf(leaseHandle.key),
                                leaseHandle.owner,
                                currentLease.toMillis().toString(),
                            ) == 1L
                        if (!extended) {
                            lost.set(true)
                            futureRef.get()?.cancel(false)
                        }
                    } catch (_: DataAccessException) {
                        // Retry on the next tick; final Lua CAS verifies ownership atomically.
                    }
                },
                renewMillis,
                renewMillis,
                TimeUnit.MILLISECONDS,
            )
        futureRef.set(future)
        return future
    }

    private fun runAtomicScript(eval: (RedisConnection) -> Long?): AtomicSessionResult =
        try {
            when (sessions.executeRaw(RedisCallback { eval(it) })) {
                1L -> AtomicSessionResult.UPDATED
                -1L -> AtomicSessionResult.SESSION_MISSING
                0L -> AtomicSessionResult.CONFLICT
                else -> AtomicSessionResult.ERROR
            }
        } catch (_: DataAccessException) {
            AtomicSessionResult.ERROR
        }

    private companion object {
        const val LOCK_PREFIX = "web-bff:profile-lock:"
        const val RENEW_DIVISOR = 3L
        const val MIN_RENEW_MILLIS = 25L
        const val RESULT_UNCERTAIN_INVALIDATED = -2L
        val DEFAULT_LEASE: Duration = Duration.ofMinutes(2)
        val AUTHORIZED_CLIENTS_ATTR: String =
            HttpSessionOAuth2AuthorizedClientRepository::class.java.name + ".AUTHORIZED_CLIENTS"
        val AUTHORIZED_CLIENTS_FIELD: ByteArray = "sessionAttr:$AUTHORIZED_CLIENTS_ATTR".toByteArray(Charsets.UTF_8)
        val TOKEN_VERSION_FIELD: ByteArray = "sessionAttr:$TOKEN_VERSION".toByteArray(Charsets.UTF_8)
        val REFRESH_RESERVED_FIELD: ByteArray = "sessionAttr:$REFRESH_RESERVED".toByteArray(Charsets.UTF_8)
        val ISSUER_SID_FIELD: ByteArray = "sessionAttr:$ISSUER_SID".toByteArray(Charsets.UTF_8)
        val EXPIRES_AT_FIELD: ByteArray = "sessionAttr:$EXPIRES_AT".toByteArray(Charsets.UTF_8)

        val RENEW =
            DefaultRedisScript(
                "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('pexpire', KEYS[1], ARGV[2]) else return 0 end",
                Long::class.javaObjectType,
            )
        val RESERVE_REFRESH_SCRIPT: ByteArray =
            """
            if redis.call('EXISTS', KEYS[2]) == 0 then return -1 end
            if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
            local current = redis.call('HGET', KEYS[2], ARGV[2])
            if ARGV[3] == '' then
                if current ~= false then return 0 end
            else
                if current ~= ARGV[3] then return 0 end
            end
            if redis.call('HEXISTS', KEYS[2], ARGV[4]) == 1 then
                redis.call('DEL', KEYS[2])
                return -2
            end
            redis.call('HSET', KEYS[2], ARGV[4], ARGV[5])
            return 1
            """.trimIndent().toByteArray(Charsets.UTF_8)
        val RELEASE_RESERVATION_SCRIPT: ByteArray =
            """
            if redis.call('EXISTS', KEYS[2]) == 0 then return -1 end
            if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
            local current = redis.call('HGET', KEYS[2], ARGV[2])
            if ARGV[3] == '' then
                if current ~= false then return 0 end
            else
                if current ~= ARGV[3] then return 0 end
            end
            if redis.call('HGET', KEYS[2], ARGV[4]) ~= ARGV[5] then return 0 end
            redis.call('HDEL', KEYS[2], ARGV[4])
            return 1
            """.trimIndent().toByteArray(Charsets.UTF_8)
        val SAVE_TOKENS_SCRIPT: ByteArray =
            """
            if redis.call('EXISTS', KEYS[2]) == 0 then return -1 end
            if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
            local current = redis.call('HGET', KEYS[2], ARGV[4])
            if ARGV[5] == '' then
                if current ~= false then return 0 end
            else
                if current ~= ARGV[5] then return 0 end
            end
            if redis.call('HGET', KEYS[2], ARGV[7]) ~= ARGV[8] then return 0 end
            redis.call('HSET', KEYS[2], ARGV[2], ARGV[3], ARGV[4], ARGV[6])
            if ARGV[10] ~= '' then
                redis.call('HSET', KEYS[2], ARGV[9], ARGV[10])
            end
            redis.call('HDEL', KEYS[2], ARGV[7])
            return 1
            """.trimIndent().toByteArray(Charsets.UTF_8)
        val INVALIDATE_SESSION_SCRIPT: ByteArray =
            """
            if redis.call('EXISTS', KEYS[2]) == 0 then return -1 end
            if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
            local current = redis.call('HGET', KEYS[2], ARGV[2])
            if ARGV[3] == '' then
                if current ~= false then return 0 end
            else
                if current ~= ARGV[3] then return 0 end
            end
            if redis.call('HGET', KEYS[2], ARGV[4]) ~= ARGV[5] then return 0 end
            redis.call('DEL', KEYS[2])
            return 1
            """.trimIndent().toByteArray(Charsets.UTF_8)
        val AUTHORIZE_DISPATCH_SCRIPT: ByteArray =
            """
            if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
            local exp = redis.call('HGET', KEYS[1], ARGV[2])
            if ARGV[3] == '' then
                if exp ~= false then return 0 end
            else
                if exp ~= ARGV[3] then return 0 end
                local t = redis.call('TIME')
                local redisNow = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
                local expiresAt = tonumber(ARGV[4])
                if redisNow >= expiresAt or tonumber(ARGV[5]) >= expiresAt then return 0 end
            end
            local subRevokedAt = redis.call('GET', KEYS[2])
            if subRevokedAt and tonumber(ARGV[1]) <= tonumber(subRevokedAt) then return 0 end
            return 1
            """.trimIndent().toByteArray(Charsets.UTF_8)
        val AUTHORIZE_DISPATCH_WITH_SID_SCRIPT: ByteArray =
            """
            if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
            local exp = redis.call('HGET', KEYS[1], ARGV[2])
            if ARGV[3] == '' then
                if exp ~= false then return 0 end
            else
                if exp ~= ARGV[3] then return 0 end
                local t = redis.call('TIME')
                local redisNow = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
                local expiresAt = tonumber(ARGV[4])
                if redisNow >= expiresAt or tonumber(ARGV[5]) >= expiresAt then return 0 end
            end
            local subRevokedAt = redis.call('GET', KEYS[2])
            if subRevokedAt and tonumber(ARGV[1]) <= tonumber(subRevokedAt) then return 0 end
            if redis.call('GET', KEYS[3]) ~= false then return 0 end
            return 1
            """.trimIndent().toByteArray(Charsets.UTF_8)
    }
}
