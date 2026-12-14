package com.github.teamjegl.bff

import org.springframework.beans.factory.DisposableBean
import org.springframework.beans.factory.annotation.Value
import org.springframework.dao.DataAccessException
import org.springframework.data.redis.connection.ReturnType
import org.springframework.data.redis.core.RedisCallback
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.data.redis.core.script.DefaultRedisScript
import org.springframework.data.redis.serializer.RedisSerializer
import org.springframework.http.HttpMethod
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher
import org.springframework.security.web.util.matcher.OrRequestMatcher
import org.springframework.session.Session
import org.springframework.session.SessionRepository
import org.springframework.session.data.redis.RedisSessionRepository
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

internal val SESSION_ID = Regex("[0-9a-f-]{36}")

internal val SESSION_TOKEN_REQUEST =
    PathPatternRequestMatcher.withDefaults().run {
        OrRequestMatcher(
            listOf(
                matcher(HttpMethod.GET, PROFILE_PATH),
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
)

internal enum class AtomicSessionResult {
    UPDATED,
    SESSION_MISSING,
    CONFLICT,
    ERROR,
}

/**
 * Serializes refresh-token mutations for one session in Redis, keeps the lease alive with a background heartbeat
 * while a refresh is in flight, and stores rotated tokens (or deletes a failed session) atomically with both lock
 * ownership and session-version CAS checks.
 */
@Component
class ProfileSessionLock(
    private val redis: StringRedisTemplate,
    private val sessionRepository: RedisSessionRepository,
    @Value("\${spring.session.redis.namespace:${RedisSessionRepository.DEFAULT_KEY_NAMESPACE}}")
    private val sessionNamespace: String = RedisSessionRepository.DEFAULT_KEY_NAMESPACE,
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
                redis.execute(RELEASE, listOf(key), owner)
            } catch (_: DataAccessException) {
                // The lease expires even when Redis is temporarily unreachable.
            }
        }
    }

    internal fun readSession(sessionId: String): SessionSnapshot? {
        val session: Session = (sessionRepository as SessionRepository<*>).findById(sessionId) ?: return null
        val user = session.getAttribute<SessionUser>(SESSION_USER) ?: return null
        val expiresAt = session.getAttribute<Instant>(EXPIRES_AT)

        @Suppress("UNCHECKED_CAST")
        val clients =
            session
                .getAttribute<Map<String, OAuth2AuthorizedClient>>(AUTHORIZED_CLIENTS_ATTR)
                ?.toMap()
                .orEmpty()
        val version = session.getAttribute<Long>(TOKEN_VERSION)
        return SessionSnapshot(sessionId, user, expiresAt, clients, version)
    }

    internal fun saveAuthorizedClientIfOwned(
        lease: SessionLease,
        snapshot: SessionSnapshot,
        registrationId: String,
        rotated: OAuth2AuthorizedClient,
    ): AtomicSessionResult {
        val updatedClients = HashMap(snapshot.clients).apply { put(registrationId, rotated) }
        val serializedClients = serializeSessionValue(updatedClients)
        val expectedVersion = snapshot.version?.let(::serializeSessionValue) ?: ByteArray(0)
        val nextVersion = serializeSessionValue((snapshot.version ?: 0L) + 1L)
        return runAtomicScript { connection ->
            connection.scriptingCommands().eval(
                SAVE_TOKENS_SCRIPT,
                ReturnType.INTEGER,
                2,
                lease.key.toByteArray(Charsets.UTF_8),
                sessionKey(lease.sessionId).toByteArray(Charsets.UTF_8),
                lease.owner.toByteArray(Charsets.UTF_8),
                AUTHORIZED_CLIENTS_FIELD,
                serializedClients,
                TOKEN_VERSION_FIELD,
                expectedVersion,
                nextVersion,
            )
        }
    }

    internal fun invalidateIfOwned(
        lease: SessionLease,
        expectedVersion: Long?,
    ): AtomicSessionResult {
        val expectedVersionBytes = expectedVersion?.let(::serializeSessionValue) ?: ByteArray(0)
        return runAtomicScript { connection ->
            connection.scriptingCommands().eval(
                INVALIDATE_SESSION_SCRIPT,
                ReturnType.INTEGER,
                2,
                lease.key.toByteArray(Charsets.UTF_8),
                sessionKey(lease.sessionId).toByteArray(Charsets.UTF_8),
                lease.owner.toByteArray(Charsets.UTF_8),
                TOKEN_VERSION_FIELD,
                expectedVersionBytes,
            )
        }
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

    private fun runAtomicScript(eval: (org.springframework.data.redis.connection.RedisConnection) -> Long?): AtomicSessionResult =
        try {
            when (sessionRepository.sessionRedisOperations.execute(RedisCallback { eval(it) })) {
                1L -> AtomicSessionResult.UPDATED
                -1L -> AtomicSessionResult.SESSION_MISSING
                0L -> AtomicSessionResult.CONFLICT
                else -> AtomicSessionResult.ERROR
            }
        } catch (_: DataAccessException) {
            AtomicSessionResult.ERROR
        }

    private fun serializeSessionValue(value: Any): ByteArray {
        val serializer =
            (sessionRepository.sessionRedisOperations as? RedisTemplate<*, *>)?.hashValueSerializer
                ?: RedisSerializer.java()
        @Suppress("UNCHECKED_CAST")
        return requireNotNull((serializer as RedisSerializer<Any>).serialize(value))
    }

    private fun sessionKey(sessionId: String): String = "${sessionNamespace.trim()}:sessions:$sessionId"

    private companion object {
        const val LOCK_PREFIX = "web-bff:profile-lock:"
        const val RENEW_DIVISOR = 3L
        const val MIN_RENEW_MILLIS = 25L
        val DEFAULT_LEASE: Duration = Duration.ofMinutes(2)
        val AUTHORIZED_CLIENTS_ATTR: String =
            HttpSessionOAuth2AuthorizedClientRepository::class.java.name + ".AUTHORIZED_CLIENTS"
        val AUTHORIZED_CLIENTS_FIELD: ByteArray = "sessionAttr:$AUTHORIZED_CLIENTS_ATTR".toByteArray(Charsets.UTF_8)
        val TOKEN_VERSION_FIELD: ByteArray = "sessionAttr:$TOKEN_VERSION".toByteArray(Charsets.UTF_8)

        val RELEASE =
            DefaultRedisScript(
                "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end",
                Long::class.javaObjectType,
            )
        val RENEW =
            DefaultRedisScript(
                "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('pexpire', KEYS[1], ARGV[2]) else return 0 end",
                Long::class.javaObjectType,
            )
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
            redis.call('HSET', KEYS[2], ARGV[2], ARGV[3], ARGV[4], ARGV[6])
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
            redis.call('DEL', KEYS[2])
            return 1
            """.trimIndent().toByteArray(Charsets.UTF_8)
    }
}
