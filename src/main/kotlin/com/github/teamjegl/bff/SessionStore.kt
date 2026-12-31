package com.github.teamjegl.bff

import io.lettuce.core.RedisCommandExecutionException
import io.lettuce.core.RedisException
import org.springframework.dao.DataAccessException
import org.springframework.dao.QueryTimeoutException
import org.springframework.data.redis.RedisConnectionFailureException
import org.springframework.session.SessionRepository
import java.net.SocketException

/** Fixed log values that separate an unreachable Redis from a command or script that Redis rejected. */
enum class SessionStoreFailure { CONNECTION, COMMAND, OTHER }

/**
 * A Redis failure raised by the session store itself. It stays a [DataAccessException] so that callers which already
 * handle Redis failures while reading or invalidating a session keep working.
 */
class SessionStoreException(
    cause: DataAccessException,
) : DataAccessException("Session store access failed", cause) {
    val failure: SessionStoreFailure =
        when {
            cause is RedisConnectionFailureException || cause is QueryTimeoutException -> SessionStoreFailure.CONNECTION

            generateSequence<Throwable>(cause) { it.cause }.any { it is RedisCommandExecutionException } -> SessionStoreFailure.COMMAND

            // A reset during an in-flight command bypasses Spring’s connection exception translation.
            cause.cause is RedisException && cause.cause?.cause is SocketException -> SessionStoreFailure.CONNECTION

            else -> SessionStoreFailure.OTHER
        }
}

/** The repository used by Spring Session. Marks its failures so they are not confused with other Redis failures. */
class SessionStore(
    private val sessions: AtomicRedisSessionRepository,
) : SessionRepository<AtomicRedisSession> {
    override fun createSession(): AtomicRedisSession = sessions.createSession()

    override fun save(session: AtomicRedisSession) = marked { sessions.save(session) }

    override fun findById(id: String): AtomicRedisSession? = marked { sessions.findById(id) }

    override fun deleteById(id: String) = marked { sessions.deleteById(id) }

    private inline fun <T> marked(access: () -> T): T =
        try {
            access()
        } catch (failure: DataAccessException) {
            throw SessionStoreException(failure)
        }
}

/** Names the original Redis failure so that marking session store failures does not change existing logs. */
internal fun redisFailureName(failure: DataAccessException): String {
    val original = if (failure is SessionStoreException) failure.cause else failure
    return requireNotNull(original).javaClass.simpleName
}
