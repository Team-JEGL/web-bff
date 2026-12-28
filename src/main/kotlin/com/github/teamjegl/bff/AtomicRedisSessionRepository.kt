package com.github.teamjegl.bff

import org.springframework.data.redis.connection.RedisConnectionFactory
import org.springframework.data.redis.connection.ReturnType
import org.springframework.data.redis.core.RedisCallback
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.data.redis.serializer.RedisSerializer
import org.springframework.session.MapSession
import org.springframework.session.Session
import org.springframework.session.SessionRepository
import org.springframework.session.UuidSessionIdGenerator
import org.springframework.session.data.redis.RedisSessionMapper
import org.springframework.session.data.redis.RedisSessionRepository
import java.io.ByteArrayOutputStream
import java.time.Duration
import java.time.Instant

/**
 * Redis-backed [SessionRepository] that applies existing-session delta updates and expiration inside a single
 * existence-guarded Redis Lua script. A concurrent commit can never recreate a session hash after logout or
 * invalidation deletes it, preventing metadata-only hash resurrection and stale attribute replay.
 */
class AtomicRedisSessionRepository(
    connectionFactory: RedisConnectionFactory,
    private val defaultMaxInactiveInterval: Duration,
    namespace: String = RedisSessionRepository.DEFAULT_KEY_NAMESPACE,
) : SessionRepository<AtomicRedisSession> {
    private val keyNamespace: String = "${namespace.trim()}:"
    private val mapper = RedisSessionMapper()
    private val idGenerator = UuidSessionIdGenerator.getInstance()
    private val valueSerializer: RedisSerializer<Any> = RedisSerializer.java()
    private val redisTemplate: RedisTemplate<String, Any> =
        RedisTemplate<String, Any>().apply {
            setKeySerializer(RedisSerializer.string())
            setHashKeySerializer(RedisSerializer.string())
            setDefaultSerializer(valueSerializer)
            setConnectionFactory(connectionFactory)
            afterPropertiesSet()
        }

    override fun createSession(): AtomicRedisSession {
        val cached =
            MapSession(idGenerator.generate()).apply {
                maxInactiveInterval = defaultMaxInactiveInterval
            }
        return AtomicRedisSession(cached, isNew = true)
    }

    override fun save(session: AtomicRedisSession) {
        val delta = session.drainDelta()
        val expireAtMillis = computeExpireAtMillis(session)
        val packedSets = packSets(delta, ::serializeValue)
        val packedDels = packDels(delta)
        when {
            session.isNew -> {
                redisTemplate.execute(
                    RedisCallback { connection ->
                        connection.scriptingCommands().eval<Long>(
                            SAVE_NEW_SCRIPT,
                            ReturnType.INTEGER,
                            1,
                            sessionKeyBytes(session.id),
                            expireAtMillis.toString().toByteArray(Charsets.UTF_8),
                            packedSets,
                            packedDels,
                        )
                    },
                )
                session.markSaved()
            }

            session.hasChangedSessionId() -> {
                redisTemplate.execute(
                    RedisCallback { connection ->
                        connection.scriptingCommands().eval<Long>(
                            RENAME_AND_SAVE_SCRIPT,
                            ReturnType.INTEGER,
                            2,
                            sessionKeyBytes(session.originalSessionId),
                            sessionKeyBytes(session.id),
                            expireAtMillis.toString().toByteArray(Charsets.UTF_8),
                            packedSets,
                            packedDels,
                        )
                    },
                )
                session.markSaved()
            }

            delta.isNotEmpty() -> {
                redisTemplate.execute(
                    RedisCallback { connection ->
                        connection.scriptingCommands().eval<Long>(
                            SAVE_EXISTING_SCRIPT,
                            ReturnType.INTEGER,
                            1,
                            sessionKeyBytes(session.id),
                            expireAtMillis.toString().toByteArray(Charsets.UTF_8),
                            packedSets,
                            packedDels,
                        )
                    },
                )
            }
        }
    }

    override fun findById(id: String): AtomicRedisSession? {
        val entries = redisTemplate.opsForHash<String, Any>().entries(sessionKey(id))
        if (entries.isEmpty()) return null
        val complete =
            REQUIRED_METADATA_KEYS.all { it in entries }
        if (!complete) {
            deleteById(id)
            return null
        }
        val mapped = mapper.apply(id, entries)
        if (mapped.isExpired) {
            deleteById(id)
            return null
        }
        return AtomicRedisSession(mapped, isNew = false)
    }

    override fun deleteById(id: String) {
        redisTemplate.delete(sessionKey(id))
    }

    internal fun sessionKey(sessionId: String): String = "${keyNamespace}sessions:$sessionId"

    internal fun sessionKeyBytes(sessionId: String): ByteArray = sessionKey(sessionId).toByteArray(Charsets.UTF_8)

    internal fun serializeValue(value: Any): ByteArray = requireNotNull(valueSerializer.serialize(value))

    internal fun <T> executeRaw(callback: RedisCallback<T>): T? = redisTemplate.execute(callback)

    private companion object {
        val REQUIRED_METADATA_KEYS = listOf("creationTime", "lastAccessedTime", "maxInactiveInterval")

        const val APPLY_DELTA_LUA =
            """
            local function applyDelta(key, expireAt, setsBuf, delsBuf)
                local pos = 1
                local slen = #setsBuf
                while pos <= slen do
                    local sep = string.find(setsBuf, ':', pos, true)
                    local klen = tonumber(string.sub(setsBuf, pos, sep - 1))
                    local k = string.sub(setsBuf, sep + 1, sep + klen)
                    pos = sep + klen + 1
                    sep = string.find(setsBuf, ':', pos, true)
                    local vlen = tonumber(string.sub(setsBuf, pos, sep - 1))
                    local v = string.sub(setsBuf, sep + 1, sep + vlen)
                    pos = sep + vlen + 1
                    redis.call('HSET', key, k, v)
                end
                if expireAt > 0 then
                    redis.call('PEXPIREAT', key, expireAt)
                end
                pos = 1
                local dlen = #delsBuf
                while pos <= dlen do
                    local sep = string.find(delsBuf, ':', pos, true)
                    local klen = tonumber(string.sub(delsBuf, pos, sep - 1))
                    local k = string.sub(delsBuf, sep + 1, sep + klen)
                    pos = sep + klen + 1
                    redis.call('HDEL', key, k)
                end
            end
            """

        // Redis keeps earlier writes when a script fails. A new hash has no TTL to fall back on, so probe PEXPIREAT
        // before the first HSET (a no-op on a missing key): a rejected expiration then fails without storing anything.
        val SAVE_NEW_SCRIPT: ByteArray =
            (
                APPLY_DELTA_LUA +
                    """
                    local expireAt = tonumber(ARGV[1])
                    if expireAt > 0 then redis.call('PEXPIREAT', KEYS[1], expireAt) end
                    applyDelta(KEYS[1], expireAt, ARGV[2], ARGV[3])
                    return 1
                    """
            ).trimIndent().toByteArray(Charsets.UTF_8)

        val SAVE_EXISTING_SCRIPT: ByteArray =
            (
                APPLY_DELTA_LUA +
                    """
                    if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
                    applyDelta(KEYS[1], tonumber(ARGV[1]), ARGV[2], ARGV[3])
                    return 1
                    """
            ).trimIndent().toByteArray(Charsets.UTF_8)

        val RENAME_AND_SAVE_SCRIPT: ByteArray =
            (
                APPLY_DELTA_LUA +
                    """
                    if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
                    redis.call('RENAME', KEYS[1], KEYS[2])
                    applyDelta(KEYS[2], tonumber(ARGV[1]), ARGV[2], ARGV[3])
                    return 1
                    """
            ).trimIndent().toByteArray(Charsets.UTF_8)
    }
}

class AtomicRedisSession(
    private val cached: MapSession,
    internal var isNew: Boolean,
) : Session by cached {
    internal var originalSessionId: String = cached.id
        private set

    private val delta: MutableMap<String, Any?> = LinkedHashMap()

    init {
        if (isNew) {
            delta["creationTime"] = cached.creationTime.toEpochMilli()
            delta["lastAccessedTime"] = cached.lastAccessedTime.toEpochMilli()
            delta["maxInactiveInterval"] = cached.maxInactiveInterval.seconds.toInt()
            cached.attributeNames.forEach { name ->
                delta["sessionAttr:$name"] = cached.getAttribute(name)
            }
        }
    }

    override fun setAttribute(
        attributeName: String,
        attributeValue: Any,
    ) {
        cached.setAttribute(attributeName, attributeValue)
        delta["sessionAttr:$attributeName"] = attributeValue
    }

    override fun removeAttribute(attributeName: String) {
        cached.removeAttribute(attributeName)
        delta["sessionAttr:$attributeName"] = null
    }

    override fun setLastAccessedTime(lastAccessedTime: Instant) {
        cached.lastAccessedTime = lastAccessedTime
        delta["lastAccessedTime"] = lastAccessedTime.toEpochMilli()
    }

    override fun setMaxInactiveInterval(interval: Duration) {
        cached.maxInactiveInterval = interval
        delta["maxInactiveInterval"] = interval.seconds.toInt()
    }

    internal fun hasChangedSessionId(): Boolean = id != originalSessionId

    internal fun drainDelta(): Map<String, Any?> {
        val snapshot = LinkedHashMap(delta)
        delta.clear()
        return snapshot
    }

    internal fun markSaved() {
        isNew = false
        originalSessionId = id
    }
}

private fun computeExpireAtMillis(session: AtomicRedisSession): Long {
    val interval = session.maxInactiveInterval
    if (interval.isNegative) return 0L
    return Instant
        .ofEpochMilli(session.lastAccessedTime.toEpochMilli())
        .plusSeconds(interval.seconds)
        .toEpochMilli()
}

private fun packSets(
    delta: Map<String, Any?>,
    serialize: (Any) -> ByteArray,
): ByteArray {
    val out = ByteArrayOutputStream()
    for ((field, value) in delta) {
        if (value == null) continue
        writeLengthPrefixed(out, field.toByteArray(Charsets.UTF_8))
        writeLengthPrefixed(out, serialize(value))
    }
    return out.toByteArray()
}

private fun packDels(delta: Map<String, Any?>): ByteArray {
    val out = ByteArrayOutputStream()
    for ((field, value) in delta) {
        if (value != null) continue
        writeLengthPrefixed(out, field.toByteArray(Charsets.UTF_8))
    }
    return out.toByteArray()
}

private fun writeLengthPrefixed(
    out: ByteArrayOutputStream,
    bytes: ByteArray,
) {
    out.write("${bytes.size}:".toByteArray(Charsets.UTF_8))
    out.write(bytes)
}
