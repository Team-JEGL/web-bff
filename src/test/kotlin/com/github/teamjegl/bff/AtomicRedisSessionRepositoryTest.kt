package com.github.teamjegl.bff

import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.springframework.dao.DataAccessException
import org.springframework.data.redis.connection.RedisStandaloneConfiguration
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory
import org.springframework.data.redis.core.StringRedisTemplate
import org.testcontainers.containers.GenericContainer
import org.testcontainers.junit.jupiter.Container
import org.testcontainers.junit.jupiter.Testcontainers
import org.testcontainers.utility.DockerImageName
import java.time.Duration
import java.time.Instant
import java.util.UUID
import java.util.concurrent.TimeUnit

/**
 * Verifies that a session save rejected midway by Redis never leaves a session hash without an expiration.
 */
@Testcontainers
class AtomicRedisSessionRepositoryTest {
    private val adminConnections = connect()
    private val admin = StringRedisTemplate(adminConnections)
    private val sessions = AtomicRedisSessionRepository(adminConnections, IDLE_TIMEOUT)
    private val restrictedPassword = UUID.randomUUID().toString()
    private lateinit var restrictedConnections: LettuceConnectionFactory
    private lateinit var restricted: AtomicRedisSessionRepository

    @BeforeEach
    fun createRestrictedUser() {
        acl("SETUSER", RESTRICTED_USER, "reset", "on", ">$restrictedPassword", "~*", "&*", "+@all")
        restrictedConnections = connect(RESTRICTED_USER, restrictedPassword)
        restricted = AtomicRedisSessionRepository(restrictedConnections, IDLE_TIMEOUT)
    }

    @AfterEach
    fun close() {
        restrictedConnections.destroy()
        adminConnections.destroy()
    }

    @Test
    fun `new session save stores nothing when Redis rejects the expiration command`() {
        val session = restricted.createSession().apply { setAttribute("name", "value") }
        deny("pexpireat")

        assertThatThrownBy { restricted.save(session) }.isInstanceOf(DataAccessException::class.java)

        assertThat(admin.hasKey(sessions.sessionKey(session.id))).isFalse()
    }

    @Test
    fun `new session keeps its expiration when Redis rejects attribute removal`() {
        val session = restricted.createSession().apply { removeAttribute("name") }
        deny("hdel")

        assertThatThrownBy { restricted.save(session) }.isInstanceOf(DataAccessException::class.java)

        assertThat(ttlMillis(session.id)).isBetween(1L, IDLE_TIMEOUT.toMillis())
    }

    @Test
    fun `existing session update and id change keep the previous expiration when Redis rejects the expiration command`() {
        val updated = restricted.createSession().also(restricted::save)
        val renamed = restricted.createSession().also(restricted::save)
        val previousId = renamed.id
        deny("pexpireat")

        updated.setAttribute("name", "value")
        assertThatThrownBy { restricted.save(updated) }.isInstanceOf(DataAccessException::class.java)
        val newId = renamed.changeSessionId()
        assertThatThrownBy { restricted.save(renamed) }.isInstanceOf(DataAccessException::class.java)

        assertThat(ttlMillis(updated.id)).isBetween(1L, IDLE_TIMEOUT.toMillis())
        assertThat(admin.hasKey(sessions.sessionKey(previousId))).isFalse()
        assertThat(ttlMillis(newId)).isBetween(1L, IDLE_TIMEOUT.toMillis())
    }

    @Test
    fun `saves apply attributes and expiration and never recreate a deleted session`() {
        val session = sessions.createSession().apply { setAttribute("name", "value") }
        sessions.save(session)
        assertThat(ttlMillis(session.id)).isBetween(1L, IDLE_TIMEOUT.toMillis())

        val previousId = session.id
        val newId = session.changeSessionId()
        session.removeAttribute("name")
        session.setAttribute("other", "value")
        sessions.save(session)

        assertThat(sessions.findById(previousId)).isNull()
        assertThat(requireNotNull(sessions.findById(newId)).attributeNames).containsExactly("other")
        assertThat(ttlMillis(newId)).isBetween(1L, IDLE_TIMEOUT.toMillis())

        val stale = requireNotNull(sessions.findById(newId))
        val staleRename = requireNotNull(sessions.findById(newId))
        sessions.deleteById(newId)
        stale.setAttribute("name", "stale")
        sessions.save(stale)
        val staleId = staleRename.changeSessionId()
        sessions.save(staleRename)
        assertThat(admin.hasKey(sessions.sessionKey(newId))).isFalse()
        assertThat(admin.hasKey(sessions.sessionKey(staleId))).isFalse()
    }

    @Test
    fun `new session that is already past its idle timeout is not stored`() {
        val session = sessions.createSession().apply { lastAccessedTime = Instant.now().minus(IDLE_TIMEOUT.multipliedBy(2)) }

        sessions.save(session)

        assertThat(admin.hasKey(sessions.sessionKey(session.id))).isFalse()
    }

    @Test
    fun `idle session without a Redis expiration is rejected and deleted on read`() {
        val session = sessions.createSession().also(sessions::save)
        val key = sessions.sessionKey(session.id)
        admin.persist(key)
        assertThat(admin.getExpire(key)).isEqualTo(-1L)
        assertThat(sessions.findById(session.id)).isNotNull()

        val idleSince = Instant.now().minus(IDLE_TIMEOUT.multipliedBy(2)).toEpochMilli()
        sessions.executeRaw { connection ->
            connection.hashCommands().hSet(
                sessions.sessionKeyBytes(session.id),
                "lastAccessedTime".toByteArray(),
                sessions.serializeValue(idleSince),
            )
        }

        assertThat(sessions.findById(session.id)).isNull()
        assertThat(admin.hasKey(key)).isFalse()
    }

    private fun deny(command: String) = acl("SETUSER", RESTRICTED_USER, "-$command")

    private fun acl(vararg arguments: String) {
        val result = redis.execInContainer("redis-cli", "ACL", *arguments)
        assertThat(result.stdout.trim()).isEqualTo("OK")
    }

    private fun ttlMillis(sessionId: String): Long = requireNotNull(admin.getExpire(sessions.sessionKey(sessionId), TimeUnit.MILLISECONDS))

    private fun connect(
        user: String? = null,
        password: String? = null,
    ): LettuceConnectionFactory {
        val configuration =
            RedisStandaloneConfiguration(redis.host, redis.getMappedPort(REDIS_PORT)).apply {
                username = user
                setPassword(password)
            }
        return LettuceConnectionFactory(configuration).apply {
            afterPropertiesSet()
            start()
        }
    }

    class RedisContainer : GenericContainer<RedisContainer>(DockerImageName.parse("redis:7.4-alpine"))

    companion object {
        private const val REDIS_PORT = 6379
        private const val RESTRICTED_USER = "restricted"
        private val IDLE_TIMEOUT = Duration.ofMinutes(10)

        @Container
        @JvmStatic
        val redis: RedisContainer = RedisContainer().withExposedPorts(REDIS_PORT)
    }
}
