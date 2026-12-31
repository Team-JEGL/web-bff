package com.github.teamjegl.bff

import io.lettuce.core.RedisCommandExecutionException
import io.lettuce.core.RedisException
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.springframework.data.redis.RedisSystemException
import java.io.IOException
import java.net.SocketException

class SessionStoreExceptionTest {
    @Test
    fun `connection reset during a Lettuce command is a connection failure`() {
        val reset = RedisException(SocketException("Connection reset"))

        assertThat(classify(reset)).isEqualTo(SessionStoreFailure.CONNECTION)
    }

    @Test
    fun `other Redis errors retain their classification regardless of message`() {
        assertThat(classify(RedisException(IOException("Connection reset")))).isEqualTo(SessionStoreFailure.OTHER)
        assertThat(classify(RedisCommandExecutionException("Connection reset"))).isEqualTo(SessionStoreFailure.COMMAND)
    }

    private fun classify(cause: RedisException) = SessionStoreException(RedisSystemException("Redis exception", cause)).failure
}
