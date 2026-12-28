package com.github.teamjegl.bff

import org.slf4j.LoggerFactory
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.data.redis.core.script.DefaultRedisScript
import org.springframework.stereotype.Component
import tools.jackson.databind.ObjectMapper
import java.time.Duration
import java.util.UUID

private const val FORMAT = "v1"
private const val PENDING = "pending"
private const val ACCEPTED = "accepted"
private val RECORD = Regex("$FORMAT:($PENDING|$ACCEPTED):([0-9a-f]{16}):([0-9a-f]{64}):[0-9a-f-]{36}")
private val PENDING_TTL = Duration.ofSeconds(30)
private val ACCEPTED_TTL = Duration.ofDays(1)

private val ACCEPT_IF_OWNED =
    DefaultRedisScript(
        """
        if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
        redis.call('SET', KEYS[1], ARGV[2], 'PX', ARGV[3])
        return 1
        """.trimIndent(),
        Long::class.javaObjectType,
    )

internal sealed interface RegistrationClaim {
    /** The caller must ask auth-service and then call [RegistrationRecords.accept] or [RegistrationRecords.release]. */
    class Owned(
        val key: String,
        val pending: String,
        val accepted: String,
    ) : RegistrationClaim

    /** An earlier request with the same key already decides the answer. */
    class Known(
        val result: AccountResult,
    ) : RegistrationClaim
}

/**
 * Remembers one registration per session and idempotency key as `v1:<state>:<key ID>:<fingerprint>:<owner>`.
 * The owner is new for every request, and only the request whose own pending value is still stored may change it, so a
 * request that outlived its pending record cannot overwrite or delete the record of a later one.
 *
 * What a retry with the same key gets:
 * - Auth-service accepted, but Redis refused the record: this request answers 503 and the pending record stays. Retries
 *   get 429 until it expires after 30 seconds, then auth-service is asked again.
 * - The answer of auth-service was lost: the same, because auth-service may have processed the request.
 * - Auth-service refused or answered an unexpected status: the record is released and a retry is sent at once.
 *
 * Asking auth-service again creates no second account and, while the first verification is valid, sends no second mail,
 * because it keeps one account per email address. It does not compare idempotency keys itself.
 */
@Component
internal class RegistrationRecords(
    private val redis: StringRedisTemplate,
    private val limits: RegistrationLimits,
    private val mapper: ObjectMapper,
) {
    private val log = LoggerFactory.getLogger(javaClass)

    fun claim(
        session: String,
        idempotencyKey: String,
        fields: List<String>,
    ): RegistrationClaim {
        val key = "bff:registration:$session:$idempotencyKey"
        // The session and key make equal registrations unlinkable.
        val fingerprint = limits.fingerprint(mapper.writeValueAsString(listOf(session, idempotencyKey) + fields))
        val owner = UUID.randomUUID()
        val claim =
            RegistrationClaim.Owned(
                key,
                "$FORMAT:$PENDING:${limits.fingerprintKeyId}:$fingerprint:$owner",
                "$FORMAT:$ACCEPTED:${limits.fingerprintKeyId}:$fingerprint:$owner",
            )
        if (redis.opsForValue().setIfAbsent(key, claim.pending, PENDING_TTL) == true) return claim
        return RegistrationClaim.Known(known(redis.opsForValue().get(key), fingerprint))
    }

    fun accept(claim: RegistrationClaim.Owned) {
        redis.execute(ACCEPT_IF_OWNED, listOf(claim.key), claim.pending, claim.accepted, ACCEPTED_TTL.toMillis().toString())
    }

    fun release(claim: RegistrationClaim.Owned) {
        redis.execute(DELETE_IF_EQUAL, listOf(claim.key), claim.pending)
    }

    private fun known(
        stored: String?,
        fingerprint: String,
    ): AccountResult {
        // The first request released the key in the meantime.
        if (stored == null) return AccountResult.LIMITED
        val (state, keyId, recorded) = RECORD.matchEntire(stored)?.destructured ?: return notComparable()
        return when {
            keyId != limits.fingerprintKeyId -> notComparable()
            recorded != fingerprint -> AccountResult.MISMATCH
            state == ACCEPTED -> AccountResult.ACCEPTED
            else -> AccountResult.LIMITED
        }
    }

    // Also covers damaged records. Neither a replay nor a mismatch can be claimed, and auth-service cannot decide it either.
    private fun notComparable(): AccountResult {
        log.warn("code=REGISTRATION_RECORD_NOT_COMPARABLE")
        return AccountResult.UNAVAILABLE
    }
}
