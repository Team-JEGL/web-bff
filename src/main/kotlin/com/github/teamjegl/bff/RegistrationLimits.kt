package com.github.teamjegl.bff

import com.nimbusds.jose.jwk.JWK
import jakarta.servlet.http.HttpServletRequest
import org.slf4j.LoggerFactory
import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.boot.convert.DurationUnit
import org.springframework.core.env.Environment
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.data.redis.core.script.DefaultRedisScript
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.stereotype.Component
import java.time.Duration
import java.time.temporal.ChronoUnit
import java.util.HexFormat
import java.util.function.Function
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

private const val HMAC = "HmacSHA256"
private const val KEY_ID_BYTES = 8
private const val MAX_LIMIT = 1_000_000

/** A fixed window. A window without a unit is read as seconds. */
data class RequestLimit(
    val limit: Int,
    @param:DurationUnit(ChronoUnit.SECONDS) val window: Duration,
) {
    init {
        require(limit in 1..MAX_LIMIT) { "limit must be between 1 and $MAX_LIMIT" }
        require(window >= Duration.ofSeconds(1) && window <= Duration.ofDays(1)) { "window must be between 1s and 1d" }
    }
}

@ConfigurationProperties("bff.registration-limits")
data class RegistrationLimitPolicy(
    val session: RequestLimit,
    val email: RequestLimit,
    val source: RequestLimit,
    val total: RequestLimit,
    val verificationSource: RequestLimit,
    val trustedProxies: List<String> = emptyList(),
)

/**
 * Reads and validates every counter, then checks every limit, and only then increments, so a refused request never uses up another
 * limit, in particular the total. A new counter gets its value and expiry in one command. A counter found without an expiry keeps
 * its value for one more window. A value this script cannot have written is refused and, if it has no expiry, given one window to
 * live, so it neither lifts the limit nor blocks forever. Returns the 1-based index of the exhausted counter, its negative for an
 * invalid one, or 0.
 */
private val takeAll =
    DefaultRedisScript(
        """
        local counts={}
        local invalid=0
        for i=1,#KEYS do
          local type=redis.call('TYPE',KEYS[i]).ok
          if type~='none' then
            local value=type=='string' and redis.call('GET',KEYS[i]) or ''
            if #value<=15 and string.find(value,'^[1-9]%d*$') then
              counts[i]=tonumber(value)
            else
              if invalid==0 then invalid=i end
              if redis.call('PTTL',KEYS[i])==-1 then redis.call('PEXPIRE',KEYS[i],ARGV[2*i]) end
            end
          end
        end
        if invalid>0 then return -invalid end
        for i=1,#KEYS do
          if counts[i] and redis.call('PTTL',KEYS[i])==-1 then redis.call('PEXPIRE',KEYS[i],ARGV[2*i]) end
        end
        for i=1,#KEYS do
          if counts[i] and counts[i]>=tonumber(ARGV[2*i-1]) then return i end
        end
        for i=1,#KEYS do
          if counts[i] then redis.call('INCR',KEYS[i]) else redis.call('SET',KEYS[i],1,'PX',ARGV[2*i]) end
        end
        return 0
        """.trimIndent(),
        Long::class.javaObjectType,
    )

@Component
internal class RegistrationLimits(
    private val policy: RegistrationLimitPolicy,
    private val redis: StringRedisTemplate,
    registration: ClientRegistration,
    clientKey: Function<ClientRegistration, JWK>,
    environment: Environment,
) {
    private class Counter(
        val scope: String,
        val subject: String,
        val limit: RequestLimit,
    )

    private val log = LoggerFactory.getLogger(javaClass)
    private val sources = ClientSource(policy.trustedProxies)

    // Every instance already shares this secret. Deriving from it keeps addresses unguessable from Redis without a new one.
    private val secret =
        SecretKeySpec(
            hmac(
                SecretKeySpec(
                    clientKey
                        .apply(registration)
                        .toRSAKey()
                        .privateExponent
                        .decode(),
                    HMAC,
                ),
                "web-bff registration limits v1",
            ),
            HMAC,
        )

    init {
        // These rewrite the peer address from client headers before this class can see it.
        val strategy = environment.getProperty("server.forward-headers-strategy", "none")
        require(strategy.equals("none", true)) { "server.forward-headers-strategy must be none" }
        for (name in listOf("server.tomcat.remoteip.remote-ip-header", "server.tomcat.remoteip.protocol-header")) {
            require(environment.getProperty(name).isNullOrEmpty()) { "$name must not be set" }
        }
        if (policy.trustedProxies.isEmpty()) {
            log.warn("No trusted proxy configured: clients behind a proxy share one registration source limit")
        }
    }

    fun allowSession(
        operation: String,
        session: String,
    ): Boolean = take(Counter("$operation:session", session, policy.session))

    /** Counts requests, never outcomes, so the answer cannot depend on whether an account exists. */
    fun allowRegistration(
        request: HttpServletRequest,
        email: String,
    ): Boolean =
        take(
            Counter("registration:source", sources.of(request), policy.source),
            // Same normalization as auth-service, so spellings of one account share a counter.
            Counter("registration:email", email.trim().lowercase(), policy.email),
            Counter("registration:total", "", policy.total),
        )

    fun allowVerification(request: HttpServletRequest): Boolean =
        take(Counter("verification:source", sources.of(request), policy.verificationSource))

    /** Names the secret behind [fingerprint], so that a fingerprint made with another one is not taken for another request. */
    val fingerprintKeyId: String = HexFormat.of().formatHex(hmac(secret, "registration request key id"), 0, KEY_ID_BYTES)

    /** Identifies a request in Redis without making its email or password guessable from there. */
    fun fingerprint(request: String): String = HexFormat.of().formatHex(hmac(secret, "registration request\n$request"))

    @Suppress("SpreadOperator")
    private fun take(vararg counters: Counter): Boolean {
        val arguments =
            counters.flatMap {
                listOf(
                    it.limit.limit.toString(),
                    it.limit.window
                        .toMillis()
                        .toString(),
                )
            }
        val exhausted = redis.execute(takeAll, counters.map(::key), *arguments.toTypedArray()).toInt()
        if (exhausted < 0) {
            // The caller answers 503, as for any other Redis failure.
            log.warn("code=RATE_LIMIT_COUNTER_INVALID limit={}", counters[-exhausted - 1].scope)
            error("invalid rate limit counter")
        }
        if (exhausted > 0) log.info("code=RATE_LIMITED limit={}", counters[exhausted - 1].scope)
        return exhausted == 0
    }

    // The shared hash tag keeps one script's keys in one slot.
    private fun key(counter: Counter): String =
        "bff:{registration-limit}:${counter.scope}:${HexFormat.of().formatHex(hmac(secret, counter.subject))}"

    private fun hmac(
        key: SecretKeySpec,
        value: String,
    ): ByteArray = Mac.getInstance(HMAC).run { init(key).let { doFinal(value.toByteArray()) } }
}
