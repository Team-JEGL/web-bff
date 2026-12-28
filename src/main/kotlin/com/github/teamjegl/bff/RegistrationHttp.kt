package com.github.teamjegl.bff

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RestController
import tools.jackson.core.JacksonException
import tools.jackson.databind.DeserializationFeature
import tools.jackson.databind.ObjectMapper
import java.time.Duration

internal const val REGISTRATIONS = "/api/v1/registrations"
internal const val VERIFICATIONS = "/api/v1/email-verifications"
private const val BODY_LIMIT = 4096
private val uuidKey = Regex(UUID7_PATTERN)
private val localePattern = Regex("[a-z]{2,3}(-[A-Z]{2})?")

@RestController
internal class RegistrationHttp(
    private val client: RegistrationClient,
    private val redis: StringRedisTemplate,
    private val limits: RegistrationLimits,
    private val problems: ProblemResponses,
    private val mapper: ObjectMapper,
) {
    private val reader =
        mapper
            .reader()
            .with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .with(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)

    /** [content] is what auth-service receives; [identity] is the whole accepted request, used to compare reused keys. */
    private class Submission(
        val content: ByteArray,
        val identity: String,
    )

    @PostMapping(REGISTRATIONS)
    fun register(
        request: HttpServletRequest,
        response: HttpServletResponse,
    ) {
        val key = request.getHeaders("Idempotency-Key").toList().singleOrNull()
        if (key == null || !uuidKey.matches(key)) return respond(request, response, AccountResult.INVALID)
        handle(request, response, key)
    }

    @PostMapping(VERIFICATIONS)
    fun verify(
        request: HttpServletRequest,
        response: HttpServletResponse,
    ) = handle(request, response, null)

    private fun handle(
        request: HttpServletRequest,
        response: HttpServletResponse,
        key: String?,
    ) {
        val submission =
            try {
                parse(request, key != null)
            } catch (_: JacksonException) {
                null
            } catch (_: IllegalArgumentException) {
                null
            }
        val result = if (submission == null) AccountResult.INVALID else submit(request, submission, key)
        respond(request, response, result)
    }

    private fun parse(
        request: HttpServletRequest,
        register: Boolean,
    ): Submission {
        require(request.queryString == null && request.contentLengthLong <= BODY_LIMIT)
        require(MediaType.APPLICATION_JSON.includes(MediaType.parseMediaType(request.contentType.orEmpty())))
        val bytes = request.inputStream.readNBytes(BODY_LIMIT + 1)
        require(bytes.size <= BODY_LIMIT)
        val node = requireNotNull(reader.readTree(bytes))
        require(node.isObject && node.all { it.isString && it.asString().isNotBlank() })
        if (!register) {
            require(node.size() == 1 && node.path("token").asString("").length in 16..128)
            return Submission(mapper.writeValueAsBytes(node), "")
        }
        val email = node.path("email").asString("")
        val password = node.path("password").asString("")
        val locale = node.path("locale").asString("")
        require(node.size() == 3 && localePattern.matches(locale))
        require(email.length in 1..254 && '@' in email && password.length in 1..128)
        return Submission(
            mapper.writeValueAsBytes(mapOf("email" to email, "password" to password)),
            mapper.writeValueAsString(listOf(email, password, locale)),
        )
    }

    @Suppress("TooGenericExceptionCaught")
    private fun submit(
        request: HttpServletRequest,
        submission: Submission,
        key: String?,
    ): AccountResult =
        try {
            val session = requireNotNull(request.getSession(false)).id
            val operation = if (key == null) "verification" else "registration"
            if (limits.allowSession(operation, session)) dispatch(request, submission, key, session) else AccountResult.LIMITED
        } catch (_: Exception) {
            // Never log upstream bodies, validation exceptions, credentials or assertions.
            AccountResult.UNAVAILABLE
        }

    private fun dispatch(
        request: HttpServletRequest,
        submission: Submission,
        key: String?,
        session: String,
    ): AccountResult {
        if (key == null) return if (limits.allowVerification(request)) client.send(submission.content, null) else AccountResult.LIMITED
        val cache = "bff:registration:$session:$key"
        val fingerprint = limits.fingerprint(submission.identity)
        val values = redis.opsForValue()
        if (values.setIfAbsent(cache, "pending:$fingerprint", Duration.ofSeconds(30)) != true) {
            return reused(values.get(cache), fingerprint)
        }
        // A replay answered above sends no mail, so only requests that reach auth-service count here.
        val email = mapper.readTree(submission.content).path("email").asString()
        val result = if (limits.allowRegistration(request, email)) client.send(submission.content, key) else AccountResult.LIMITED
        if (result == AccountResult.ACCEPTED) values.set(cache, "accepted:$fingerprint", Duration.ofDays(1)) else redis.delete(cache)
        return result
    }

    private fun reused(
        stored: String?,
        fingerprint: String,
    ): AccountResult =
        when {
            // The first request failed and released the key in the meantime.
            stored == null -> AccountResult.LIMITED

            stored.substringAfter(':') != fingerprint -> AccountResult.MISMATCH

            stored.startsWith("accepted:") -> AccountResult.ACCEPTED

            else -> AccountResult.LIMITED
        }

    private fun respond(
        request: HttpServletRequest,
        response: HttpServletResponse,
        result: AccountResult,
    ) {
        when (result) {
            AccountResult.ACCEPTED -> {
                response.status = 202
                response.contentType = MediaType.APPLICATION_JSON_VALUE
                response.writer.write("""{"status":"VERIFICATION_PENDING"}""")
            }

            AccountResult.VERIFIED -> {
                response.status = 204
            }

            AccountResult.INVALID -> {
                problems.write(request, response, HttpStatus.BAD_REQUEST, "VALIDATION_FAILED")
            }

            AccountResult.INVALID_TOKEN -> {
                problems.write(request, response, HttpStatus.BAD_REQUEST, "AUTH_VERIFICATION_TOKEN_INVALID")
            }

            AccountResult.MISMATCH -> {
                problems.write(request, response, HttpStatus.UNPROCESSABLE_CONTENT, KEY_MISMATCH)
            }

            AccountResult.LIMITED -> {
                response.setHeader("Retry-After", "60")
                problems.write(request, response, HttpStatus.TOO_MANY_REQUESTS, "RATE_LIMITED")
            }

            AccountResult.UNAVAILABLE -> {
                problems.write(request, response, HttpStatus.SERVICE_UNAVAILABLE, "DEPENDENCY_UNAVAILABLE")
            }
        }
    }
}
