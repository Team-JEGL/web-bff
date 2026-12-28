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
        val body =
            try {
                parse(request, key != null)
            } catch (_: JacksonException) {
                null
            } catch (_: IllegalArgumentException) {
                null
            }
        val result = if (body == null) AccountResult.INVALID else submit(request, body, key)
        respond(request, response, result)
    }

    private fun parse(
        request: HttpServletRequest,
        register: Boolean,
    ): ByteArray {
        require(request.queryString == null && request.contentLengthLong <= BODY_LIMIT)
        require(MediaType.APPLICATION_JSON.includes(MediaType.parseMediaType(request.contentType.orEmpty())))
        val bytes = request.inputStream.readNBytes(BODY_LIMIT + 1)
        require(bytes.size <= BODY_LIMIT)
        val node = requireNotNull(reader.readTree(bytes))
        require(node.isObject && node.all { it.isString && it.asString().isNotBlank() })
        if (!register) {
            require(node.size() == 1 && node.path("token").asString("").length in 16..128)
            return mapper.writeValueAsBytes(node)
        }
        val email = node.path("email").asString("")
        val password = node.path("password").asString("")
        require(node.size() == 3 && localePattern.matches(node.path("locale").asString("")))
        require(email.length in 1..254 && '@' in email && password.length in 1..128)
        return mapper.writeValueAsBytes(mapOf("email" to email, "password" to password))
    }

    @Suppress("TooGenericExceptionCaught")
    private fun submit(
        request: HttpServletRequest,
        body: ByteArray,
        key: String?,
    ): AccountResult =
        try {
            val session = requireNotNull(request.getSession(false)).id
            val operation = if (key == null) "verification" else "registration"
            if (limits.allowSession(operation, session)) dispatch(request, body, key, session) else AccountResult.LIMITED
        } catch (_: Exception) {
            // Never log upstream bodies, validation exceptions, credentials or assertions.
            AccountResult.UNAVAILABLE
        }

    private fun dispatch(
        request: HttpServletRequest,
        body: ByteArray,
        key: String?,
        session: String,
    ): AccountResult {
        if (key == null) return if (limits.allowVerification(request)) client.send(body, null) else AccountResult.LIMITED
        val cache = "bff:registration:$session:$key"
        val values = redis.opsForValue()
        if (values.setIfAbsent(cache, "pending", Duration.ofSeconds(30)) != true) {
            return if (values.get(cache) == "accepted") AccountResult.ACCEPTED else AccountResult.LIMITED
        }
        // A replay answered above sends no mail, so only requests that reach auth-service count here.
        val email = mapper.readTree(body).path("email").asString()
        val result = if (limits.allowRegistration(request, email)) client.send(body, key) else AccountResult.LIMITED
        if (result == AccountResult.ACCEPTED) values.set(cache, "accepted", Duration.ofDays(1)) else redis.delete(cache)
        return result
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
