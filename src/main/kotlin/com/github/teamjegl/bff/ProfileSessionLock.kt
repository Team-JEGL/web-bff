package com.github.teamjegl.bff

import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.core.annotation.Order
import org.springframework.dao.DataAccessException
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.data.redis.core.script.DefaultRedisScript
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher
import org.springframework.security.web.util.matcher.OrRequestMatcher
import org.springframework.session.web.http.DefaultCookieSerializer
import org.springframework.session.web.http.SessionRepositoryFilter
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter
import java.time.Duration
import java.util.UUID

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

// Acquire before Spring Session loads Redis state and release after it saves the rotated token.
@Component
@Order(SessionRepositoryFilter.DEFAULT_ORDER - 1)
class ProfileSessionLock(
    private val cookies: DefaultCookieSerializer,
    private val redis: StringRedisTemplate,
    private val problems: ProblemResponses,
) : OncePerRequestFilter() {
    override fun shouldNotFilter(request: HttpServletRequest): Boolean = !SESSION_TOKEN_REQUEST.matches(request)

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        chain: FilterChain,
    ) {
        val sessions = cookies.readCookieValues(request)
        if (sessions.isEmpty()) {
            chain.doFilter(request, response)
            return
        }
        response.setHeader("Cache-Control", "no-store")
        if (sessions.size != 1 || !SESSION_ID.matches(sessions.single())) {
            problems.write(request, response, HttpStatus.UNAUTHORIZED, "BFF_SESSION_REQUIRED")
            return
        }
        val key = "web-bff:profile-lock:${sessions.single()}"
        val owner = UUID.randomUUID().toString()
        val acquired =
            try {
                redis.opsForValue().setIfAbsent(key, owner, LEASE) == true
            } catch (_: DataAccessException) {
                false
            }
        if (!acquired) {
            problems.write(request, response, HttpStatus.SERVICE_UNAVAILABLE, "DEPENDENCY_UNAVAILABLE")
            return
        }
        try {
            chain.doFilter(request, response)
        } finally {
            try {
                redis.execute(RELEASE, listOf(key), owner)
            } catch (_: DataAccessException) {
                // The lease releases the reservation even when Redis is temporarily unreachable.
            }
        }
    }

    private companion object {
        val SESSION_ID = Regex("[0-9a-f-]{36}")
        val LEASE: Duration = Duration.ofMinutes(2)
        val RELEASE =
            DefaultRedisScript(
                "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end",
                Long::class.javaObjectType,
            )
    }
}
