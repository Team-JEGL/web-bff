package com.github.teamjegl.bff

import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import jakarta.servlet.http.HttpServletResponse.SC_FOUND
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
import org.springframework.web.util.ContentCachingResponseWrapper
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
                redis.opsForValue().setIfAbsent(key, owner, LEASE)
            } catch (_: DataAccessException) {
                null
            }
        // An overlapping request fails at once without holding a servlet worker while it waits.
        if (acquired != true) {
            val reason = if (acquired == false) "SESSION_LOCK_BUSY" else null
            problems.write(request, response, HttpStatus.SERVICE_UNAVAILABLE, "DEPENDENCY_UNAVAILABLE", reason)
            return
        }
        request.setAttribute(LEASE_ATTRIBUTE, Lease(key, owner))
        val buffered = SessionLockResponse(response)
        try {
            // Spring Session runs inside this filter and saves in its finally block before returning.
            chain.doFilter(request, buffered)
        } finally {
            try {
                redis.execute(RELEASE, listOf(key), owner)
            } catch (_: DataAccessException) {
                // The lease expires even when Redis is temporarily unreachable.
            }
        }
        buffered.finish()
    }

    /**
     * Confirms that this request still owns its session lock and restarts the lease. The token relay calls it before
     * spending the stored refresh token and before keeping a rotated one: once the lease has expired another request
     * of the same session may hold the lock and the stored refresh token, so this request must neither refresh nor
     * save. Returns false when the lease was lost, the request holds no lock, or Redis fails.
     */
    fun renew(request: HttpServletRequest): Boolean {
        val lease = request.getAttribute(LEASE_ATTRIBUTE) as? Lease ?: return false
        return try {
            redis.execute(RENEW, listOf(lease.key), lease.owner, LEASE.toMillis().toString()) == 1L
        } catch (_: DataAccessException) {
            false
        }
    }

    private data class Lease(
        val key: String,
        val owner: String,
    )

    private companion object {
        val LEASE_ATTRIBUTE: String = ProfileSessionLock::class.java.name + ".lease"
        val SESSION_ID = Regex("[0-9a-f-]{36}")
        val LEASE: Duration = Duration.ofMinutes(2)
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
    }
}

// Locked routes return synchronous, bounded responses. Buffer writes and defer servlet operations that commit
// directly so Spring Session can finish saving and the lock can be released before the container sends anything.
private class SessionLockResponse(
    private val delegate: HttpServletResponse,
) : ContentCachingResponseWrapper(delegate) {
    private var commit: (() -> Unit)? = null

    override fun sendError(status: Int) {
        commit = { delegate.sendError(status) }
        setStatus(status)
    }

    override fun sendError(
        status: Int,
        message: String,
    ) {
        commit = { delegate.sendError(status, message) }
        setStatus(status)
    }

    override fun sendRedirect(location: String) = sendRedirect(location, SC_FOUND, true)

    override fun sendRedirect(
        location: String,
        status: Int,
    ) = sendRedirect(location, status, true)

    override fun sendRedirect(
        location: String,
        clearBuffer: Boolean,
    ) = sendRedirect(location, SC_FOUND, clearBuffer)

    override fun sendRedirect(
        location: String,
        status: Int,
        clearBuffer: Boolean,
    ) {
        commit = {
            if (!clearBuffer) copyBodyToResponse(false)
            delegate.sendRedirect(location, status, clearBuffer)
        }
        setStatus(status)
    }

    fun finish() {
        commit?.invoke() ?: copyBodyToResponse()
    }
}
