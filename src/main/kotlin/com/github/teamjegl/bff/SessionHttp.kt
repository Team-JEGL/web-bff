package com.github.teamjegl.bff

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.dao.DataAccessException
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizationRequestRepository
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler
import org.springframework.security.web.csrf.CsrfToken
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import java.net.URI
import java.time.Instant

data class SessionState(
    val authenticated: Boolean,
    val csrfToken: String,
    val user: SessionUser?,
    val sessionExpiresAt: Instant?,
)

data class LogoutResult(
    val redirectTo: URI,
)

@RestController
@Suppress("LongParameterList")
class SessionHttp(
    clients: InMemoryClientRegistrationRepository,
    private val requests: HttpSessionOAuth2AuthorizationRequestRepository,
    private val authorizedClients: HttpSessionOAuth2AuthorizedClientRepository,
    private val issuerLogout: IssuerLogout,
    private val problems: ProblemResponses,
    private val lock: ProfileSessionLock,
) {
    private val resolver =
        DefaultOAuth2AuthorizationRequestResolver(clients, "/api/v1/auth/login").apply {
            setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce())
        }

    @GetMapping("/api/v1/session")
    fun session(
        request: HttpServletRequest,
        csrf: CsrfToken,
    ): SessionState {
        val token = csrf.token
        val session = request.getSession()
        val user = session.getAttribute(SESSION_USER) as? SessionUser
        return SessionState(user != null, token, user, session.getAttribute(EXPIRES_AT) as? Instant)
    }

    @GetMapping("/api/v1/auth/login")
    fun login(
        @RequestParam(defaultValue = "/") returnTo: String,
        request: HttpServletRequest,
        response: HttpServletResponse,
    ) {
        if (!validReturnTo(returnTo)) {
            return problems.write(request, response, HttpStatus.BAD_REQUEST, "BFF_RETURN_TO_INVALID")
        }
        val authorization = requireNotNull(resolver.resolve(request, "platform"))
        request.getSession().setAttribute(RETURN_TO, returnTo)
        requests.saveAuthorizationRequest(authorization, request, response)
        redirect(response, authorization.authorizationRequestUri)
    }

    // `produces` rejects other media types with 406 before the session ends, but it ignores `q=0`, which [acceptsJson] checks.
    @PostMapping("/api/v1/auth/logout", produces = [MediaType.APPLICATION_JSON_VALUE])
    @Suppress("ReturnCount")
    fun logout(
        authentication: OAuth2AuthenticationToken,
        request: HttpServletRequest,
        response: HttpServletResponse,
    ): LogoutResult? {
        if (!acceptsJson(request.getHeaders(HttpHeaders.ACCEPT).toList())) {
            problems.write(request, response, HttpStatus.NOT_ACCEPTABLE, "NOT_ACCEPTABLE")
            return null
        }
        val sessionId = request.getSession(false)?.id
        if (sessionId == null) {
            problems.write(request, response, HttpStatus.UNAUTHORIZED, "BFF_SESSION_REQUIRED")
            return null
        }
        val locked =
            try {
                lock.withLock(sessionId) {
                    val latest =
                        lock.readSession(sessionId)?.clients?.get(authentication.authorizedClientRegistrationId)
                            ?: authorizedClients.loadAuthorizedClient(
                                authentication.authorizedClientRegistrationId,
                                authentication,
                                request,
                            )
                    SecurityContextLogoutHandler().logout(request, response, authentication)
                    latest
                }
            } catch (_: DataAccessException) {
                LockResult.Unavailable
            }
        val client =
            when (locked) {
                is LockResult.Acquired -> {
                    locked.value
                }

                LockResult.Busy -> {
                    problems.write(request, response, HttpStatus.SERVICE_UNAVAILABLE, "DEPENDENCY_UNAVAILABLE", "SESSION_LOCK_BUSY")
                    return null
                }

                LockResult.Unavailable -> {
                    problems.write(request, response, HttpStatus.SERVICE_UNAVAILABLE, "DEPENDENCY_UNAVAILABLE")
                    return null
                }
            }
        // Revoke at the IdP outside the session lock so a slow IdP call never blocks other requests.
        val redirect = issuerLogout.finish(client, authentication.name)
        if (redirect == null) {
            problems.write(request, response, HttpStatus.SERVICE_UNAVAILABLE, "BFF_LOGOUT_INCOMPLETE")
            return null
        }
        return LogoutResult(redirect)
    }
}

/** RFC 9110 12.5.1: the most specific range that matches the response decides, and `q=0` there means not acceptable. */
internal fun acceptsJson(accept: List<String>): Boolean {
    val ranges = MediaType.parseMediaTypes(accept)
    val matching = ranges.filter { it.includes(MediaType.APPLICATION_JSON) && it.hasOnlyResponseParameters() }
    val fewestWildcards = matching.minOfOrNull { it.wildcards() }
    return ranges.isEmpty() || matching.any { it.wildcards() == fewestWildcards && it.qualityValue > 0 }
}

/**
 * The response has no media type parameters. `charset=UTF-8` still matches: JSON is always UTF-8 (RFC 8259 8.1) and common
 * clients send it. Another charset or any other parameter asks for a representation this endpoint does not have.
 */
private fun MediaType.hasOnlyResponseParameters(): Boolean =
    parameters.keys.all { it.equals("q", true) || (it.equals("charset", true) && charset == Charsets.UTF_8) }

private fun MediaType.wildcards(): Int = listOf(isWildcardType, isWildcardSubtype).count { it }

private const val MAX_RETURN_TO_LENGTH = 512

internal fun validReturnTo(value: String): Boolean {
    val localPrefix = value.startsWith("/") && !value.startsWith("//")
    if (value.length > MAX_RETURN_TO_LENGTH || !localPrefix || value.contains('\\')) return false
    val uri = runCatching { URI.create(value) }.getOrNull() ?: return false
    return uri.rawAuthority == null && uri.path.startsWith("/") && !uri.path.startsWith("//") && !uri.path.contains('\\')
}

internal fun redirect(
    response: HttpServletResponse,
    location: String,
) {
    response.status = HttpStatus.FOUND.value()
    response.setHeader("Location", location)
}
