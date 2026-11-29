package com.github.teamjegl.bff

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.http.HttpStatus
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
class SessionHttp(
    clients: InMemoryClientRegistrationRepository,
    private val requests: HttpSessionOAuth2AuthorizationRequestRepository,
    private val authorizedClients: HttpSessionOAuth2AuthorizedClientRepository,
    private val issuerLogout: IssuerLogout,
    private val problems: ProblemResponses,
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

    @PostMapping("/api/v1/auth/logout")
    fun logout(
        authentication: OAuth2AuthenticationToken,
        request: HttpServletRequest,
        response: HttpServletResponse,
    ): LogoutResult {
        val client =
            authorizedClients.loadAuthorizedClient<OAuth2AuthorizedClient>(
                authentication.authorizedClientRegistrationId,
                authentication,
                request,
            )
        SecurityContextLogoutHandler().logout(request, response, authentication)
        issuerLogout.revoke(client)
        return LogoutResult(issuerLogout.redirectUri)
    }
}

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
