package com.github.teamjegl.bff

import com.nimbusds.jwt.SignedJWT
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.core.annotation.Order
import org.springframework.dao.DataAccessException
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.http.SessionCreationPolicy
import org.springframework.security.core.context.SecurityContext
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken
import org.springframework.security.oauth2.client.endpoint.RestClientAuthorizationCodeTokenResponseClient
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizationRequestRepository
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository
import org.springframework.security.oauth2.core.oidc.user.OidcUser
import org.springframework.security.web.SecurityFilterChain
import org.springframework.security.web.context.HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY
import org.springframework.security.web.context.SecurityContextHolderFilter
import org.springframework.security.web.csrf.CsrfException
import org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository
import org.springframework.security.web.csrf.XorCsrfTokenRequestAttributeHandler
import org.springframework.security.web.header.writers.StaticHeadersWriter
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher
import org.springframework.session.web.http.DefaultCookieSerializer
import org.springframework.web.filter.OncePerRequestFilter
import java.text.ParseException
import java.time.Instant

private val backChannelLogout = PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, BACKCHANNEL_LOGOUT_PATH)

internal const val RETURN_TO = "bff.returnTo"
internal const val EXPIRES_AT = "bff.expiresAt"
internal const val TOKEN_VERSION = "bff.tokenVersion"
internal const val LOGIN_FAILED = "/login?error=BFF_LOGIN_FAILED"

@Configuration(proxyBeanMethods = false)
class SessionSecurity {
    @Bean
    fun cookieSerializer() =
        DefaultCookieSerializer().apply {
            setCookieName("__Host-session")
            setCookiePath("/")
            setUseHttpOnlyCookie(true)
            setUseSecureCookie(true)
            setSameSite("Lax")
        }

    @Bean
    fun authorizationRequests() = HttpSessionOAuth2AuthorizationRequestRepository()

    @Bean
    fun authorizedClients() = HttpSessionOAuth2AuthorizedClientRepository()

    @Bean
    @Order(1)
    fun logoutReceiverSecurity(http: HttpSecurity): SecurityFilterChain =
        http
            .securityMatcher(backChannelLogout)
            .authorizeHttpRequests { it.anyRequest().permitAll() }
            .sessionManagement { it.sessionCreationPolicy(SessionCreationPolicy.STATELESS) }
            .requestCache { it.disable() }
            .csrf { it.disable() }
            .logout { it.disable() }
            .headers {
                it.cacheControl { cache -> cache.disable() }
                it.addHeaderWriter(StaticHeadersWriter("Cache-Control", "no-store"))
            }.build()

    @Bean
    @Suppress("LongParameterList")
    fun security(
        http: HttpSecurity,
        policy: BffPolicy,
        clients: InMemoryClientRegistrationRepository,
        authorizationRequests: HttpSessionOAuth2AuthorizationRequestRepository,
        authorizedClients: HttpSessionOAuth2AuthorizedClientRepository,
        codeExchange: RestClientAuthorizationCodeTokenResponseClient,
        userTokens: UserTokens,
        problems: ProblemResponses,
        revocations: SessionRevocations,
        cookies: DefaultCookieSerializer,
    ): SecurityFilterChain {
        val csrf = HttpSessionCsrfTokenRepository().apply { setHeaderName("X-CSRF-Token") }
        return http
            .addFilterBefore(
                SessionBoundary(policy, problems, revocations, authorizedClients, cookies),
                SecurityContextHolderFilter::class.java,
            ).authorizeHttpRequests {
                it
                    .requestMatchers("/api/v1/session", "/api/v1/auth/login", "/api/v1/auth/callback")
                    .permitAll()
                    .requestMatchers(SESSION_TOKEN_REQUEST)
                    .authenticated()
                    .anyRequest()
                    .denyAll()
            }.requestCache { it.disable() }
            .cors { it.disable() }
            .logout { it.disable() }
            .sessionManagement { it.sessionFixation { fixation -> fixation.changeSessionId() } }
            .csrf {
                it
                    .ignoringRequestMatchers(
                        backChannelLogout,
                    ).csrfTokenRepository(csrf)
                    .csrfTokenRequestHandler(XorCsrfTokenRequestAttributeHandler())
            }.exceptionHandling { errors ->
                errors.authenticationEntryPoint { request, response, _ ->
                    problems.write(request, response, HttpStatus.UNAUTHORIZED, "BFF_SESSION_REQUIRED")
                }
                errors.accessDeniedHandler { request, response, failure ->
                    val code = if (failure is CsrfException) "BFF_CSRF_INVALID" else "BFF_FORBIDDEN"
                    problems.write(request, response, HttpStatus.FORBIDDEN, code)
                }
            }.oauth2Login { login ->
                login
                    .loginPage("/api/v1/auth/login")
                    .clientRegistrationRepository(clients)
                    .authorizedClientRepository(authorizedClients)
                    .authorizationEndpoint { it.authorizationRequestRepository(authorizationRequests) }
                    .redirectionEndpoint { it.baseUri("/api/v1/auth/callback") }
                    .tokenEndpoint { it.accessTokenResponseClient(codeExchange) }
                    .userInfoEndpoint {
                        val delegate = OidcUserService().apply { setRetrieveUserInfo { false } }
                        it.oidcUserService { grant ->
                            delegate.loadUser(grant).also { user ->
                                userTokens.validate(grant.accessToken.tokenValue, user.subject)
                            }
                        }
                    }.successHandler { request, response, authentication ->
                        completeLogin(
                            request,
                            response,
                            authentication as OAuth2AuthenticationToken,
                            authorizedClients,
                            userTokens,
                            policy,
                        )
                    }.failureHandler { _, response, _ -> redirect(response, LOGIN_FAILED) }
            }.build()
    }

    @Suppress("LongParameterList")
    private fun completeLogin(
        request: HttpServletRequest,
        response: HttpServletResponse,
        oauth: OAuth2AuthenticationToken,
        authorizedClients: HttpSessionOAuth2AuthorizedClientRepository,
        userTokens: UserTokens,
        policy: BffPolicy,
    ) {
        val client =
            authorizedClients.loadAuthorizedClient<OAuth2AuthorizedClient>(
                oauth.authorizedClientRegistrationId,
                oauth,
                request,
            )
        val session = request.getSession()
        val target = session.getAttribute(RETURN_TO) as? String ?: "/"
        session.removeAttribute(RETURN_TO)
        session.setAttribute(SESSION_USER, userTokens.sessionUser(requireNotNull(client).accessToken.tokenValue))
        session.setAttribute(EXPIRES_AT, Instant.now().plus(policy.sessionLifetime))
        session.setAttribute(TOKEN_VERSION, 0L)
        redirect(response, target)
    }
}

@Suppress("ReturnCount")
private class SessionBoundary(
    private val policy: BffPolicy,
    private val problems: ProblemResponses,
    private val revocations: SessionRevocations,
    private val authorizedClients: HttpSessionOAuth2AuthorizedClientRepository,
    private val cookies: DefaultCookieSerializer,
) : OncePerRequestFilter() {
    private val log = LoggerFactory.getLogger(javaClass)
    private val safeMethods = setOf("GET", "HEAD", "OPTIONS", "TRACE")

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        chain: FilterChain,
    ) {
        response.setHeader("Cache-Control", "no-store")
        if (hasInvalidSessionCookie(request)) {
            return problems.write(request, response, HttpStatus.UNAUTHORIZED, "BFF_SESSION_REQUIRED")
        }
        if (request.method !in safeMethods && !allowedOrigin(request)) {
            return problems.write(request, response, HttpStatus.FORBIDDEN, "BFF_ORIGIN_NOT_ALLOWED")
        }
        val revoked =
            try {
                invalidateExpiredOrRevokedSession(request)
            } catch (failure: DataAccessException) {
                log.warn("code=SESSION_REVOCATION_REDIS_UNAVAILABLE exception={}", failure.javaClass.simpleName)
                return problems.write(request, response, HttpStatus.SERVICE_UNAVAILABLE, "DEPENDENCY_UNAVAILABLE")
            }
        if (revoked && SESSION_TOKEN_REQUEST.matches(request)) {
            return problems.write(request, response, HttpStatus.UNAUTHORIZED, "BFF_SESSION_REQUIRED")
        }
        val logoutPath = request.servletPath == "/api/v1/auth/logout" || request.requestURI == "/api/v1/auth/logout"
        if (logoutPath && request.method == HttpMethod.POST.name()) {
            if (request.getSession(false)?.getAttribute(EXPIRES_AT) == null) {
                return problems.write(request, response, HttpStatus.UNAUTHORIZED, "BFF_SESSION_REQUIRED")
            }
        }
        if (request.method !in safeMethods && request.getHeader("X-CSRF-Token").isNullOrBlank()) {
            return problems.write(request, response, HttpStatus.FORBIDDEN, "BFF_CSRF_INVALID")
        }
        chain.doFilter(request, response)
    }

    private fun invalidateExpiredOrRevokedSession(request: HttpServletRequest): Boolean {
        val session = request.getSession(false) ?: return false
        val expiresAt = session.getAttribute(EXPIRES_AT) as? Instant
        val context = session.getAttribute(SPRING_SECURITY_CONTEXT_KEY) as? SecurityContext
        val revoked = isRevoked(request, context)
        if (revoked || expiresAt?.isAfter(Instant.now()) == false) session.invalidate()
        return revoked
    }

    private fun isRevoked(
        request: HttpServletRequest,
        context: SecurityContext?,
    ): Boolean {
        val authentication = context?.authentication as? OAuth2AuthenticationToken ?: return false
        val user = authentication.principal as? OidcUser ?: return false
        val sid = user.idToken.claims["sid"] as? String ?: accessTokenSid(authentication, request)
        return revocations.isRevoked(user, sid)
    }

    private fun accessTokenSid(
        authentication: OAuth2AuthenticationToken,
        request: HttpServletRequest,
    ): String? {
        val client =
            authorizedClients.loadAuthorizedClient<OAuth2AuthorizedClient>(
                authentication.authorizedClientRegistrationId,
                authentication,
                request,
            ) ?: return null
        // Older sessions may carry the issuer sid only in the already verified access token.
        return accessTokenSid(client)
    }

    private fun hasInvalidSessionCookie(request: HttpServletRequest): Boolean {
        if (!SESSION_TOKEN_REQUEST.matches(request)) return false
        val sessions = cookies.readCookieValues(request)
        return sessions.isNotEmpty() && (sessions.size != 1 || !SESSION_ID.matches(sessions.single()))
    }

    private fun allowedOrigin(request: HttpServletRequest): Boolean =
        request.getHeader("Origin")?.let { it == policy.browserOrigin.toString() }
            ?: (request.getHeader("Sec-Fetch-Site") == "same-origin")
}

internal fun accessTokenSid(client: OAuth2AuthorizedClient): String? =
    try {
        SignedJWT.parse(client.accessToken.tokenValue).jwtClaimsSet.getStringClaim("sid")
    } catch (_: ParseException) {
        null
    }
