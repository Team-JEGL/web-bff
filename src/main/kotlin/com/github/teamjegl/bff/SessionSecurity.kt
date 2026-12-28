package com.github.teamjegl.bff

import com.nimbusds.jwt.SignedJWT
import jakarta.servlet.DispatcherType
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Value
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.context.annotation.Primary
import org.springframework.core.annotation.Order
import org.springframework.dao.DataAccessException
import org.springframework.data.redis.connection.RedisConnectionFactory
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.configurers.AuthorizeHttpRequestsConfigurer
import org.springframework.security.config.http.SessionCreationPolicy
import org.springframework.security.core.context.SecurityContext
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken
import org.springframework.security.oauth2.client.endpoint.RestClientAuthorizationCodeTokenResponseClient
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizationRequestRepository
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.oidc.user.OidcUser
import org.springframework.security.web.SecurityFilterChain
import org.springframework.security.web.context.HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY
import org.springframework.security.web.context.SecurityContextHolderFilter
import org.springframework.security.web.csrf.CsrfException
import org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository
import org.springframework.security.web.csrf.XorCsrfTokenRequestAttributeHandler
import org.springframework.security.web.header.writers.StaticHeadersWriter
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher
import org.springframework.session.config.annotation.web.http.EnableSpringHttpSession
import org.springframework.session.data.redis.RedisSessionRepository
import org.springframework.session.web.http.DefaultCookieSerializer
import org.springframework.web.filter.OncePerRequestFilter
import java.text.ParseException
import java.time.Instant

private val backChannelLogout = PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, BACKCHANNEL_LOGOUT_PATH)

internal const val LOGIN_PATH = "/api/v1/auth/login"
internal const val CALLBACK_PATH = "/api/v1/auth/callback"
internal const val RETURN_TO = "bff.returnTo"
internal const val EXPIRES_AT = "bff.expiresAt"
internal const val TOKEN_VERSION = "bff.tokenVersion"
internal const val ISSUER_SID = "bff.issuerSid"
internal const val REFRESH_RESERVED = "bff.refreshReserved"
internal const val LOGIN_FAILED = "/login?error=BFF_LOGIN_FAILED"

@Configuration(proxyBeanMethods = false)
@EnableSpringHttpSession
class SessionSecurity {
    @Bean
    fun sessionRepository(
        connectionFactory: RedisConnectionFactory,
        policy: BffPolicy,
        @Value("\${spring.session.redis.namespace:${RedisSessionRepository.DEFAULT_KEY_NAMESPACE}}")
        namespace: String = RedisSessionRepository.DEFAULT_KEY_NAMESPACE,
    ): AtomicRedisSessionRepository = AtomicRedisSessionRepository(connectionFactory, policy.idleTimeout, namespace)

    @Bean
    @Primary
    fun sessionStore(sessions: AtomicRedisSessionRepository) = SessionStore(sessions)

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
            ).authorizeHttpRequests(::authorize)
            .requestCache { it.disable() }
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
                    .loginPage(LOGIN_PATH)
                    .clientRegistrationRepository(clients)
                    .authorizedClientRepository(authorizedClients)
                    .authorizationEndpoint { it.authorizationRequestRepository(authorizationRequests) }
                    .redirectionEndpoint { it.baseUri(CALLBACK_PATH) }
                    .tokenEndpoint { it.accessTokenResponseClient(codeExchange) }
                    .userInfoEndpoint {
                        val delegate = OidcUserService().apply { setRetrieveUserInfo { false } }
                        it.oidcUserService { grant ->
                            delegate.loadUser(grant).also { user -> validateLoginTokens(grant.accessToken.tokenValue, user, userTokens) }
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

    private fun authorize(requests: AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry) {
        requests
            // Without this, denyAll turns the original error status into 401 or 403. A client cannot choose the dispatcher type.
            .dispatcherTypeMatchers(DispatcherType.ERROR)
            .permitAll()
            .requestMatchers("/api/v1/session", LOGIN_PATH, CALLBACK_PATH)
            .permitAll()
            .requestMatchers(HttpMethod.POST, REGISTRATIONS, VERIFICATIONS)
            .anonymous()
            .requestMatchers(SESSION_TOKEN_REQUEST)
            .authenticated()
            .anyRequest()
            .denyAll()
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
            requireNotNull(
                authorizedClients.loadAuthorizedClient<OAuth2AuthorizedClient>(
                    oauth.authorizedClientRegistrationId,
                    oauth,
                    request,
                ),
            )
        val user = oauth.principal as? OidcUser
        val boundSid =
            (user?.idToken?.claims?.get("sid") as? String)?.takeUnless(String::isBlank)
                ?: accessTokenSid(client)?.takeUnless(String::isBlank)
        val session = request.getSession()
        val target = session.getAttribute(RETURN_TO) as? String ?: "/"
        session.removeAttribute(RETURN_TO)
        session.removeAttribute(REFRESH_RESERVED)
        session.setAttribute(SESSION_USER, userTokens.sessionUser(client.accessToken.tokenValue))
        session.setAttribute(EXPIRES_AT, Instant.now().plus(policy.sessionLifetime))
        session.setAttribute(TOKEN_VERSION, 0L)
        if (boundSid != null) {
            session.setAttribute(ISSUER_SID, boundSid)
        } else {
            session.removeAttribute(ISSUER_SID)
        }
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
                log.warn("code=SESSION_REVOCATION_REDIS_UNAVAILABLE exception={}", redisFailureName(failure))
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
        malformedQueryCode(request)?.let { return problems.write(request, response, HttpStatus.BAD_REQUEST, it) }
        chain.doFilter(request, response)
    }

    /** Reads the parameters before login code does, because the servlet API reports malformed encoding as an [IllegalStateException]. */
    private fun malformedQueryCode(request: HttpServletRequest): String? {
        val code =
            when (request.servletPath) {
                LOGIN_PATH -> "BFF_RETURN_TO_INVALID".takeIf { request.method in safeMethods }
                CALLBACK_PATH -> "VALIDATION_FAILED"
                else -> null
            } ?: return null
        return try {
            request.parameterMap
            null
        } catch (_: IllegalStateException) {
            code
        }
    }

    private fun invalidateExpiredOrRevokedSession(request: HttpServletRequest): Boolean {
        val session = request.getSession(false) ?: return false
        val expiresAt = session.getAttribute(EXPIRES_AT) as? Instant
        val context = session.getAttribute(SPRING_SECURITY_CONTEXT_KEY) as? SecurityContext
        val boundSid = session.getAttribute(ISSUER_SID) as? String
        val revoked = isRevokedOrInconsistent(request, context, boundSid)
        if (revoked || expiresAt?.isAfter(Instant.now()) == false) session.invalidate()
        return revoked
    }

    private fun isRevokedOrInconsistent(
        request: HttpServletRequest,
        context: SecurityContext?,
        boundSid: String?,
    ): Boolean {
        val authentication = context?.authentication as? OAuth2AuthenticationToken ?: return false
        val user = authentication.principal as? OidcUser ?: return false
        val client =
            authorizedClients.loadAuthorizedClient<OAuth2AuthorizedClient>(
                authentication.authorizedClientRegistrationId,
                authentication,
                request,
            )
        return when (val resolution = resolveSessionSid(boundSid, user, client)) {
            SidResolution.Inconsistent -> true
            is SidResolution.Resolved -> revocations.isRevoked(user, resolution.sid)
        }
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

internal sealed interface SidResolution {
    data class Resolved(
        val sid: String?,
    ) : SidResolution

    data object Inconsistent : SidResolution
}

internal fun resolveSessionSid(
    boundSid: String?,
    user: OidcUser,
    client: OAuth2AuthorizedClient?,
): SidResolution {
    val idTokenSid = (user.idToken.claims["sid"] as? String)?.takeUnless(String::isBlank)
    val accessSid = client?.let(::accessTokenSid)?.takeUnless(String::isBlank)
    val distinct = listOfNotNull(boundSid?.takeUnless(String::isBlank), idTokenSid, accessSid).distinct()
    return if (distinct.size > 1) SidResolution.Inconsistent else SidResolution.Resolved(distinct.singleOrNull())
}

internal fun accessTokenSid(client: OAuth2AuthorizedClient): String? = accessTokenSid(client.accessToken.tokenValue)

internal fun accessTokenSid(tokenValue: String): String? =
    try {
        SignedJWT.parse(tokenValue).jwtClaimsSet.getStringClaim("sid")
    } catch (_: ParseException) {
        null
    }

private fun validateLoginTokens(
    accessTokenValue: String,
    user: OidcUser,
    userTokens: UserTokens,
) {
    userTokens.validate(accessTokenValue, user.subject)
    val idSid = (user.idToken.claims["sid"] as? String)?.takeUnless(String::isBlank)
    val accessSid = accessTokenSid(accessTokenValue)?.takeUnless(String::isBlank)
    if (idSid != null && accessSid != null && idSid != accessSid) {
        throw OAuth2AuthenticationException("invalid_token")
    }
}
