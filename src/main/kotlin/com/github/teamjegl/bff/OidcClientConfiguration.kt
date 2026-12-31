package com.github.teamjegl.bff

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.jwk.RSAKey
import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.http.client.JdkClientHttpRequestFactory
import org.springframework.security.oauth2.client.endpoint.NimbusJwtClientAuthenticationParametersConverter
import org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest
import org.springframework.security.oauth2.client.endpoint.RestClientAuthorizationCodeTokenResponseClient
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.client.registration.ClientRegistrations
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter
import org.springframework.web.client.RestClient
import java.net.URI
import java.net.http.HttpClient
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.function.Function

@ConfigurationProperties("bff")
data class BffPolicy(
    val issuer: URI,
    val browserOrigin: URI,
    val postLogoutRedirectUri: URI,
    val signingJwk: Path,
    val sessionLifetime: Duration,
    val idleTimeout: Duration,
    val scopes: Set<String>,
    val accessTokenAudience: String,
    val clientId: String = "web-bff",
) {
    init {
        require(issuer.host != null && issuer.rawUserInfo == null && issuer.rawQuery == null && issuer.rawFragment == null)
        require(issuer.scheme == "https" || (issuer.scheme == "http" && issuer.host == "127.0.0.1"))
        require(!issuer.toString().endsWith("/"))
        require(browserOrigin.scheme == "https" && browserOrigin.host != null && browserOrigin.rawUserInfo == null)
        require(browserOrigin.rawPath.isEmpty() && browserOrigin.rawQuery == null && browserOrigin.rawFragment == null)
        require(postLogoutRedirectUri.toString().startsWith("$browserOrigin/"))
        require(sessionLifetime > Duration.ZERO && idleTimeout > Duration.ZERO && "openid" in scopes)
        require(accessTokenAudience.isNotBlank())
        require(REGISTER_SCOPE !in scopes)
    }
}

@Configuration(proxyBeanMethods = false)
class OidcClientConfiguration {
    @Bean
    fun registration(policy: BffPolicy): ClientRegistration =
        awaitDiscovery { ClientRegistrations.fromOidcIssuerLocation(policy.issuer.toString()) }
            .registrationId("platform")
            .clientId(policy.clientId)
            .clientAuthenticationMethod(ClientAuthenticationMethod.PRIVATE_KEY_JWT)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("${policy.browserOrigin}/api/v1/auth/callback")
            .scope(policy.scopes)
            .build()

    @Bean
    fun clients(registration: ClientRegistration) = InMemoryClientRegistrationRepository(registration)

    @Bean
    fun clientKey(policy: BffPolicy): Function<ClientRegistration, JWK> {
        val key = RSAKey.parse(Files.readString(policy.signingJwk))
        require(key.isPrivate && !key.keyID.isNullOrBlank() && key.size() >= 2048 && key.algorithm == JWSAlgorithm.RS256)
        return Function { key }
    }

    @Bean
    fun codeExchange(clientKey: Function<ClientRegistration, JWK>): RestClientAuthorizationCodeTokenResponseClient =
        RestClientAuthorizationCodeTokenResponseClient().apply {
            val assertion = NimbusJwtClientAuthenticationParametersConverter<OAuth2AuthorizationCodeGrantRequest>(clientKey)
            addParametersConverter { requireNotNull(assertion.convert(it)) }
            setRestClient(
                RestClient
                    .builder()
                    .requestFactory(oidcRequestFactory())
                    .configureMessageConverters { it.addCustomConverter(OAuth2AccessTokenResponseHttpMessageConverter()) }
                    .defaultStatusHandler(OAuth2ErrorResponseErrorHandler())
                    .build(),
            )
        }
}

internal fun oidcRequestFactory(): JdkClientHttpRequestFactory {
    val client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build()
    return JdkClientHttpRequestFactory(client).apply { setReadTimeout(Duration.ofSeconds(5)) }
}
