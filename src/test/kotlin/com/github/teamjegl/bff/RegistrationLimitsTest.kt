package com.github.teamjegl.bff

import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import org.mockito.Mockito.mock
import org.springframework.boot.context.properties.EnableConfigurationProperties
import org.springframework.boot.test.context.ConfigDataApplicationContextInitializer
import org.springframework.boot.test.context.runner.ApplicationContextRunner
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.context.annotation.Import
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.security.oauth2.client.registration.ClientRegistration
import java.time.Duration
import java.util.function.Function

class RegistrationLimitsTest {
    private val runner =
        ApplicationContextRunner()
            .withInitializer(ConfigDataApplicationContextInitializer())
            .withUserConfiguration(Limits::class.java)

    @Test
    fun `defaults start and match the README`() {
        runner.run {
            assertThat(it).hasNotFailed()
            assertThat(it.getBean(RegistrationLimitPolicy::class.java)).isEqualTo(
                RegistrationLimitPolicy(
                    session = RequestLimit(10, Duration.ofMinutes(1)),
                    email = RequestLimit(5, Duration.ofHours(1)),
                    source = RequestLimit(30, Duration.ofHours(1)),
                    total = RequestLimit(300, Duration.ofHours(1)),
                    verificationSource = RequestLimit(60, Duration.ofMinutes(10)),
                    trustedProxies = emptyList(),
                ),
            )
        }
    }

    @Test
    fun `a window without a unit is seconds`() {
        runner.withPropertyValues("BFF_REGISTRATION_EMAIL_WINDOW=3600").run {
            assertThat(it.getBean(RegistrationLimitPolicy::class.java).email.window).isEqualTo(Duration.ofHours(1))
        }
    }

    @ParameterizedTest
    @ValueSource(
        strings = [
            "BFF_REGISTRATION_SESSION_LIMIT=0",
            "BFF_REGISTRATION_EMAIL_LIMIT=-1",
            "BFF_REGISTRATION_EMAIL_LIMIT=",
            "BFF_REGISTRATION_SOURCE_LIMIT=many",
            "BFF_REGISTRATION_TOTAL_LIMIT=1000001",
            "BFF_REGISTRATION_TOTAL_WINDOW=0s",
            "BFF_REGISTRATION_EMAIL_WINDOW=",
            "BFF_VERIFICATION_SOURCE_WINDOW=25h",
            "BFF_TRUSTED_PROXIES=proxy.invalid",
            "BFF_TRUSTED_PROXIES=0.0.0.0/0",
            "BFF_TRUSTED_PROXIES=::/0",
            "BFF_TRUSTED_PROXIES=10.0.0.0/33",
            "BFF_TRUSTED_PROXIES=10.0.0.1/8",
            "BFF_TRUSTED_PROXIES=10.0.0.0/",
            "BFF_TRUSTED_PROXIES=10.1",
            "BFF_TRUSTED_PROXIES=10.0.0.1,,10.0.0.2",
            "server.forward-headers-strategy=framework",
            "server.forward-headers-strategy=native",
            "server.tomcat.remoteip.remote-ip-header=X-Forwarded-For",
        ],
    )
    fun `invalid settings stop startup`(setting: String) {
        runner.withPropertyValues(setting).run { assertThat(it).hasFailed() }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties(RegistrationLimitPolicy::class)
    @Import(RegistrationLimits::class)
    class Limits {
        @Bean
        fun redis(): StringRedisTemplate = mock(StringRedisTemplate::class.java)

        @Bean
        fun registration(): ClientRegistration = mock(ClientRegistration::class.java)

        @Bean
        fun clientKey(): Function<ClientRegistration, JWK> = Function { key }
    }

    private companion object {
        val key: JWK = RSAKeyGenerator(2048).keyID("test").generate()
    }
}
