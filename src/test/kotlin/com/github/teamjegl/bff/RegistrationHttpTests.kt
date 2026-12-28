package com.github.teamjegl.bff

import jakarta.servlet.http.Cookie
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.springframework.boot.test.system.CapturedOutput
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status

internal const val ACCOUNT_KEY = "01a22161-fe80-7000-8000-00000000a099"
internal const val PROOF = "test-verification-proof"
internal const val SIGNUP = """{"email":"test@example.invalid","password":"test-private-value","locale":"ko-KR"}"""

@Volatile internal var serviceBearer = ""

@Volatile internal var accountCalls = 0

@Volatile internal var serviceScope = REGISTER_SCOPE

interface RegistrationHttpTests {
    val mvc: MockMvc

    fun cookie(header: String?): Cookie = Cookie("__Host-session", requireNotNull(header).substringAfter('=').substringBefore(';'))

    fun profileCsrf(signedIn: Cookie): String {
        val session =
            mvc
                .perform(get("/api/v1/session").cookie(signedIn))
                .andReturn()
                .response.contentAsString
        return Regex("""csrfToken"\s*:\s*"([^"]+)"""").find(session)!!.groupValues[1]
    }

    fun accountLogin(sid: String? = null): Cookie

    private fun anonymousCookie() =
        cookie(
            mvc
                .perform(get("/api/v1/session"))
                .andReturn()
                .response
                .getHeader("Set-Cookie"),
        )

    private fun accountPost(
        session: Cookie,
        path: String,
        body: String,
    ) = post(path)
        .cookie(session)
        .header("Origin", "https://platform.invalid")
        .header("X-CSRF-Token", profileCsrf(session))
        .contentType("application/json")
        .content(body)

    @Test
    fun `registration uses service credentials and replays only the safe response`(output: CapturedOutput) {
        val session = anonymousCookie()
        val before = accountCalls
        repeat(2) {
            val result =
                mvc
                    .perform(accountPost(session, REGISTRATIONS, SIGNUP).header("Idempotency-Key", ACCOUNT_KEY))
                    .andExpect(status().isAccepted)
                    .andReturn()
                    .response
            assertThat(result.contentAsString).isEqualTo("""{"status":"VERIFICATION_PENDING"}""")
        }
        assertThat(accountCalls).isEqualTo(before + 1)
        mvc.perform(accountPost(session, VERIFICATIONS, """{"token":"$PROOF"}""")).andExpect(status().isNoContent)
        val bad =
            mvc
                .perform(accountPost(session, VERIFICATIONS, """{"token":"wrong-proof-value"}"""))
                .andExpect(status().isBadRequest)
                .andExpect(jsonPath("$.code").value("AUTH_VERIFICATION_TOKEN_INVALID"))
        assertThat(bad.andReturn().response.contentAsString).doesNotContain(PROOF, serviceBearer)
        assertThat(output.all).doesNotContain(PROOF, serviceBearer, "test-private-value")
    }

    @Test
    fun `registration denies invalid csrf origin session key payload and excess scope`() {
        val session = anonymousCookie()
        val before = accountCalls
        mvc.perform(post(VERIFICATIONS).cookie(session).header("Origin", "https://platform.invalid")).andExpect(status().isForbidden)
        mvc
            .perform(
                post(VERIFICATIONS)
                    .cookie(session)
                    .header("Origin", "https://evil.invalid")
                    .header("X-CSRF-Token", profileCsrf(session)),
            ).andExpect(status().isForbidden)
        mvc.perform(accountPost(session, REGISTRATIONS, SIGNUP)).andExpect(status().isBadRequest)
        for (body in listOf("", "{}", "bad", "a".repeat(4096 + 1), """{"token":"$PROOF","roles":[]}""")) {
            mvc.perform(accountPost(session, VERIFICATIONS, body)).andExpect(status().isBadRequest)
        }
        val signed = accountLogin()
        mvc.perform(accountPost(signed, VERIFICATIONS, """{"token":"$PROOF"}""")).andExpect(status().isForbidden)
        try {
            serviceScope = "$REGISTER_SCOPE auth.session:manage"
            mvc.perform(accountPost(session, VERIFICATIONS, """{"token":"$PROOF"}""")).andExpect(status().isServiceUnavailable)
        } finally {
            serviceScope = REGISTER_SCOPE
        }
        assertThat(accountCalls).isEqualTo(before)
    }

    @Test
    fun `anonymous session has separate registration and verification limits`() {
        val session = anonymousCookie()
        repeat(10) {
            mvc
                .perform(accountPost(session, REGISTRATIONS, SIGNUP).header("Idempotency-Key", ACCOUNT_KEY))
                .andExpect(status().isAccepted)
        }
        mvc
            .perform(accountPost(session, REGISTRATIONS, SIGNUP).header("Idempotency-Key", ACCOUNT_KEY))
            .andExpect(status().isTooManyRequests)
        repeat(10) {
            mvc.perform(accountPost(session, VERIFICATIONS, """{"token":"$PROOF"}""")).andExpect(status().isNoContent)
        }
        mvc.perform(accountPost(session, VERIFICATIONS, """{"token":"$PROOF"}""")).andExpect(status().isTooManyRequests)
    }

    @Test
    fun `issuer rejection does not leave a local login or claim successful logout`() {
        val signed = accountLogin(sid = ACCOUNT_KEY)
        mvc
            .perform(accountPost(signed, "/api/v1/auth/logout", ""))
            .andExpect(status().isServiceUnavailable)
            .andExpect(jsonPath("$.code").value("BFF_LOGOUT_INCOMPLETE"))
        mvc.perform(get("/api/v1/session").cookie(signed)).andExpect(jsonPath("$.authenticated").value(false))
    }
}
