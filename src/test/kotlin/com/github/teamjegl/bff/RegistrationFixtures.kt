package com.github.teamjegl.bff

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jwt.JWTClaimsSet
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.time.Instant
import java.util.Date

@Volatile internal var deletedSid: String? = null

internal fun installAccountHandlers(server: HttpServer) {
    server.createContext("/api/v1/accounts", ::accounts)
    server.createContext(VERIFICATIONS, ::accounts)
    server.createContext("/api/v1/sessions/") { exchange ->
        val sid = exchange.requestURI.path.substringAfterLast('/')
        val bearer = exchange.requestHeaders.getFirst("Authorization").removePrefix("Bearer ")
        val valid = exchange.requestMethod == "DELETE" && accessTokenSid(bearer) == sid && sid != ACCOUNT_KEY
        if (valid) deletedSid = sid
        exchange.sendResponseHeaders(if (valid) 204 else 403, -1)
        exchange.close()
    }
}

private fun accounts(exchange: HttpExchange) {
    accountCalls++
    val headers = exchange.requestHeaders
    val body = exchange.requestBody.bufferedReader().use { it.readText() }
    val valid =
        headers.getFirst("Authorization") == "Bearer $serviceBearer" &&
            headers.getFirst("Cookie") == null && headers.getFirst("X-CSRF-Token") == null
    when {
        !valid -> {
            exchange.issuerJson("{}", 403)
        }

        exchange.requestURI.path == VERIFICATIONS && PROOF in body -> {
            exchange.sendResponseHeaders(204, -1)
            exchange.close()
        }

        exchange.requestURI.path == VERIFICATIONS -> {
            exchange.issuerJson("""{"code":"AUTH_VERIFICATION_TOKEN_INVALID","detail":"$PROOF"}""", 400)
        }

        headers.getFirst("Idempotency-Key") == ACCOUNT_KEY && "locale" !in body && "test-private-value" in body -> {
            exchange.issuerJson("""{"status":"VERIFICATION_PENDING","secret":"$serviceBearer"}""", 202)
        }

        else -> {
            exchange.issuerJson("{}", 400)
        }
    }
}

internal fun HttpExchange.issuerJson(
    body: String,
    status: Int = 200,
    mediaType: String = "application/json",
) {
    val bytes = body.toByteArray()
    responseHeaders.set("Content-Type", mediaType)
    sendResponseHeaders(status, bytes.size.toLong())
    responseBody.use { it.write(bytes) }
}

internal const val SESSION_TEST_SUBJECT = "01a22161-fe80-7000-8000-00000000a001"

internal fun signTestToken(
    issuer: String,
    audience: Any,
    key: RSAKey,
    type: JOSEObjectType?,
    claims: JWTClaimsSet.Builder.() -> Unit,
): String {
    val now = Instant.now()
    val payload =
        JWTClaimsSet
            .Builder()
            .issuer(issuer)
            .subject(SESSION_TEST_SUBJECT)
            .issueTime(Date.from(now))
            .expirationTime(Date.from(now.plusSeconds(900)))
            .apply(claims)
            .build()
    val signed =
        JWSObject(
            JWSHeader
                .Builder(JWSAlgorithm.RS256)
                .keyID(key.keyID)
                .type(type)
                .build(),
            Payload(payload.toJSONObject() + ("aud" to audience)),
        )
    signed.sign(RSASSASigner(key))
    return signed.serialize()
}
