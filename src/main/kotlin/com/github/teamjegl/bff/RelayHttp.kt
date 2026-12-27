package com.github.teamjegl.bff

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.http.HttpStatus
import org.springframework.http.InvalidMediaTypeException
import org.springframework.http.MediaType
import org.springframework.http.ResponseEntity
import org.springframework.security.core.annotation.CurrentSecurityContext
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController

/**
 * Cookie-session routes to delegated resource servers ([RELAY_ROUTES]). Session, origin and CSRF checks run in
 * the session security chain before this handler; methods outside the route table are denied there.
 */
@RestController
class RelayHttp(
    private val relay: SessionTokenRelay,
    private val downstream: RelayDownstream,
    private val problems: ProblemResponses,
) {
    @RequestMapping(
        OPENINGS,
        OPENING,
        MY_SPACES,
        SPACE,
        SPACE_STATUS,
        SPACE_POLICY,
        SPACE_ROLES,
        SPACE_MEMBERS,
        SPACE_MEMBER,
        JOIN_REQUESTS,
        JOIN_REQUEST,
        JOIN_APPROVAL,
        INVITATIONS,
        INVITATION,
        MY_INVITATIONS,
        MY_INVITATION,
        ACCEPT_INVITATION,
        FOLLOWING,
        FOLLOWING_USER,
        FOLLOWERS,
        FOLLOWER_USER,
        FOLLOW_REQUESTS,
        FOLLOW_REQUEST_USER,
        FOLLOW_REQUEST_APPROVAL,
        RELATIONSHIP_USER,
        BLOCKS,
        BLOCK_USER,
        CONTENT_LIKE,
        CONTENT_REVIEWS,
        CONTENT_REVIEW,
        CONTENTS,
        CONTENT_ID,
        CONTENT_CHILDREN,
        CATEGORIES,
        TAGS,
    )
    fun relay(
        @CurrentSecurityContext(expression = "authentication") authentication: OAuth2AuthenticationToken,
        request: HttpServletRequest,
        response: HttpServletResponse,
    ): ResponseEntity<ByteArray>? =
        try {
            val call = call(request)
            relay.relay(authentication, request, response) { downstream.exchange(call, it) }
        } catch (rejected: RelayRejected) {
            problems.write(request, response, rejected.status, rejected.code)
            null
        } catch (_: DelegationMissing) {
            problems.write(request, response, HttpStatus.FORBIDDEN, "BFF_FORBIDDEN")
            null
        }

    private fun call(request: HttpServletRequest): RelayCall {
        val (route, variables) = relayRoute(request) ?: throw RelayRejected(HttpStatus.FORBIDDEN, "BFF_FORBIDDEN")
        val headers = route.requestHeaders.associateWith { request.getHeaders(it).toList() }.filterValues { it.isNotEmpty() }
        if (variables.values.any { !UUID7.matches(it) } || headers[IDEMPOTENCY_KEY].orEmpty().size > 1) {
            throw RelayRejected(HttpStatus.BAD_REQUEST, "VALIDATION_FAILED")
        }
        val body = route.body?.let { body(request, it) }
        val query = route.query.associateWith { request.getParameterValues(it)?.toList().orEmpty() }.filterValues { it.isNotEmpty() }
        return RelayCall(route, variables, query, headers, body, request.requestURI)
    }

    private fun body(
        request: HttpServletRequest,
        type: MediaType,
    ): ByteArray {
        if (!acceptsBody(request, type)) throw RelayRejected(HttpStatus.UNSUPPORTED_MEDIA_TYPE, "UNSUPPORTED_MEDIA_TYPE")
        val bytes = request.inputStream.readNBytes(MAX_BODY_BYTES + 1)
        if (bytes.isEmpty() || bytes.size > MAX_BODY_BYTES) throw RelayRejected(HttpStatus.BAD_REQUEST, "VALIDATION_FAILED")
        return bytes
    }

    private class RelayRejected(
        val status: HttpStatus,
        val code: String,
    ) : RuntimeException()

    private fun acceptsBody(
        request: HttpServletRequest,
        type: MediaType,
    ): Boolean {
        val sent =
            try {
                request.contentType?.let(MediaType::parseMediaType)
            } catch (_: InvalidMediaTypeException) {
                null
            }
        return sent != null && sent.equalsTypeAndSubtype(type)
    }

    private companion object {
        const val MAX_BODY_BYTES = 64 * 1024
        val UUID7 = Regex("^$UUID7_PATTERN$")
    }
}
