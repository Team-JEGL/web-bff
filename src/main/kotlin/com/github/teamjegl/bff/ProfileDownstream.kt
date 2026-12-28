package com.github.teamjegl.bff

import com.nimbusds.jwt.SignedJWT
import org.springframework.beans.factory.annotation.Value
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.http.InvalidMediaTypeException
import org.springframework.http.MediaType
import org.springframework.http.ResponseEntity
import org.springframework.http.client.ClientHttpResponse
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.stereotype.Component
import org.springframework.web.client.RestClient
import org.springframework.web.client.RestClientException
import tools.jackson.core.JacksonException
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.node.ObjectNode
import java.net.URI
import java.text.ParseException

@Component
class ProfileDownstream(
    @Value("\${bff.user-service-base-url}") baseUrl: URI,
    private val mapper: ObjectMapper,
) {
    init {
        require(baseUrl.scheme in setOf("http", "https") && baseUrl.host != null && baseUrl.rawUserInfo == null)
        require(baseUrl.rawPath in setOf("", "/") && baseUrl.rawQuery == null && baseUrl.rawFragment == null)
    }

    private val profile = baseUrl.resolve("/api/v1/profiles/me")
    private val client = RestClient.builder().requestFactory(oidcRequestFactory()).build()

    internal fun image(
        userId: String,
        requester: String,
        authorized: OAuth2AuthorizedClient,
    ): ResponseEntity<ByteArray> {
        val access = authorized.accessToken.tokenValue
        // Login and rotation validate the JWT. Recheck delegation for each send, including a 401 retry.
        val claims =
            try {
                SignedJWT.parse(access).jwtClaimsSet
            } catch (_: ParseException) {
                throw DelegationMissing()
            }
        val scopes = (claims.getClaim("scope") as? String)?.split(' ').orEmpty()
        if (claims.subject != requester || "user-service" !in claims.audience.orEmpty() || "user.profile:read" !in scopes) {
            throw DelegationMissing()
        }
        val path = PROFILE_IMAGE_PATH.replace("{userId}", userId)
        val secrets = listOfNotNull(access, authorized.refreshToken?.tokenValue)
        val request =
            client
                .get()
                .uri(profile.resolve(path))
                .headers {
                    it.accept = imageTypes + MediaType.APPLICATION_PROBLEM_JSON
                    it.setBearerAuth(access)
                }
        return try {
            requireNotNull(request.exchange { _, response -> profileImageResponse(response, path, mapper, secrets) })
        } catch (_: RestClientException) {
            unavailable()
        }
    }

    fun exchange(
        method: HttpMethod,
        ifMatch: List<String>,
        patch: ByteArray?,
        authorized: OAuth2AuthorizedClient,
    ): ResponseEntity<ByteArray> {
        val access = authorized.accessToken.tokenValue
        val request =
            client
                .method(method)
                .uri(profile)
                .accept(MediaType.APPLICATION_JSON, MediaType.APPLICATION_PROBLEM_JSON)
                .headers {
                    it.setBearerAuth(access)
                    if (ifMatch.isNotEmpty()) it.addAll(HttpHeaders.IF_MATCH, ifMatch)
                }
        if (patch != null) request.contentType(MediaType.parseMediaType(MERGE_PATCH)).body(patch)
        val secrets = listOfNotNull(access, authorized.refreshToken?.tokenValue)
        return try {
            requireNotNull(request.exchange { _, response -> browserResponse(response, secrets, method == HttpMethod.GET) })
        } catch (_: RestClientException) {
            unavailable()
        } catch (_: JacksonException) {
            unavailable()
        } catch (_: InvalidMediaTypeException) {
            unavailable()
        }
    }

    private fun browserResponse(
        response: ClientHttpResponse,
        secrets: List<String>,
        requireEtag: Boolean,
    ): ResponseEntity<ByteArray> {
        val status = response.statusCode
        return when {
            status == HttpStatus.UNAUTHORIZED -> ResponseEntity.status(status).build()
            status == HttpStatus.OK -> success(response, secrets, requireEtag)
            status.isError -> problem(response, secrets)
            else -> unavailable()
        }
    }

    private fun success(
        response: ClientHttpResponse,
        secrets: List<String>,
        requireEtag: Boolean,
    ): ResponseEntity<ByteArray> {
        val source = downstreamObject(response, MediaType.APPLICATION_JSON, mapper, MAX_RESPONSE_BYTES)
        val etag = response.headers.getFirst(HttpHeaders.ETAG)
        if (source == null || (requireEtag && etag.isNullOrBlank())) return unavailable()
        val json = mapper.writeValueAsString(profileFields(source))
        if (secrets.any { secret -> json.contains(secret) || etag?.contains(secret) == true }) return unavailable()

        return ResponseEntity
            .ok()
            .contentType(MediaType.APPLICATION_JSON)
            .headers { if (etag != null) it.set(HttpHeaders.ETAG, etag) }
            .body(json.toByteArray())
    }

    private fun problem(
        response: ClientHttpResponse,
        secrets: List<String>,
    ): ResponseEntity<ByteArray> {
        val body = downstreamProblem(response, mapper, ProblemRelay(PROFILE_PATH, secrets, MAX_RESPONSE_BYTES)) ?: return unavailable()
        return ResponseEntity
            .status(response.statusCode)
            .contentType(MediaType.APPLICATION_PROBLEM_JSON)
            .body(body)
    }

    private fun profileFields(source: ObjectNode): ObjectNode =
        source.retain(PROFILE_FIELDS).apply {
            (get("preferences") as? ObjectNode)?.retain(listOf("locale", "timeZone", "appearanceMode"))?.apply {
                // PATCH may already be stored, so omit a bad display value instead of failing or inventing SYSTEM.
                if (get("appearanceMode")?.takeIf { it.isString }?.asString() !in APPEARANCE_MODES) remove("appearanceMode")
            }
            (get("growth") as? ObjectNode)?.retain(listOf("level", "totalExperience"))
        }

    private fun unavailable(): ResponseEntity<ByteArray> = ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).build()

    private companion object {
        const val MAX_RESPONSE_BYTES = 64 * 1024
        val APPEARANCE_MODES = setOf("LIGHT", "DARK", "SYSTEM")
        val PROFILE_FIELDS =
            listOf(
                "userId",
                "nickname",
                "bio",
                "imageUrl",
                "preferences",
                "representativeBadgeId",
                "growth",
                "badgeCount",
                "challengeCompletionCount",
                "createdAt",
                "updatedAt",
            )
    }
}
