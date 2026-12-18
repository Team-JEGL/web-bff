package com.github.teamjegl.bff

import com.nimbusds.jwt.SignedJWT
import org.springframework.beans.factory.annotation.Value
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.http.InvalidMediaTypeException
import org.springframework.http.MediaType
import org.springframework.http.ResponseEntity
import org.springframework.http.client.ClientHttpResponse
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient
import org.springframework.stereotype.Component
import org.springframework.web.client.RestClient
import org.springframework.web.client.RestClientException
import org.springframework.web.util.UriComponentsBuilder
import tools.jackson.core.JacksonException
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.node.ObjectNode
import java.net.URI
import java.text.ParseException

/** The session token lacks the audience or scope of the route; nothing was sent downstream. */
internal class DelegationMissing : RuntimeException()

/** What the browser asked for, reduced to the parts a [RelayRoute] allows through. */
internal data class RelayCall(
    val route: RelayRoute,
    val variables: Map<String, String>,
    val query: Map<String, List<String>>,
    val headers: Map<String, List<String>>,
    val body: ByteArray?,
    val instance: String,
)

/**
 * Calls social-service and content-service with the session's delegated user token. The token is sent only when its
 * `aud` names the route's resource server and its `scope` holds the route's scope. Success bodies must be JSON
 * objects; client errors must be contract Problems and are reduced to contract fields; anything else, including
 * server errors and responses that echo a session token, becomes 503 without downstream details.
 */
@Component
class RelayDownstream(
    @Value("\${bff.social-service-base-url:}") socialBaseUrl: String,
    @Value("\${bff.content-service-base-url:}") contentBaseUrl: String,
    policy: BffPolicy,
    private val mapper: ObjectMapper,
) {
    private val origins: Map<RelayService, URI> =
        mapOf(RelayService.SOCIAL to socialBaseUrl, RelayService.CONTENT to contentBaseUrl)
            .filterValues { it.isNotBlank() }
            .mapValues { (service, value) -> origin(service, value, policy) }

    private val client = RestClient.builder().requestFactory(oidcRequestFactory()).build()

    internal fun exchange(
        call: RelayCall,
        authorized: OAuth2AuthorizedClient,
    ): ResponseEntity<ByteArray> {
        val route = call.route
        val access = authorized.accessToken.tokenValue
        if (!delegated(access, route)) throw DelegationMissing()
        val origin = origins[route.service] ?: return unavailable()
        val request =
            client
                .method(route.method)
                .uri(target(origin, call))
                .accept(MediaType.APPLICATION_JSON, MediaType.APPLICATION_PROBLEM_JSON)
                .headers { headers ->
                    headers.setBearerAuth(access)
                    call.headers.forEach { (name, values) -> headers.addAll(name, values) }
                }
        if (call.body != null) request.contentType(requireNotNull(route.body)).body(call.body)
        val secrets = listOfNotNull(access, authorized.refreshToken?.tokenValue)
        return try {
            requireNotNull(request.exchange { _, response -> browserResponse(call, response, secrets) })
        } catch (_: RestClientException) {
            unavailable()
        } catch (_: JacksonException) {
            unavailable()
        } catch (_: InvalidMediaTypeException) {
            unavailable()
        }
    }

    private fun delegated(
        access: String,
        route: RelayRoute,
    ): Boolean {
        val claims =
            try {
                SignedJWT.parse(access).jwtClaimsSet
            } catch (_: ParseException) {
                return false
            }
        val scopes = (claims.getClaim("scope") as? String)?.split(' ').orEmpty()
        return route.service.audience in claims.audience.orEmpty() && route.scope in scopes
    }

    private fun target(
        origin: URI,
        call: RelayCall,
    ): URI {
        // Query values become template variables so that strict encoding applies and braces are never expanded.
        val variables = call.variables.toMutableMap()
        val builder = UriComponentsBuilder.fromUri(origin).path(call.route.path)
        call.query.forEach { (name, values) ->
            values.forEachIndexed { index, value ->
                val key = "query-$name-$index"
                variables[key] = value
                builder.queryParam(name, "{$key}")
            }
        }
        return builder.encode().buildAndExpand(variables).toUri()
    }

    private fun browserResponse(
        call: RelayCall,
        response: ClientHttpResponse,
        secrets: List<String>,
    ): ResponseEntity<ByteArray> {
        val status = response.statusCode
        return when {
            status == HttpStatus.UNAUTHORIZED -> ResponseEntity.status(status).build()
            status in call.route.success && status == HttpStatus.NO_CONTENT -> ResponseEntity.noContent().build()
            status in call.route.success -> success(call, response, secrets)
            status.is4xxClientError -> clientError(call, response, secrets)
            else -> unavailable()
        }
    }

    private fun success(
        call: RelayCall,
        response: ClientHttpResponse,
        secrets: List<String>,
    ): ResponseEntity<ByteArray> {
        val source = parseBody(response, MediaType.APPLICATION_JSON, call.route.maxSuccessBytes) ?: return unavailable()
        val json = mapper.writeValueAsString(source)
        val etag = response.headers.getFirst(HttpHeaders.ETAG)?.takeIf { ENTITY_TAG.matches(it) }
        val location =
            response.headers.getFirst(HttpHeaders.LOCATION)?.takeIf {
                call.route.service == RelayService.CONTENT &&
                    CONTENT_LOCATION.matches(it)
            }
        if (leaks(secrets, json, etag)) return unavailable()
        return ResponseEntity
            .status(response.statusCode)
            .contentType(MediaType.APPLICATION_JSON)
            .headers {
                if (etag != null) it.set(HttpHeaders.ETAG, etag)
                if (location != null) it.set(HttpHeaders.LOCATION, location)
            }.body(json.toByteArray())
    }

    private fun clientError(
        call: RelayCall,
        response: ClientHttpResponse,
        secrets: List<String>,
    ): ResponseEntity<ByteArray> {
        val status = response.statusCode
        val source = parseBody(response, MediaType.APPLICATION_PROBLEM_JSON) ?: return unavailable()
        val problem = contractProblem(source, status.value(), call.instance) ?: return unavailable()
        val json = mapper.writeValueAsString(problem)
        if (leaks(secrets, json)) return unavailable()
        return ResponseEntity
            .status(status)
            .contentType(MediaType.APPLICATION_PROBLEM_JSON)
            .body(json.toByteArray())
    }

    private fun parseBody(
        response: ClientHttpResponse,
        type: MediaType,
        limit: Int = DEFAULT_RESPONSE_BYTES,
    ): ObjectNode? {
        if (response.headers.contentType?.isCompatibleWith(type) != true) return null
        if (response.headers.contentLength > limit) return null
        val bytes = response.body.readNBytes(limit + 1)
        return if (bytes.size > limit) null else mapper.readTree(bytes) as? ObjectNode
    }

    private fun leaks(
        secrets: List<String>,
        vararg values: String?,
    ): Boolean = secrets.any { secret -> values.any { it?.contains(secret) == true } }

    private fun unavailable(): ResponseEntity<ByteArray> = ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).build()

    private companion object {
        val ENTITY_TAG = Regex("^(W/)?\"[\\x21\\x23-\\x7e]{1,128}\"$")
        val CONTENT_LOCATION = Regex("^/api/v1/contents/$UUID7_PATTERN$")

        fun origin(
            service: RelayService,
            value: String,
            policy: BffPolicy,
        ): URI {
            val uri = URI.create(value)
            require(uri.scheme in setOf("http", "https") && uri.host != null && uri.rawUserInfo == null) {
                "${service.audience} base URL must be an HTTP(S) origin"
            }
            require(uri.rawPath in setOf("", "/") && uri.rawQuery == null && uri.rawFragment == null) {
                "${service.audience} base URL must not have a path, query or fragment"
            }
            val missing = requiredScopes(service) - policy.scopes
            require(missing.isEmpty()) { "BFF_SCOPES must include $missing to reach ${service.audience}" }
            return URI.create("${uri.scheme}://${uri.rawAuthority}")
        }
    }
}

internal const val UUID7_PATTERN = "[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
