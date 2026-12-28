package com.github.teamjegl.bff

import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.http.client.ClientHttpResponse
import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode

// Problem and FieldError in the e1-v0.1.0 social-service and content-service OpenAPI
// (= platform-common problem-details.schema.json).
private val PROBLEM_TYPE = Regex("^urn:team-jegl:problem:[a-z0-9]+(-[a-z0-9]+)+$")
private val PROBLEM_CODE = Regex("^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$")
private val PROBLEM_INSTANCE = Regex("^/[^?#\\s]*$")
private val TRACE_ID = Regex("^[0-9a-f]{32}$")
private val ERROR_POINTER = Regex("^(#/(query|header)/[A-Za-z0-9_-]+|(/[^/]*)*)$")

// The contract lets a pointer hold any text. Field names and array indexes are enough to find the rejected input.
private val FORWARDED_POINTER = Regex("^(#/(query|header)/[A-Za-z0-9_-]{1,64}|(/[A-Za-z0-9_-]{1,64}){0,8})$")

private val ERROR_CODE = Regex("^[A-Z][A-Z0-9]*(_[A-Z0-9]+)*$")

/** Members the schema requires; none of them is meant to describe the cause. */
internal val REQUIRED_PROBLEM_FIELDS = listOf("type", "title", "status", "instance", "code", "traceId")
private val PROBLEM_FIELDS = REQUIRED_PROBLEM_FIELDS + listOf("detail", "errors")
private val ERROR_FIELDS = setOf("pointer", "code", "detail")
private const val MAX_TITLE = 200
private const val MAX_DETAIL = 2000
private const val MAX_ERROR_DETAIL = 500

/** How a route relays a Problem: browser path, token text that must not appear, read limit and 4xx members kept. */
internal class ProblemRelay(
    val instance: String,
    val secrets: List<String>,
    val limit: Int,
    val members: List<String> = PROBLEM_FIELDS,
)

/**
 * Reads a downstream 4xx or 5xx body for the browser, or returns null when the caller must answer 503 instead: the
 * body is not `application/problem+json`, exceeds the limit, fails [contractProblem] or holds a secret.
 * Free text never crosses: `title` becomes the fixed phrase of the status and every `detail` is dropped. An `errors`
 * item keeps `code` and a `pointer` made of plain field names. A 5xx keeps only [REQUIRED_PROBLEM_FIELDS].
 * Malformed JSON and read failures throw, and every caller maps those to 503 as well.
 */
internal fun downstreamProblem(
    response: ClientHttpResponse,
    mapper: ObjectMapper,
    relay: ProblemRelay,
): ByteArray? {
    val status = response.statusCode
    val members = if (status.is5xxServerError) REQUIRED_PROBLEM_FIELDS else relay.members
    val problem =
        downstreamObject(response, MediaType.APPLICATION_PROBLEM_JSON, mapper, relay.limit)
            ?.let { contractProblem(it, status.value(), relay.instance) }
            ?.retain(members)
    // Checked before free text is removed, so a service that echoes a token is always refused.
    if (problem == null || mapper.writeValueAsString(problem).let { json -> relay.secrets.any(json::contains) }) return null
    problem.put("title", HttpStatus.resolve(status.value())?.reasonPhrase ?: "Request failed")
    problem.remove("detail")
    (problem.get("errors") as? ArrayNode)?.let { errors ->
        errors.removeIf { !FORWARDED_POINTER.matches(it.path("pointer").asString()) }
        errors.forEach { (it as ObjectNode).remove("detail") }
        if (errors.isEmpty) problem.remove("errors")
    }
    return mapper.writeValueAsBytes(problem)
}

/** Reads a JSON object of the given media type, or null when the type, size or JSON kind does not match. */
internal fun downstreamObject(
    response: ClientHttpResponse,
    type: MediaType,
    mapper: ObjectMapper,
    limit: Int,
): ObjectNode? {
    if (response.headers.contentType?.equalsTypeAndSubtype(type) != true || response.headers.contentLength > limit) return null
    val bytes = response.body.readNBytes(limit + 1)
    return if (bytes.size > limit) null else mapper.readTree(bytes) as? ObjectNode
}

/**
 * Checks a resource-server error body against the contract Problem schema and keeps only contract members,
 * with `instance` replaced by the browser path. Extension members, which the schema leaves open, are dropped.
 * Returns null when any contract member has the wrong type or shape, or when an `errors` item is not exactly a
 * FieldError (`additionalProperties: false`); callers then answer 503 without the body.
 */
internal fun contractProblem(
    source: ObjectNode,
    status: Int,
    instance: String,
): ObjectNode? {
    val valid =
        source.path("status").let { it.isInt && it.asInt() == status } &&
            matches(source, "type", PROBLEM_TYPE) &&
            matches(source, "code", PROBLEM_CODE) &&
            matches(source, "traceId", TRACE_ID) &&
            matches(source, "instance", PROBLEM_INSTANCE) &&
            text(source.get("title"), MAX_TITLE)?.isNotBlank() == true &&
            (!source.has("detail") || text(source.get("detail"), MAX_DETAIL) != null) &&
            (!source.has("errors") || fieldErrors(source.get("errors")))
    if (!valid) return null
    return source.retain(PROBLEM_FIELDS).apply { put("instance", instance) }
}

private fun matches(
    source: ObjectNode,
    name: String,
    pattern: Regex,
): Boolean = text(source.get(name), Int.MAX_VALUE)?.let(pattern::matches) == true

// maxLength counts Unicode code points, as JSON Schema maxLength does, so a supplementary character counts once.
private fun text(
    node: JsonNode?,
    maxLength: Int,
): String? = node?.takeIf { it.isString }?.asString()?.takeIf { it.codePointCount(0, it.length) <= maxLength }

private fun fieldErrors(node: JsonNode?): Boolean =
    node is ArrayNode &&
        !node.isEmpty &&
        node.all { item ->
            item is ObjectNode &&
                item.propertyNames().all { it in ERROR_FIELDS } &&
                text(item.get("pointer"), Int.MAX_VALUE)?.let(ERROR_POINTER::matches) == true &&
                text(item.get("code"), Int.MAX_VALUE)?.let(ERROR_CODE::matches) == true &&
                (!item.has("detail") || text(item.get("detail"), MAX_ERROR_DETAIL) != null)
        }
