package com.github.teamjegl.bff

import tools.jackson.databind.JsonNode
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode

// Problem and FieldError in the e1-v0.1.0 social-service and content-service OpenAPI
// (= platform-common problem-details.schema.json).
private val PROBLEM_TYPE = Regex("^urn:team-jegl:problem:[a-z0-9]+(-[a-z0-9]+)+$")
private val PROBLEM_CODE = Regex("^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$")
private val PROBLEM_INSTANCE = Regex("^/[^?#\\s]*$")
private val TRACE_ID = Regex("^[0-9a-f]{32}$")
private val ERROR_POINTER = Regex("^(#/(query|header)/[A-Za-z0-9_-]+|(/[^/]*)*)$")
private val ERROR_CODE = Regex("^[A-Z][A-Z0-9]*(_[A-Z0-9]+)*$")
private val PROBLEM_FIELDS = listOf("type", "title", "status", "instance", "code", "traceId", "detail", "errors")
private val ERROR_FIELDS = setOf("pointer", "code", "detail")
private const val MAX_TITLE = 200
private const val MAX_DETAIL = 2000
private const val MAX_ERROR_DETAIL = 500

/**
 * Checks a resource-server client-error body against the contract Problem schema and keeps only contract members,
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
