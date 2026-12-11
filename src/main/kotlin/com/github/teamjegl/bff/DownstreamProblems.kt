package com.github.teamjegl.bff

import tools.jackson.databind.node.ObjectNode

private val PROBLEM_TYPE = Regex("^urn:team-jegl:problem:[a-z0-9]+(-[a-z0-9]+)+$")
private val PROBLEM_CODE = Regex("^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$")
private val TRACE_ID = Regex("^[0-9a-f]{32}$")
private val PROBLEM_FIELDS = listOf("type", "title", "status", "instance", "code", "traceId", "detail", "errors")
private val ERROR_FIELDS = listOf("pointer", "code", "detail")

/**
 * Reduces a resource-server client-error Problem to the platform contract fields and replaces `instance` with the
 * browser path. Returns null when the body is not a contract Problem for [status]; callers then answer 503.
 */
internal fun contractProblem(
    source: ObjectNode,
    status: Int,
    instance: String,
): ObjectNode? {
    val valid =
        source.path("status").isIntegralNumber &&
            source.path("status").asInt() == status &&
            listOf("type", "title", "instance", "code", "traceId").all { source.path(it).isTextual } &&
            PROBLEM_TYPE.matches(source.path("type").asString()) &&
            PROBLEM_CODE.matches(source.path("code").asString()) &&
            TRACE_ID.matches(source.path("traceId").asString()) &&
            source.path("title").asString().isNotBlank()
    if (!valid) return null
    return source.retain(PROBLEM_FIELDS).apply {
        put("instance", instance)
        get("errors")?.filterIsInstance<ObjectNode>()?.forEach { it.retain(ERROR_FIELDS) }
    }
}
