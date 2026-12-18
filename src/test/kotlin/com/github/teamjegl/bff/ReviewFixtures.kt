package com.github.teamjegl.bff

import tools.jackson.databind.json.JsonMapper

internal object ReviewFixtures {
    private val mapper = JsonMapper.builder().build()

    fun review(
        content: String,
        id: String,
        author: String,
        text: String = "visible",
    ) = mapOf(
        "reviewId" to id,
        "contentId" to content,
        "author" to mapOf("type" to "USER", "id" to author),
        "body" to text,
        "visibility" to "FOLLOWERS",
        "version" to 1,
        "createdAt" to "2026-01-01T00:00:00.123456789Z",
        "updatedAt" to "2026-01-01T00:00:00.123456789Z",
    )

    fun json(value: Any): String = mapper.writeValueAsBytes(value).decodeToString()

    fun maximumPage(
        content: String,
        text: String,
    ): String {
        check(text.codePointCount(0, text.length) == 2000)
        val items =
            (100 downTo 1).map {
                val suffix = it.toString().padStart(12, '0')
                review(content, "01a22161-fe80-7000-8000-$suffix", "01a22161-fe80-7000-8001-$suffix", text)
            }
        val page = mapOf("number" to 0, "size" to 100, "totalElements" to 100, "totalPages" to 1)
        return json(mapOf("items" to items, "page" to page))
    }
}
