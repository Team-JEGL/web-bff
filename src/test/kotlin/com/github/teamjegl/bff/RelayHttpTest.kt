package com.github.teamjegl.bff

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import jakarta.servlet.Filter
import jakarta.servlet.http.Cookie
import jakarta.servlet.http.HttpServletResponse
import org.assertj.core.api.Assertions.assertThat
import org.hamcrest.Matchers.containsString
import org.hamcrest.Matchers.matchesPattern
import org.hamcrest.Matchers.not
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.system.CapturedOutput
import org.springframework.boot.test.system.OutputCaptureExtension
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.http.HttpMethod
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity
import org.springframework.security.web.util.OnCommittedResponseWrapper
import org.springframework.session.web.http.SessionRepositoryFilter
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.ResultActions
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.content
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.header
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import org.springframework.test.web.servlet.setup.DefaultMockMvcBuilder
import org.springframework.test.web.servlet.setup.MockMvcBuilders.webAppContextSetup
import org.springframework.web.context.WebApplicationContext
import org.testcontainers.containers.GenericContainer
import org.testcontainers.junit.jupiter.Container
import org.testcontainers.junit.jupiter.Testcontainers
import org.testcontainers.utility.DockerImageName
import java.net.InetSocketAddress
import java.net.URI
import java.net.URLDecoder
import java.nio.file.Files
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Collections
import java.util.Date
import java.util.UUID
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Session-cookie routes to social-service and content-service. The issuer, social-service and content-service are
 * local stubs; each stub records the requests it received so a test can prove what was (or was not) sent downstream.
 */
@SpringBootTest(properties = ["bff.content-page.max-concurrent=1"])
@AutoConfigureMockMvc
@Testcontainers
class RelayHttpTest(
    @param:Autowired private val mvc: MockMvc,
    @param:Autowired private val redisTemplate: StringRedisTemplate,
) {
    @BeforeEach
    fun reset() {
        received.clear()
        stub = null
        issuerSubject = SUBJECT
        viewerStub = null
        accessScope = ALL_SCOPES
        accessAudience = listOf("user-service", "social-service", "content-service", "community-service")
        rejectedCalls = 0
        accessExpiresIn = 900
        downstreamDelay = 0
        refreshDelay = 0
        refreshCalls.set(0)
        onDownstream = null
        onRefresh = null
    }

    @Nested
    inner class Community {
        @Test
        fun `community operations relay only contract inputs to the community origin`() {
            val session = login()
            val routes = RELAY_ROUTES.filter { it.service == RelayService.COMMUNITY }
            assertThat(routes).hasSize(23)
            for (route in routes) {
                received.clear()
                val scope = if (route.method == HttpMethod.GET) "community.space:read" else "community.space:write"
                assertThat(route.scope).describedAs(route.operationId).isEqualTo(scope)
                val path = route.path.replace(Regex("[{][a-zA-Z]+[}]"), OTHER)
                val call = session.request(route.method, path).header("Authorization", "Bearer browser")
                call.header("If-Match", "tag").header("Idempotency-Key", "key")
                for (key in listOf("cursor", "limit", "status", "type", "admin")) call.param(key, "x")
                route.body?.let { call.contentType(it).content("{}") }
                for (success in route.success) {
                    stub = if (success.value() == 204) null else Stub(success.value(), "application/json", "{}")
                    mvc.perform(call).andExpect(status().`is`(success.value()))
                    val sent = received.removeAt(0)
                    assertThat(sent.service).isEqualTo("community")
                    assertThat(sent.path).isEqualTo(path)
                    assertThat(sent.method).isEqualTo(route.method.name())
                    assertThat(sent.token).startsWith("ey")
                    assertThat(sent.forbiddenHeaders).isEmpty()
                    assertThat(sent.query?.split('&').orEmpty()).containsExactlyInAnyOrderElementsOf(route.query.map { "$it=x" })
                    assertThat(sent.ifMatch).isEqualTo("tag".takeIf { "If-Match" in route.requestHeaders })
                    assertThat(sent.idempotencyKey).isEqualTo("key".takeIf { IDEMPOTENCY_KEY in route.requestHeaders })
                    assertThat(sent.body).isEqualTo(if (route.body == null) "" else "{}")
                }
            }
        }

        @Test
        fun `only the relative opening Location passes with a write-only community grant`() {
            val path = "/api/v1/space-openings"
            accessScope = "openid user.profile:read community.space:write"
            val session = login()
            val call = session.request(HttpMethod.POST, path).contentType("application/json").content("{}")
            stub = Stub(201, "application/json", "{}", location = "$path/$OTHER")
            mvc.perform(call).andExpect(status().isCreated).andExpect(header().string("Location", "$path/$OTHER"))
            stub = Stub(201, "application/json", "{}", location = "https://internal.invalid$path/$OTHER")
            mvc.perform(call).andExpect(status().isCreated).andExpect(header().doesNotExist("Location"))
            mvc
                .perform(session.request(HttpMethod.GET, "/api/v1/me/spaces"))
                .expectProblem(403, "BFF_FORBIDDEN", "/api/v1/me/spaces")
        }

        @Test
        fun `community requires session and CSRF and masks malformed errors`() {
            mvc.perform(get(MY_SPACES)).expectProblem(401, "BFF_SESSION_REQUIRED", MY_SPACES)
            val session = login()
            val path = "/api/v1/spaces/$OTHER/join-requests"
            mvc
                .perform(request(HttpMethod.POST, path).cookie(session.cookie).header("Origin", ORIGIN))
                .expectProblem(403, "BFF_CSRF_INVALID", path)
            assertThat(received).isEmpty()
            stub = Stub(502, "text/html", "internal")
            mvc.perform(session.request(HttpMethod.GET, MY_SPACES)).expectProblem(503, "DEPENDENCY_UNAVAILABLE", MY_SPACES)
        }
    }

    @Test
    fun `social routes forward the session token with only contract query parameters`() {
        val session = login()
        val routes =
            listOf(
                Triple(HttpMethod.GET, "/api/v1/me/following", "state=ACTIVE&cursor=c1&limit=5"),
                Triple(HttpMethod.PUT, "/api/v1/me/following/$OTHER", null),
                Triple(HttpMethod.DELETE, "/api/v1/me/following/$OTHER", null),
                Triple(HttpMethod.GET, "/api/v1/me/followers", "cursor=c1&limit=5"),
                Triple(HttpMethod.DELETE, "/api/v1/me/followers/$OTHER", null),
                Triple(HttpMethod.GET, "/api/v1/me/follow-requests", "cursor=c1&limit=5"),
                Triple(HttpMethod.POST, "/api/v1/me/follow-requests/$OTHER/approval", null),
                Triple(HttpMethod.DELETE, "/api/v1/me/follow-requests/$OTHER", null),
                Triple(HttpMethod.GET, "/api/v1/me/relationships/$OTHER", null),
                Triple(HttpMethod.GET, "/api/v1/me/blocks", "cursor=c1&limit=5"),
                Triple(HttpMethod.PUT, "/api/v1/me/blocks/$OTHER", null),
                Triple(HttpMethod.DELETE, "/api/v1/me/blocks/$OTHER", null),
            )
        for ((method, path, query) in routes) {
            received.clear()
            val call = session.request(method, path).param("userId", "ignored").header("Authorization", "Bearer browser")
            query?.split('&')?.forEach {
                val (name, value) = it.split('=')
                call.param(name, value)
            }
            val result = mvc.perform(call)
            if (method == HttpMethod.DELETE) {
                result.andExpect(status().isNoContent).andExpect(content().string(""))
            } else {
                result
                    .andExpect(status().isOk)
                    .andExpect(jsonPath("$.service").value("social"))
                    .andExpect(jsonPath("$.accessToken").doesNotExist())
            }
            result
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(header().doesNotExist("Set-Cookie"))
                .andExpect(header().doesNotExist("X-Internal"))
            val sent = received.single()
            assertThat(sent.service).isEqualTo("social")
            assertThat(sent.method).isEqualTo(method.name())
            assertThat(sent.path).isEqualTo(path)
            assertThat(sent.query?.split('&').orEmpty()).containsExactlyInAnyOrderElementsOf(query?.split('&').orEmpty())
            assertThat(sent.audience).contains("social-service")
            assertThat(sent.forbiddenHeaders).isEmpty()
            assertThat(sent.token).isNotEqualTo("browser").startsWith("ey")
        }
    }

    @org.junit.jupiter.api.Nested
    inner class PreferenceReads {
        private val reviews = "/api/v1/contents/$CONTENT/reviews"

        @Test
        fun `review page byte boundary applies to fixed length and chunked responses`() {
            val session = login()
            val page = """{"items":[],"page":{"number":0,"size":100,"totalElements":0,"totalPages":0}}"""
            for (chunked in listOf(false, true)) {
                for (size in listOf(REVIEW_PAGE_BYTES - 1, REVIEW_PAGE_BYTES, REVIEW_PAGE_BYTES + 1)) {
                    stub = Stub(200, "application/json", page.padEnd(size), chunked)
                    val result = mvc.perform(session.request(HttpMethod.GET, reviews))
                    if (size > REVIEW_PAGE_BYTES) {
                        result.expectProblem(503, "DEPENDENCY_UNAVAILABLE", reviews)
                    } else {
                        result.andExpect(status().isOk).andExpect(content().string(page))
                    }
                }
            }
        }

        @Test
        fun `ordinary successes and review problems retain the original byte boundary`() {
            val session = login()
            val problem =
                """{"type":"urn:team-jegl:problem:validation-failed","title":"Bad Request","status":400,""" +
                    """"code":"VALIDATION_FAILED","traceId":"0123456789abcdef0123456789abcdef","instance":"/internal"}"""
            val base = "/api/v1/contents/$CONTENT"
            val limit = 256 * 1024
            val categories = """{"items":[],"page":{"number":0,"size":20,"totalElements":0,"totalPages":0}}"""
            val like = """{"contentId":"$CONTENT","liked":false,"likeCount":0}"""
            val detail = ReviewFixtures.json(ReviewFixtures.review(CONTENT, OTHER, SUBJECT))
            val cases =
                listOf(
                    "/api/v1/categories" to Stub(200, "application/json", categories),
                    "$base/like" to Stub(200, "application/json", like),
                    "$reviews/$OTHER" to Stub(200, "application/json", detail),
                    reviews to Stub(400, "application/problem+json", problem),
                )
            for ((path, response) in cases) {
                for (chunked in listOf(false, true)) {
                    stub = response.copy(body = response.body.padEnd(limit), chunked = chunked)
                    mvc.perform(session.request(HttpMethod.GET, path)).andExpect(status().`is`(response.status))
                    stub = response.copy(body = response.body.padEnd(limit + 1), chunked = chunked)
                    mvc.perform(session.request(HttpMethod.GET, path)).expectProblem(503, "DEPENDENCY_UNAVAILABLE", path)
                }
            }
        }

        @Test
        fun `two sessions see only their own delegated review page and totals`() {
            val first = login()
            issuerSubject = OTHER
            val second = login()
            val review = ReviewFixtures.json(ReviewFixtures.review(CONTENT, OTHER, SUBJECT))
            val visible = """{"items":[$review],"page":{"number":0,"size":20,"totalElements":1,"totalPages":1}}"""
            val hidden = """{"items":[],"page":{"number":0,"size":20,"totalElements":0,"totalPages":0}}"""
            viewerStub = { subject ->
                Stub(200, "application/json", if (subject == SUBJECT) visible else hidden)
            }
            for ((session, page) in listOf(first to visible, second to hidden, first to visible)) {
                mvc
                    .perform(session.request(HttpMethod.GET, reviews).param("viewer", SUBJECT))
                    .andExpect(status().isOk)
                    .andExpect(content().string(page))
            }
            assertThat(received.map { it.query }).containsOnlyNulls()
            assertThat(received.map { it.token }.distinct()).hasSize(2)
        }

        @Test
        fun `maximum multilingual review page survives relay`() {
            val session = login()
            for (text in listOf("한界😀\u0001\n\\\"é".repeat(250), "\u0001".repeat(2000))) {
                val page = ReviewFixtures.maximumPage(CONTENT, text)
                stub = Stub(200, "application/json", page)
                mvc
                    .perform(session.request(HttpMethod.GET, reviews).param("size", "100"))
                    .andExpect(status().isOk)
                    .andExpect(content().json(page, org.springframework.test.json.JsonCompareMode.STRICT))
            }
        }

        @Test
        fun `preference reads preserve viewer specific results and filtered totals`() {
            accessScope = ALL_SCOPES.replace("content.catalog:write", "")
            val session = login()
            val review = ReviewFixtures.json(ReviewFixtures.review(CONTENT, OTHER, SUBJECT))
            val page = """{"items":[$review],"page":{"number":1,"size":2,"totalElements":3,"totalPages":2}}"""
            val cases =
                listOf(
                    Triple("like", null, """{"contentId":"$CONTENT","liked":true,"likeCount":7}"""),
                    Triple("reviews", "page=1&size=2", page),
                    Triple("reviews/$OTHER", null, review),
                )
            for ((suffix, query, body) in cases) {
                val path = "/api/v1/contents/$CONTENT/$suffix"
                val etag = if (suffix == "reviews/$OTHER") "\"1\"" else null
                stub = Stub(200, "application/json", body, etag = etag)
                val result =
                    mvc
                        .perform(
                            session
                                .request(HttpMethod.GET, path)
                                .param("page", "1")
                                .param("size", "2")
                                .param("viewer", OTHER),
                        ).andExpect(status().isOk)
                        .andExpect(content().string(body))
                if (etag != null) result.andExpect(header().string("ETag", etag))
                received.last().let {
                    assertThat(it.service).isEqualTo("content")
                    assertThat(it.method).isEqualTo("GET")
                    assertThat(it.path).isEqualTo(path)
                    assertThat(it.query).isEqualTo(query)
                    assertThat(it.audience).contains("content-service")
                }
            }
            assertThat(received).hasSize(cases.size)
        }

        @Test
        fun `preference reads require a session and catalog read delegation to content service`() {
            val base = "/api/v1/contents/$CONTENT"
            accessScope = ALL_SCOPES.replace("content.catalog:read", "")
            val missingScope = login()
            accessScope = ALL_SCOPES
            accessAudience = listOf("user-service", "social-service")
            val missingAudience = login()
            for (path in listOf("$base/like", "$base/reviews", "$base/reviews/$OTHER")) {
                mvc.perform(get(path)).expectProblem(401, "BFF_SESSION_REQUIRED", path)
                mvc.perform(missingScope.request(HttpMethod.GET, path)).expectProblem(403, "BFF_FORBIDDEN", path)
                mvc.perform(missingAudience.request(HttpMethod.GET, path)).expectProblem(403, "BFF_FORBIDDEN", path)
            }
            assertThat(received).isEmpty()
        }

        @Test
        fun `preference paths validate both UUIDs before relay`() {
            val session = login()
            val invalid = "/api/v1/contents/bad"
            val detail = "/api/v1/contents/$CONTENT/reviews/${OTHER.uppercase()}"
            for (path in listOf("$invalid/like", "$invalid/reviews", "$invalid/reviews/$OTHER", detail)) {
                mvc.perform(session.request(HttpMethod.GET, path)).expectProblem(400, "VALIDATION_FAILED", path)
            }
            assertThat(received).isEmpty()
        }

        @Test
        fun `hidden review returns generic 404 and list validation errors retain contract codes`() {
            val session = login()
            val cases =
                listOf(
                    "$reviews/$OTHER" to null,
                    "/api/v1/contents/$SUBJECT/reviews/$OTHER" to null,
                    reviews to "size=0",
                    reviews to "size=101",
                    reviews to "page=-1",
                    reviews to "page=abc",
                )
            for ((path, query) in cases) {
                val status = if (query == null) 404 else 400
                val code = if (query == null) "CONTENT_REVIEW_NOT_FOUND" else "VALIDATION_FAILED"
                val type = "urn:team-jegl:problem:${code.lowercase().replace('_', '-')}"
                stub =
                    Stub(
                        status,
                        "application/problem+json",
                        """
                        {"type":"$type","title":"Error","status":$status,"code":"$code",
                        "traceId":"0123456789abcdef0123456789abcdef","instance":"/internal","reason":"blocked"}
                        """.trimIndent(),
                    )
                val request = session.request(HttpMethod.GET, path)
                if (query != null) request.param(query.substringBefore('='), query.substringAfter('='))
                mvc
                    .perform(request)
                    .expectProblem(status, code, path)
                    .andExpect(jsonPath("$.reason").doesNotExist())
                assertThat(received.last().path).isEqualTo(path)
                assertThat(received.last().query).isEqualTo(query)
            }
        }
    }

    @Test
    fun `content routes forward bodies preconditions and idempotency keys and return entity tags`() {
        val session = login()
        val key = "01a22161-fe80-7000-8000-00000000e001"
        mvc
            .perform(
                session
                    .request(HttpMethod.POST, "/api/v1/contents")
                    .header("Idempotency-Key", key)
                    .contentType("application/json")
                    .content("""{"categoryKey":"movie","title":"Example"}"""),
            ).andExpect(status().isCreated)
            .andExpect(header().string("Location", "/api/v1/contents/$CONTENT"))
            .andExpect(header().string("ETag", "\"1\""))
            .andExpect(jsonPath("$.contentId").value(CONTENT))
        received.single().let {
            assertThat(it.path).isEqualTo("/api/v1/contents")
            assertThat(it.body).isEqualTo("""{"categoryKey":"movie","title":"Example"}""")
            assertThat(it.contentType).isEqualTo("application/json")
            assertThat(it.idempotencyKey).isEqualTo(key)
            assertThat(it.audience).contains("content-service")
            assertThat(it.forbiddenHeaders).isEmpty()
        }

        received.clear()
        mvc
            .perform(session.request(HttpMethod.GET, "/api/v1/contents/$CONTENT"))
            .andExpect(status().isOk)
            .andExpect(header().string("ETag", "\"1\""))
        assertThat(received.single().path).isEqualTo("/api/v1/contents/$CONTENT")

        received.clear()
        mvc
            .perform(
                session
                    .request(HttpMethod.PATCH, "/api/v1/contents/$CONTENT")
                    .header("If-Match", "\"1\"")
                    .contentType("application/merge-patch+json")
                    .content("""{"visibility":"PRIVATE"}"""),
            ).andExpect(status().isOk)
            .andExpect(header().string("ETag", "\"1\""))
        received.single().let {
            assertThat(it.method).isEqualTo("PATCH")
            assertThat(it.ifMatch).isEqualTo("\"1\"")
            assertThat(it.contentType).isEqualTo("application/merge-patch+json")
            assertThat(it.body).isEqualTo("""{"visibility":"PRIVATE"}""")
        }

        received.clear()
        mvc
            .perform(
                session
                    .request(HttpMethod.GET, "/api/v1/categories")
                    .param("parentKey", "movie")
                    .param("page", "0")
                    .param("size", "5"),
            ).andExpect(status().isOk)
        received.single().let {
            assertThat(it.path).isEqualTo("/api/v1/categories")
            assertThat(it.query?.split('&')).containsExactlyInAnyOrder("parentKey=movie", "page=0", "size=5")
        }
    }

    @Nested
    @ExtendWith(OutputCaptureExtension::class)
    inner class CatalogReads {
        @Test
        fun `catalog searches encode values preserve repeated keys and filter unrelated inputs`(output: CapturedOutput) {
            val session = login()
            stub = Stub(200, "application/json", """{"items":[],"page":{"number":0,"size":5,"totalElements":0,"totalPages":0}}""")
            mvc
                .perform(
                    session
                        .request(HttpMethod.GET, "/api/v1/contents")
                        .param("query", "비밀 +&%/{x}")
                        .param("categoryKey", "movie")
                        .param("tag", "first", "second")
                        .param("parentId", CONTENT)
                        .param("mine", "true")
                        .param("page", "0")
                        .param("size", "5")
                        .param("sort", "title,asc")
                        .param("limit", "7")
                        .param("reviewStatus", "PENDING")
                        .header("If-Match", "ignored"),
                ).andExpect(status().isOk)
                .andExpect(jsonPath("$.page.size").value(5))
            val search = received.single()
            assertContentSearch(search)

            stub = Stub(200, "application/json", """{"items":[{"tag":"music","usageCount":2}]}""")
            mvc
                .perform(
                    session
                        .request(HttpMethod.GET, "/api/v1/tags")
                        .param("prefix", "mu+")
                        .param("limit", "10")
                        .param("page", "1")
                        .param("query", "ignored"),
                ).andExpect(status().isOk)
                .andExpect(jsonPath("$.items[0].usageCount").value(2))
            val tags = received.last()
            assertThat(tags.service).isEqualTo("content")
            assertThat(tags.path).isEqualTo("/api/v1/tags")
            assertThat(tags.query?.split('&')).containsExactlyInAnyOrder("prefix=mu%2B", "limit=10")
            assertThat(output.all).doesNotContain(search.token, tags.token, "비밀", "%EB%B9%84", "mu%2B")
        }

        @Test
        fun `catalog reads require a session and mask downstream failures`(output: CapturedOutput) {
            val session = login()
            stub = Stub(500, "text/plain", "private-search")
            for ((path, key) in listOf("/api/v1/contents" to "query", "/api/v1/tags" to "prefix")) {
                mvc.perform(get(path)).expectProblem(401, "BFF_SESSION_REQUIRED", path)
                mvc
                    .perform(session.request(HttpMethod.GET, path).param(key, "private-search"))
                    .expectProblem(503, "DEPENDENCY_UNAVAILABLE", path)
            }
            assertThat(received).hasSize(2)
            assertThat(output.all).doesNotContain("private-search", received.first().token)
        }

        @Test
        fun `search and children share capacity while tags bypass the limit`() {
            val first = login()
            val second = login()
            val children = "/api/v1/contents/$CONTENT/children"
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            onDownstream = {
                onDownstream = null
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
            Executors.newSingleThreadExecutor().use { executor ->
                val search = executor.submit { mvc.perform(first.request(HttpMethod.GET, CONTENTS)).andExpect(status().isOk) }
                try {
                    assertThat(entered.await(5, TimeUnit.SECONDS)).isTrue()
                    mvc
                        .perform(second.request(HttpMethod.GET, children))
                        .expectProblem(503, "DEPENDENCY_UNAVAILABLE", children)
                        .andExpect(header().string("Retry-After", "1"))
                    mvc
                        .perform(second.request(HttpMethod.GET, "/api/v1/me/spaces"))
                        .expectProblem(503, "DEPENDENCY_UNAVAILABLE", "/api/v1/me/spaces")
                        .andExpect(header().string("Retry-After", "1"))
                    assertThat(received).hasSize(1)
                    mvc.perform(second.request(HttpMethod.GET, TAGS)).andExpect(status().isOk)
                } finally {
                    release.countDown()
                }
                search.get(5, TimeUnit.SECONDS)
            }
            mvc.perform(second.request(HttpMethod.GET, children)).andExpect(status().isOk)
        }

        @Test
        fun `search relays a content page larger than 256 KiB`() {
            assertLargeContentPage("/api/v1/contents")
        }

        @Test
        fun `children relay a content page larger than 256 KiB`() {
            assertLargeContentPage("/api/v1/contents/$CONTENT/children")
        }

        private fun assertLargeContentPage(path: String) {
            val description = "가".repeat(5000)
            val items =
                (1..100).joinToString(",") { index ->
                    val id = "01a22161-fe80-7000-8000-${index.toString().padStart(12, '0')}"
                    """
                    {"contentId":"$id","parentId":"$CONTENT","categoryKey":"movie","title":"Episode $index",
                    "originalTitle":null,"description":"$description","tags":[],"externalIds":[],"releaseDate":null,"attributes":{},
                    "visibility":"PUBLIC","reviewStatus":"APPROVED","registeredBy":{"type":"USER","id":"$SUBJECT"},"version":1,
                    "createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"}
                    """.trimIndent()
                }
            val page = """{"items":[$items],"page":{"number":0,"size":100,"totalElements":100,"totalPages":1}}"""
            assertThat(page.toByteArray().size).isGreaterThan(256 * 1024)
            stub = Stub(200, "application/json", page)
            mvc
                .perform(login().request(HttpMethod.GET, path).param("size", "100"))
                .andExpect(status().isOk)
                .andExpect(content().json(page, org.springframework.test.json.JsonCompareMode.STRICT))
        }

        @Test
        fun `children forward only page and size and return the visible page`() {
            val path = "/api/v1/contents/$CONTENT/children"
            val page =
                """
                {"items":[{"contentId":"$OTHER","parentId":"$CONTENT","categoryKey":"movie","title":"Episode",
                "originalTitle":null,"description":null,"tags":[],"externalIds":[],"releaseDate":null,"attributes":{},
                "visibility":"PUBLIC","reviewStatus":"APPROVED","registeredBy":{"type":"USER","id":"$SUBJECT"},"version":1,
                "createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"}],
                "page":{"number":1,"size":1,"totalElements":2,"totalPages":2}}
                """.trimIndent()
            stub = Stub(200, "application/json", page)
            mvc
                .perform(
                    login()
                        .request(HttpMethod.GET, path)
                        .param("page", "1")
                        .param("size", "1")
                        .param("parentId", OTHER)
                        .param("mine", "true")
                        .param("sort", "title,asc")
                        .param("query", "ignored")
                        .param("limit", "10"),
                ).andExpect(status().isOk)
                .andExpect(content().json(page))
            val sent = received.single()
            assertThat(sent.service).isEqualTo("content")
            assertThat(sent.method).isEqualTo("GET")
            assertThat(sent.path).isEqualTo(path)
            assertThat(sent.query?.split('&')).containsExactlyInAnyOrder("page=1", "size=1")
            assertThat(sent.audience).contains("content-service")
        }

        @Test
        fun `children preserve hidden parent and invalid page problems`() {
            val session = login()
            val path = "/api/v1/contents/$CONTENT/children"
            for ((status, code) in listOf(404 to "CONTENT_NOT_FOUND", 400 to "VALIDATION_FAILED")) {
                val type = code.lowercase().replace('_', '-')
                stub =
                    Stub(
                        status,
                        "application/problem+json",
                        """
                        {"type":"urn:team-jegl:problem:$type","title":"Error","status":$status,"code":"$code",
                        "traceId":"0123456789abcdef0123456789abcdef","instance":"/internal","debug":"hidden parent"}
                        """.trimIndent(),
                    )
                val call = session.request(HttpMethod.GET, path)
                if (status == 400) call.param("size", "101")
                mvc.perform(call).expectProblem(status, code, path).andExpect(jsonPath("$.debug").doesNotExist())
            }
            assertThat(received.map { it.query }).containsExactly(null, "size=101")
        }

        @Test
        fun `children require a session and mask server failures`() {
            val path = "/api/v1/contents/$CONTENT/children"
            mvc.perform(get(path)).expectProblem(401, "BFF_SESSION_REQUIRED", path)
            assertThat(received).isEmpty()
            stub = Stub(500, "text/plain", "hidden parent")
            mvc.perform(login().request(HttpMethod.GET, path)).expectProblem(503, "DEPENDENCY_UNAVAILABLE", path)
            assertThat(received.single().path).isEqualTo(path)
        }

        private fun assertContentSearch(search: Received) {
            assertThat(search.service).isEqualTo("content")
            assertThat(search.path).isEqualTo("/api/v1/contents")
            assertThat(search.ifMatch).isNull()
            assertThat(search.query?.split('&')).containsExactlyInAnyOrder(
                "query=%EB%B9%84%EB%B0%80%20%2B%26%25%2F%7Bx%7D",
                "categoryKey=movie",
                "tag=first",
                "tag=second",
                "parentId=$CONTENT",
                "mine=true",
                "page=0",
                "size=5",
                "sort=title%2Casc",
            )
            assertThat(search.query).contains("tag=first&tag=second")
        }
    }

    @Test
    fun `a session token without the route audience or scope is never sent downstream`() {
        val cases =
            listOf(
                Triple(ALL_SCOPES.replace(SPACE_READ, ""), HttpMethod.GET, "/api/v1/me/spaces"),
                Triple(ALL_SCOPES.replace(SPACE_WRITE, ""), HttpMethod.POST, "/api/v1/spaces/$OTHER/join-requests"),
                Triple(ALL_SCOPES.replace("social.relationship:read", ""), HttpMethod.GET, "/api/v1/me/following"),
                Triple(ALL_SCOPES.replace("social.relationship:write", ""), HttpMethod.PUT, "/api/v1/me/blocks/$OTHER"),
                Triple(ALL_SCOPES.replace("content.catalog:read", ""), HttpMethod.GET, "/api/v1/contents"),
                Triple(ALL_SCOPES.replace("content.catalog:read", ""), HttpMethod.GET, "/api/v1/tags"),
                Triple(ALL_SCOPES.replace("content.catalog:read", ""), HttpMethod.GET, "/api/v1/contents/$CONTENT/children"),
                Triple(ALL_SCOPES.replace("content.catalog:read", ""), HttpMethod.GET, "/api/v1/contents/$CONTENT"),
                Triple(ALL_SCOPES.replace("content.catalog:write", ""), HttpMethod.PATCH, "/api/v1/contents/$CONTENT"),
            )
        for ((scope, method, path) in cases) {
            accessScope = scope
            val session = login()
            val call = session.request(method, path)
            if (method == HttpMethod.PATCH) call.contentType("application/merge-patch+json").content("{}")
            mvc.perform(call).expectProblem(403, "BFF_FORBIDDEN", path)
        }
        accessScope = ALL_SCOPES
        accessAudience = listOf("user-service", "content-service")
        mvc.perform(login().request(HttpMethod.GET, MY_SPACES)).expectProblem(403, "BFF_FORBIDDEN", MY_SPACES)
        login().let {
            mvc
                .perform(
                    it.request(HttpMethod.GET, "/api/v1/me/blocks"),
                ).expectProblem(403, "BFF_FORBIDDEN", "/api/v1/me/blocks")
        }
        assertThat(received).isEmpty()
    }

    @Test
    fun `cookie routes keep session origin and CSRF checks before any downstream call`() {
        val session = login()
        val path = "/api/v1/me/following/$OTHER"
        // Unsafe requests are checked for CSRF before authentication, as on the existing profile route.
        mvc.perform(request(HttpMethod.PUT, path).header("Origin", ORIGIN)).expectProblem(403, "BFF_CSRF_INVALID", path)
        mvc.perform(get("/api/v1/contents/$CONTENT")).expectProblem(401, "BFF_SESSION_REQUIRED", "/api/v1/contents/$CONTENT")
        mvc
            .perform(request(HttpMethod.PUT, path).cookie(session.cookie).header("Origin", ORIGIN))
            .expectProblem(403, "BFF_CSRF_INVALID", path)
        mvc
            .perform(request(HttpMethod.PUT, path).cookie(session.cookie).header("Origin", ORIGIN).header("X-CSRF-Token", "wrong"))
            .expectProblem(403, "BFF_CSRF_INVALID", path)
        mvc
            .perform(
                request(
                    HttpMethod.PUT,
                    path,
                ).cookie(session.cookie).header("Origin", "https://evil.invalid").header("X-CSRF-Token", session.csrf),
            ).expectProblem(403, "BFF_ORIGIN_NOT_ALLOWED", path)
        assertThat(received).isEmpty()
    }

    @Test
    fun `only contract user routes are exposed`() {
        val session = login()
        val hidden =
            listOf(
                HttpMethod.POST to "/api/v1/admin/spaces/$OTHER/status-transitions",
                HttpMethod.POST to "/api/v1/access-decisions",
                HttpMethod.GET to "/api/v1/internal/spaces/$OTHER",
                HttpMethod.GET to "/api/v1/spaces/$OTHER/children",
                HttpMethod.GET to "/api/v1/spaces/$OTHER/external-bindings",
                HttpMethod.DELETE to "/api/v1/spaces/$OTHER",
                HttpMethod.POST to "/api/v1/tags",
                HttpMethod.POST to "/api/v1/categories",
                HttpMethod.PATCH to "/api/v1/categories/movie",
                HttpMethod.GET to "/api/v1/content-reviews",
                HttpMethod.POST to "/api/v1/contents/$CONTENT/review-decisions",
                HttpMethod.GET to "/api/v1/me/mutes",
                HttpMethod.GET to "/api/v1/me/groups",
                HttpMethod.PATCH to "/api/v1/me/following/$OTHER",
                HttpMethod.DELETE to "/api/v1/contents/$CONTENT",
                HttpMethod.PUT to "/api/v1/contents/$CONTENT/like",
                HttpMethod.DELETE to "/api/v1/contents/$CONTENT/like",
                HttpMethod.POST to "/api/v1/contents/$CONTENT/reviews",
                HttpMethod.PATCH to "/api/v1/contents/$CONTENT/reviews/$OTHER",
                HttpMethod.DELETE to "/api/v1/contents/$CONTENT/reviews/$OTHER",
            )
        for ((method, path) in hidden) {
            mvc.perform(session.request(method, path)).andExpect(status().`is`(403)).andExpect(jsonPath("$.code").value("BFF_FORBIDDEN"))
        }
        assertThat(received).isEmpty()
    }

    @Test
    fun `path variants are rejected or resolve only to a contract route`() {
        val session = login()
        val upper = OTHER.uppercase()
        val variants =
            listOf(
                "/API/v1/me/blocks",
                "/api/v1/ME/blocks",
                "/api/v1/me/Blocks/$OTHER",
                "/api/v1/me/blocks/$upper",
                "/api/v1/me/blocks/",
                "/api/v1/me/blocks/$OTHER/",
                "/api/v1/contents/",
                "/api/v1/me/%62locks",
                "/api/v1/me/blocks%2F$OTHER",
                "/api/v1/me/blocks/%2e%2e/following",
                "/api/v1/me/blocks/$OTHER%2F..%2F..%2Fadmin",
                "/api/v1/me/blocks/../following",
                "/api/v1/me/following/..",
                "/api/v1/me/blocks/%2E%2E",
                "/api/v1/me/blocks/$OTHER;jsessionid=x",
                "/api/v1/me//blocks",
                "/api/v1/categories/../content-reviews",
                "/api/v1/contents/$CONTENT/../../categories",
            )
        val allowed = setOf("/api/v1/me/blocks")
        for (path in variants) {
            received.clear()
            val status =
                mvc
                    .perform(MockMvcRequestBuilders.get(URI.create(path)).cookie(session.cookie))
                    .andReturn()
                    .response.status
            val sent = received.map { it.path }
            assertThat(sent).describedAs(path).allMatch { it in allowed }
            // Case and trailing-slash variants match no route (403); the firewall rejects encoded slashes, dot segments,
            // matrix parameters and empty segments (400). An encoded unreserved letter decodes to the same contract route.
            val expected =
                when {
                    path == "/api/v1/me/%62locks" -> 200
                    path.contains('%') || path.contains("..") || path.contains(';') || path.contains("//") -> 400
                    else -> 403
                }
            assertThat(status).describedAs(path).isEqualTo(expected)
            if (expected == 200) assertThat(sent).describedAs(path).containsExactly("/api/v1/me/blocks")
            if (expected != 200) assertThat(sent).describedAs(path).isEmpty()
        }
    }

    @Test
    fun `invalid identifiers and request bodies are rejected locally`() {
        val session = login()
        mvc
            .perform(session.request(HttpMethod.PUT, "/api/v1/me/following/not-a-uuid"))
            .expectProblem(400, "VALIDATION_FAILED", "/api/v1/me/following/not-a-uuid")
        mvc
            .perform(session.request(HttpMethod.GET, "/api/v1/contents/01A22161-FE80-7000-8000-00000000D001"))
            .expectProblem(400, "VALIDATION_FAILED", "/api/v1/contents/01A22161-FE80-7000-8000-00000000D001")
        mvc
            .perform(session.request(HttpMethod.POST, "/api/v1/contents").contentType("text/plain").content("x"))
            .expectProblem(415, "UNSUPPORTED_MEDIA_TYPE", "/api/v1/contents")
        mvc
            .perform(session.request(HttpMethod.PATCH, "/api/v1/contents/$CONTENT").contentType("application/merge-patch+json"))
            .expectProblem(400, "VALIDATION_FAILED", "/api/v1/contents/$CONTENT")
        mvc
            .perform(
                session
                    .request(HttpMethod.POST, "/api/v1/contents")
                    .contentType("application/json")
                    .content("{\"title\":\"${"x".repeat(70_000)}\"}"),
            ).expectProblem(400, "VALIDATION_FAILED", "/api/v1/contents")
        assertThat(received).isEmpty()
    }

    @Test
    fun `downstream client errors are reduced to contract Problem fields`() {
        val session = login()
        stub =
            Stub(
                404,
                "application/problem+json",
                """
                {"type":"urn:team-jegl:problem:content-not-found","title":"private title","status":404,
                "code":"CONTENT_NOT_FOUND","traceId":"0123456789abcdef0123456789abcdef","instance":"/internal/x",
                "detail":"No content","exception":"org.hibernate.ObjectNotFoundException","stackTrace":["at db"],
                "errors":[{"pointer":"/contentId","code":"NOT_FOUND","detail":"missing"},{"pointer":"/user@example.invalid","code":"UNKNOWN"}]}
                """.trimIndent(),
            )
        val result =
            mvc
                .perform(session.request(HttpMethod.GET, "/api/v1/contents/$CONTENT"))
                .expectProblem(404, "CONTENT_NOT_FOUND", "/api/v1/contents/$CONTENT")
                .andExpect(jsonPath("$.traceId").value("0123456789abcdef0123456789abcdef"))
                .andExpect(jsonPath("$.title").value("Not Found"))
                .andExpect(jsonPath("$.detail").doesNotExist())
                .andExpect(jsonPath("$.errors[0].pointer").value("/contentId"))
                .andExpect(jsonPath("$.errors[0].code").value("NOT_FOUND"))
                .andExpect(jsonPath("$.errors[0].detail").doesNotExist())
                .andExpect(jsonPath("$.errors.length()").value(1))
                .andReturn()
                .response.contentAsString
        assertThat(result).doesNotContain("exception", "stackTrace", "hibernate", "/internal/x", "private title", "example.invalid")
    }

    @Test
    fun `Problem length limits count Unicode code points so supplementary characters pass`() {
        val session = login()
        // Each U+1F600 is one code point but two UTF-16 units, so these values are within limits only as code points.
        val title = "\uD83D\uDE00".repeat(200)
        val detail = "\uD83D\uDE00".repeat(2000)
        val errorDetail = "\uD83D\uDE00".repeat(500)
        stub =
            Stub(
                409,
                "application/problem+json",
                """
                {"type":"urn:team-jegl:problem:content-conflict","title":"$title","status":409,
                "code":"CONTENT_CONFLICT","traceId":"0123456789abcdef0123456789abcdef","instance":"/api/v1/contents",
                "detail":"$detail","errors":[{"pointer":"/title","code":"DUPLICATE","detail":"$errorDetail"}]}
                """.trimIndent(),
            )
        mvc
            .perform(
                session
                    .request(HttpMethod.POST, "/api/v1/contents")
                    .contentType("application/json")
                    .content("{}"),
            ).expectProblem(409, "CONTENT_CONFLICT", "/api/v1/contents")
            .andExpect(jsonPath("$.title").value("Conflict"))
            .andExpect(jsonPath("$.errors[0].pointer").value("/title"))
    }

    @Test
    fun `client error Problems with non-contract member types or nested data become a BFF dependency Problem`() {
        val session = login()
        val base =
            """"type":"urn:team-jegl:problem:validation-failed","title":"Bad Request","status":400,""" +
                """"code":"VALIDATION_FAILED","traceId":"0123456789abcdef0123456789abcdef","instance":"/api/v1/contents""""
        val invalid =
            listOf(
                """"detail":{"sql":"select * from content","host":"db-1"}""",
                """"detail":["SQLException","at db"]""",
                """"detail":"${"x".repeat(2001)}"""",
                """"errors":{"pointer":"/title","code":"REQUIRED"}""",
                """"errors":[]""",
                """"errors":["SQLException at db"]""",
                """"errors":[{"pointer":"/title","code":"REQUIRED","rejectedValue":"internal-secret"}]""",
                """"errors":[{"pointer":"/title","code":"REQUIRED","detail":{"stack":["at db"]}}]""",
                """"errors":[{"pointer":{"internal":"/title"},"code":"REQUIRED"}]""",
                """"errors":[{"pointer":"/title","code":["REQUIRED"]}]""",
                """"errors":[{"pointer":"/title"}]""",
                """"errors":[{"pointer":"/title","code":"REQUIRED","detail":"${"x".repeat(501)}"}]""",
                """"title":{"internal":"Bad Request"}""",
                """"title":"${"\uD83D\uDE00".repeat(201)}"""",
                """"status":"400"""",
            )
        for (member in invalid) {
            val json =
                if (member.startsWith(""""title"""") || member.startsWith(""""status"""")) {
                    "{" + base.replace(Regex(""""${member.substringBefore(':').trim('"')}":("[^"]*"|\d+),"""), "") + ",$member}"
                } else {
                    "{$base,$member}"
                }
            stub = Stub(400, "application/problem+json", json)
            val body =
                mvc
                    .perform(
                        session
                            .request(HttpMethod.POST, "/api/v1/contents")
                            .contentType("application/json")
                            .content("{}"),
                    ).expectProblem(503, "DEPENDENCY_UNAVAILABLE", "/api/v1/contents")
                    .andReturn()
                    .response.contentAsString
            assertThat(body).describedAs(member).doesNotContain("SQLException", "internal", "db-1", "stack", "REQUIRED", "detail")
        }
    }

    @Test
    fun `contract 5xx Problems from delegated services keep status code and traceId`() {
        val session = login()
        val problem =
            """{"type":"urn:team-jegl:problem:internal-error","title":"Internal","status":500,"code":"INTERNAL_ERROR",""" +
                """"traceId":"0123456789abcdef0123456789abcdef","instance":"/internal/x","host":"db-1",""" +
                """"detail":"SQLException: relation social.follow","errors":[{"pointer":"/x","code":"SQL","detail":"db"}]}"""
        for (path in listOf("/api/v1/me/relationships/$OTHER", "/api/v1/contents/$CONTENT", MY_SPACES)) {
            stub = Stub(500, "application/problem+json", problem)
            mvc
                .perform(session.request(HttpMethod.GET, path))
                .expectProblem(500, "INTERNAL_ERROR", path)
                .andExpect(jsonPath("$.traceId").value("0123456789abcdef0123456789abcdef"))
                .andExpect(jsonPath("$.length()").value(6))
                .andExpect(content().string(not(containsString("SQL"))))
        }
    }

    @Test
    fun `malformed server errors malformed responses and token echoes become a BFF dependency Problem`() {
        val session = login()
        val faults =
            listOf(
                Stub(500, "application/problem+json", """{"title":"SQLException","status":500}"""),
                Stub(502, "text/html", "<html>bad gateway nginx</html>"),
                Stub(200, "text/html", "<html>ok</html>"),
                Stub(200, "application/json", "[1,2]"),
                Stub(400, "application/problem+json", """{"title":"no code","status":400}"""),
                Stub(302, "application/json", "{}"),
                Stub(200, "application/json", ECHO_TOKEN),
            )
        for (fault in faults) {
            stub = fault
            val body =
                mvc
                    .perform(session.request(HttpMethod.GET, "/api/v1/me/relationships/$OTHER"))
                    .expectProblem(503, "DEPENDENCY_UNAVAILABLE", "/api/v1/me/relationships/$OTHER")
                    .andReturn()
                    .response.contentAsString
            assertThat(body).doesNotContain("SQLException", "nginx", "0123456789abcdef0123456789abcdef", "detail")
        }
    }

    @Test
    fun `a downstream 401 refreshes the session token once and retries`() {
        val session = login()
        rejectedCalls = 1
        mvc.perform(session.request(HttpMethod.GET, "/api/v1/me/blocks")).andExpect(status().isOk)
        assertThat(received).hasSize(2)
        assertThat(received[0].token).isNotEqualTo(received[1].token)

        received.clear()
        accessScope = ALL_SCOPES.replace("social.relationship:read", "")
        rejectedCalls = 1
        mvc.perform(session.request(HttpMethod.GET, "/api/v1/me/blocks")).expectProblem(403, "BFF_FORBIDDEN", "/api/v1/me/blocks")
        assertThat(received).hasSize(1)

        received.clear()
        accessScope = ALL_SCOPES
        val fresh = login()
        received.clear()
        rejectedCalls = 2
        mvc.perform(fresh.request(HttpMethod.GET, "/api/v1/me/blocks")).expectProblem(401, "BFF_SESSION_REQUIRED", "/api/v1/me/blocks")
        assertThat(received).hasSize(2)
    }

    @Test
    fun `a follow sent as soon as the first response commits succeeds`(
        @Autowired context: WebApplicationContext,
        @Autowired springSession: SessionRepositoryFilter<*>,
    ) {
        accessExpiresIn = 1
        val session = login()
        val path = "/api/v1/me/following/$OTHER"
        var nextStatus: Int? = null
        val atCommit =
            Filter { request, response, chain ->
                val probe =
                    object : OnCommittedResponseWrapper(response as HttpServletResponse) {
                        // Start the next request at the servlet commit boundary, before the first filter chain unwinds.
                        override fun onResponseCommitted() {
                            Executors.newSingleThreadExecutor().use { executor ->
                                nextStatus =
                                    executor
                                        .submit<Int> {
                                            mvc
                                                .perform(session.request(HttpMethod.PUT, path))
                                                .andReturn()
                                                .response.status
                                        }.get(5, TimeUnit.SECONDS)
                            }
                        }
                    }
                chain.doFilter(request, probe)
            }
        val builder = webAppContextSetup(context)
        builder.addFilters<DefaultMockMvcBuilder>(atCommit, springSession)
        builder.apply<DefaultMockMvcBuilder>(springSecurity())
        builder
            .build()
            .perform(session.request(HttpMethod.PUT, path))
            .andExpect(status().isOk)

        assertThat(nextStatus).isEqualTo(200)
        assertThat(refreshCalls.get()).isEqualTo(1)
        assertThat(received.map { it.token }.distinct()).hasSize(1)
    }

    @Test
    @ExtendWith(OutputCaptureExtension::class)
    fun `overlapping ordinary requests succeed while overlapping refresh requests answer 503 once`(output: CapturedOutput) {
        val ordinary = login()
        downstreamDelay = 400
        val ordinaryResults = concurrently(ordinary, 3) { received.isNotEmpty() }
        assertThat(ordinaryResults.map { it.first }).containsExactly(200, 200, 200)
        assertThat(refreshCalls.get()).isZero()

        received.clear()
        downstreamDelay = 0
        accessExpiresIn = 1
        val expiring = login()
        val refreshEntered = CountDownLatch(1)
        refreshDelay = 1200
        onRefresh = { refreshEntered.countDown() }
        val results = concurrently(expiring, 3) { refreshEntered.await(3, TimeUnit.SECONDS) }
        assertThat(results.map { it.first }).containsExactly(200, 503, 503)
        assertThat(results.drop(1).map { it.second }).allMatch { it < 800 }
        assertThat(refreshCalls.get()).isEqualTo(1)
        assertThat(received).hasSize(1)
        assertThat(output.all).contains("reason=SESSION_LOCK_BUSY").doesNotContain(expiring.cookie.value)
    }

    @Test
    fun `a request whose session lock is held by another request does not refresh the stored token`() {
        val session = login()
        val sessionId = String(Base64.getDecoder().decode(session.cookie.value), Charsets.UTF_8)
        rejectedCalls = 1
        onDownstream = {
            redisTemplate.opsForValue().set("web-bff:profile-lock:$sessionId", "another-request", Duration.ofMinutes(1))
        }
        mvc
            .perform(session.request(HttpMethod.GET, "/api/v1/me/blocks"))
            .expectProblem(503, "DEPENDENCY_UNAVAILABLE", "/api/v1/me/blocks")
        assertThat(refreshCalls.get()).isZero()
        assertThat(received).hasSize(1)
        val original = received.single().token

        releaseSessionLocks()
        received.clear()
        onDownstream = null
        mvc.perform(session.request(HttpMethod.GET, "/api/v1/me/blocks")).andExpect(status().isOk)
        assertThat(received.single().token).isEqualTo(original)
    }

    @Test
    fun `a token rotated after the session lease was lost is not saved and is never submitted again`() {
        accessExpiresIn = 1
        val session = login()
        onRefresh = { takeSessionLocks() }
        mvc
            .perform(session.request(HttpMethod.GET, "/api/v1/me/blocks"))
            .expectProblem(503, "DEPENDENCY_UNAVAILABLE", "/api/v1/me/blocks")
        assertThat(refreshCalls.get()).isEqualTo(1)
        assertThat(received).isEmpty()

        // The refresh generation was already reserved before calling the IdP, so the next request invalidates instead of retrying.
        releaseSessionLocks()
        onRefresh = null
        mvc
            .perform(session.request(HttpMethod.GET, "/api/v1/me/blocks"))
            .expectProblem(401, "BFF_SESSION_REQUIRED", "/api/v1/me/blocks")
        assertThat(refreshCalls.get()).isEqualTo(1)
        assertThat(received).isEmpty()
    }

    // Simulates an expired lease that another request of the same session acquired.
    private fun takeSessionLocks() {
        val keys = redisTemplate.keys("web-bff:profile-lock:*")
        assertThat(keys).isNotEmpty()
        keys.forEach { redisTemplate.opsForValue().set(it, "another-request") }
    }

    private fun releaseSessionLocks() {
        redisTemplate.delete(redisTemplate.keys("web-bff:profile-lock:*"))
    }

    private fun concurrently(
        session: Session,
        count: Int,
        ready: () -> Boolean,
    ): List<Pair<Int, Long>> =
        Executors.newFixedThreadPool(count).use { executor ->
            val call =
                Callable {
                    val started = System.nanoTime()
                    val status =
                        mvc
                            .perform(session.request(HttpMethod.GET, "/api/v1/me/blocks"))
                            .andReturn()
                            .response.status
                    status to TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)
                }
            val first = executor.submit(call)
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
            while (!ready() && System.nanoTime() < deadline) Thread.sleep(10)
            val others = (2..count).map { executor.submit(call) }
            (listOf(first) + others).map { it.get(10, TimeUnit.SECONDS) }
        }

    private class Session(
        val cookie: Cookie,
        val csrf: String,
    ) {
        fun request(
            method: HttpMethod,
            path: String,
        ): MockHttpServletRequestBuilder =
            MockMvcRequestBuilders.request(method, path).cookie(cookie).apply {
                if (method != HttpMethod.GET) header("Origin", ORIGIN).header("X-CSRF-Token", csrf)
            }
    }

    private fun login(): Session {
        val start =
            mvc
                .perform(get("/api/v1/auth/login").param("returnTo", "/"))
                .andExpect(status().isFound)
                .andReturn()
                .response
        val anonymous = cookie(start.getHeader("Set-Cookie"))
        val authorization = form(URI.create(requireNotNull(start.redirectedUrl)).rawQuery)
        nonce = authorization.getValue("nonce")
        challenge = authorization.getValue("code_challenge")
        val signedIn =
            cookie(
                mvc
                    .perform(
                        get("/api/v1/auth/callback")
                            .cookie(anonymous)
                            .param("state", authorization.getValue("state"))
                            .param("code", "mock-code"),
                    ).andExpect(header().string("Location", "/"))
                    .andReturn()
                    .response
                    .getHeader("Set-Cookie"),
            )
        val state =
            mvc
                .perform(get("/api/v1/session").cookie(signedIn))
                .andReturn()
                .response.contentAsString
        return Session(signedIn, Regex("""csrfToken"\s*:\s*"([^"]+)"""").find(state)!!.groupValues[1])
    }

    private fun cookie(header: String?): Cookie = Cookie("__Host-session", requireNotNull(header).substringAfter('=').substringBefore(';'))

    class RedisContainer : GenericContainer<RedisContainer>(DockerImageName.parse("redis:7.4-alpine"))

    companion object {
        private const val SUBJECT = "01a22161-fe80-7000-8000-00000000a001"
        private const val OTHER = "01a22161-fe80-7000-8000-00000000a002"
        private const val CONTENT = "01a22161-fe80-7000-8000-00000000d001"
        private const val ORIGIN = "https://platform.invalid"
        private const val ECHO_TOKEN = "ECHO_TOKEN"
        private const val ALL_SCOPES =
            "openid user.profile:read social.relationship:read social.relationship:write content.catalog:read content.catalog:write " +
                "community.space:read community.space:write"

        private val received: MutableList<Received> = Collections.synchronizedList(mutableListOf())

        @Volatile
        private var stub: Stub? = null

        @Volatile
        private var issuerSubject = SUBJECT

        @Volatile
        private var viewerStub: ((String) -> Stub)? = null

        @Volatile
        private var accessScope = ALL_SCOPES

        @Volatile
        private var accessAudience = listOf("user-service")

        @Volatile
        private var rejectedCalls = 0

        @Volatile
        private var accessExpiresIn = 900

        @Volatile
        private var downstreamDelay = 0L

        @Volatile
        private var refreshDelay = 0L

        private val refreshCalls = AtomicInteger()

        @Volatile
        private var onDownstream: (() -> Unit)? = null

        @Volatile
        private var onRefresh: (() -> Unit)? = null

        @Volatile
        private lateinit var nonce: String

        @Volatile
        private lateinit var challenge: String

        private val signingKey = RSAKeyGenerator(2048).keyID("issuer").generate()
        private val assertionKey = RSAKeyGenerator(2048).keyID("test-client").algorithm(JWSAlgorithm.RS256).generate()

        @Container
        @JvmField
        val redis = RedisContainer().withExposedPorts(6379)

        private val serverExecutor = Executors.newCachedThreadPool()
        private val issuerServer = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply { executor = serverExecutor }
        private val socialServer = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply { executor = serverExecutor }
        private val contentServer = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply { executor = serverExecutor }
        private val communityServer = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply { executor = serverExecutor }
        private val issuer = "http://127.0.0.1:${issuerServer.address.port}"
        private val keyFile = Files.createTempFile("bff-relay-test", ".jwk")

        init {
            Files.writeString(keyFile, assertionKey.toJSONString())
            issuerServer.createContext("/.well-known/openid-configuration") {
                it.json(
                    """
                    {"issuer":"$issuer","authorization_endpoint":"$issuer/authorize","token_endpoint":"$issuer/token",
                    "jwks_uri":"$issuer/jwks","revocation_endpoint":"$issuer/revoke","end_session_endpoint":"$issuer/end-session",
                    "response_types_supported":["code"],"subject_types_supported":["public"],
                    "id_token_signing_alg_values_supported":["RS256"]}
                    """.trimIndent(),
                )
            }
            issuerServer.createContext("/jwks") { it.json(JWKSet(signingKey.toPublicJWK()).toString()) }
            issuerServer.createContext("/token", ::token)
            socialServer.createContext("/") { downstream(it, "social") }
            contentServer.createContext("/") { downstream(it, "content") }
            communityServer.createContext("/") { downstream(it, "community") }
            listOf(issuerServer, socialServer, contentServer, communityServer).forEach { it.start() }
        }

        private fun token(exchange: HttpExchange) {
            val fields = form(exchange.requestBody.bufferedReader().use { it.readText() })
            val refresh = fields["grant_type"] == "refresh_token"
            if (refresh) {
                refreshCalls.incrementAndGet()
                onRefresh?.invoke()
                if (refreshDelay > 0) Thread.sleep(refreshDelay)
            }
            if (!refresh) {
                val digest = MessageDigest.getInstance("SHA-256").digest(fields.getValue("code_verifier").toByteArray())
                check(Base64.getUrlEncoder().withoutPadding().encodeToString(digest) == challenge)
            }
            val id = if (refresh) null else signed(listOf("web-bff")) { claim("nonce", nonce).claim("sid", "issuer-sid") }
            val access =
                signed(accessAudience) {
                    claim("client_id", "web-bff")
                    claim("roles", listOf("USER"))
                    claim("amr", listOf("pwd"))
                    claim("sid", "issuer-sid")
                    claim("scope", accessScope.split(' ').filter { s -> s.isNotBlank() }.joinToString(" "))
                    jwtID(UUID.randomUUID().toString())
                }
            val refreshToken = "refresh-${UUID.randomUUID()}"
            exchange.json(
                """
                {"access_token":"$access","refresh_token":"$refreshToken",${id?.let { "\"id_token\":\"$it\"," } ?: ""}
                "scope":"${accessScope.trim()}","token_type":"Bearer","expires_in":${if (refresh) 900 else accessExpiresIn}}
                """.trimIndent(),
            )
        }

        private fun downstream(
            exchange: HttpExchange,
            service: String,
        ) {
            val headers = exchange.requestHeaders
            val bearer = headers.getFirst("Authorization").orEmpty().removePrefix("Bearer ")
            val claims = runCatching { JWSObject.parse(bearer).payload.toJSONObject() }.getOrDefault(emptyMap())
            val audience = (claims["aud"] as? List<*>)?.map { it.toString() } ?: listOfNotNull(claims["aud"]?.toString())
            received +=
                Received(
                    service,
                    exchange.requestMethod,
                    exchange.requestURI.rawPath,
                    exchange.requestURI.rawQuery,
                    bearer,
                    audience,
                    listOf("Cookie", "Origin", "X-CSRF-Token", "Sec-Fetch-Site").filter { headers.containsKey(it) },
                    headers.getFirst("Content-Type"),
                    headers.getFirst("If-Match"),
                    headers.getFirst("Idempotency-Key"),
                    exchange.requestBody.bufferedReader().use { it.readText() },
                )
            onDownstream?.invoke()
            if (downstreamDelay > 0) Thread.sleep(downstreamDelay)
            if (rejectedCalls > 0) {
                rejectedCalls--
                return exchange.json("""{"code":"AUTH_UNAUTHENTICATED"}""", 401, "application/problem+json")
            }
            (viewerStub?.invoke(claims["sub"].toString()) ?: stub)?.let {
                it.applyHeaders(exchange)
                return exchange.json(it.body.replace(ECHO_TOKEN, """{"leak":"$bearer"}"""), it.status, it.type, it.chunked)
            }
            exchange.responseHeaders.set("X-Internal", "pod-7")
            exchange.responseHeaders.set("Set-Cookie", "upstream=hidden")
            when {
                exchange.requestMethod == "DELETE" -> {
                    exchange.sendResponseHeaders(204, -1)
                    exchange.close()
                }

                service == "content" && exchange.requestURI.rawPath.startsWith("/api/v1/contents") -> {
                    exchange.responseHeaders.set("ETag", "\"1\"")
                    val created = exchange.requestMethod == "POST"
                    if (created) exchange.responseHeaders.set("Location", "/api/v1/contents/$CONTENT")
                    exchange.json("""{"contentId":"$CONTENT","service":"content"}""", if (created) 201 else 200)
                }

                else -> {
                    exchange.json("""{"service":"$service","owner":"$SUBJECT"}""")
                }
            }
        }

        private fun signed(
            audience: List<String>,
            claims: JWTClaimsSet.Builder.() -> JWTClaimsSet.Builder,
        ): String {
            val now = Instant.now()
            val payload =
                JWTClaimsSet
                    .Builder()
                    .issuer(issuer)
                    .subject(issuerSubject)
                    .issueTime(Date.from(now))
                    .expirationTime(Date.from(now.plusSeconds(900)))
                    .claims()
                    .build()
            val jws =
                JWSObject(
                    JWSHeader.Builder(JWSAlgorithm.RS256).keyID(signingKey.keyID).build(),
                    Payload(payload.toJSONObject() + ("aud" to audience)),
                )
            jws.sign(RSASSASigner(signingKey))
            return jws.serialize()
        }

        @JvmStatic
        @DynamicPropertySource
        fun properties(registry: DynamicPropertyRegistry) {
            mapOf(
                "spring.data.redis.host" to { redis.host },
                "spring.data.redis.port" to { redis.firstMappedPort },
                "bff.issuer" to { issuer },
                "bff.user-service-base-url" to { issuer },
                "bff.social-service-base-url" to { "http://127.0.0.1:${socialServer.address.port}" },
                "bff.content-service-base-url" to { "http://127.0.0.1:${contentServer.address.port}" },
                "bff.community-service-base-url" to { "http://127.0.0.1:${communityServer.address.port}" },
                "bff.signing-jwk" to { keyFile.toString() },
                "bff.browser-origin" to { ORIGIN },
                "bff.session-lifetime" to { "8h" },
                "bff.idle-timeout" to { "30m" },
                "bff.scopes" to { ALL_SCOPES.replace(' ', ',') },
                "bff.access-token-audience" to { "user-service" },
                "bff.post-logout-redirect-uri" to { "$ORIGIN/" },
            ).forEach { (name, supplier) -> registry.add(name) { supplier() } }
        }

        @JvmStatic
        @AfterAll
        fun stopServers() {
            listOf(issuerServer, socialServer, contentServer, communityServer).forEach { it.stop(0) }
            serverExecutor.shutdownNow()
            Files.deleteIfExists(keyFile)
        }
    }
}

private data class Stub(
    val status: Int,
    val type: String,
    val body: String,
    val chunked: Boolean = false,
    val etag: String? = null,
    val location: String? = null,
) {
    fun applyHeaders(exchange: HttpExchange) {
        if (location != null) exchange.responseHeaders.set("Location", location)
        if (etag != null) exchange.responseHeaders.set("ETag", etag)
    }
}

private data class Received(
    val service: String,
    val method: String,
    val path: String,
    val query: String?,
    val token: String,
    val audience: List<String>,
    val forbiddenHeaders: List<String>,
    val contentType: String?,
    val ifMatch: String?,
    val idempotencyKey: String?,
    val body: String,
)

private fun form(data: String): Map<String, String> =
    data.split('&').associate {
        val (name, value) = it.split('=', limit = 2)
        name to URLDecoder.decode(value, Charsets.UTF_8)
    }

private fun HttpExchange.json(
    body: String,
    status: Int = 200,
    mediaType: String = "application/json",
    chunked: Boolean = false,
) {
    val bytes = body.toByteArray()
    responseHeaders.set("Content-Type", mediaType)
    sendResponseHeaders(status, if (chunked) 0 else bytes.size.toLong())
    responseBody.use { it.write(bytes) }
}

private fun ResultActions.expectProblem(
    statusCode: Int,
    code: String,
    path: String,
): ResultActions =
    andExpect(status().`is`(statusCode))
        .andExpect(content().contentTypeCompatibleWith("application/problem+json"))
        .andExpect(jsonPath("$.type").value("urn:team-jegl:problem:${code.lowercase().replace('_', '-')}"))
        .andExpect(jsonPath("$.status").value(statusCode))
        .andExpect(jsonPath("$.instance").value(path))
        .andExpect(jsonPath("$.code").value(code))
        .andExpect(jsonPath("$.traceId").value(matchesPattern("[0-9a-f]{32}")))
        .andExpect(header().string("Cache-Control", "no-store"))
