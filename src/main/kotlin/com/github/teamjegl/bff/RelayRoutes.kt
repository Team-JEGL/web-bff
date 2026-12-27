package com.github.teamjegl.bff

import jakarta.servlet.http.HttpServletRequest
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher

/** Resource servers reached with the session's delegated user token; [audience] is the token `aud` each one checks. */
enum class RelayService(
    val audience: String,
) {
    COMMUNITY("community-service"),
    SOCIAL("social-service"),
    CONTENT("content-service"),
}

internal const val SOCIAL_READ = "social.relationship:read"
internal const val SOCIAL_WRITE = "social.relationship:write"
internal const val CATALOG_READ = "content.catalog:read"
internal const val CATALOG_WRITE = "content.catalog:write"

// Browser paths equal the resource-server paths in contracts/common-platform/e1-v0.1.0 (social-service and
// content-service OpenAPI 0.1.0-draft), whose servers note "외부 호출은 web-bff 경유".
internal const val FOLLOWING = "/api/v1/me/following"
internal const val FOLLOWING_USER = "/api/v1/me/following/{userId}"
internal const val FOLLOWERS = "/api/v1/me/followers"
internal const val FOLLOWER_USER = "/api/v1/me/followers/{userId}"
internal const val FOLLOW_REQUESTS = "/api/v1/me/follow-requests"
internal const val FOLLOW_REQUEST_USER = "/api/v1/me/follow-requests/{userId}"
internal const val FOLLOW_REQUEST_APPROVAL = "/api/v1/me/follow-requests/{userId}/approval"
internal const val RELATIONSHIP_USER = "/api/v1/me/relationships/{userId}"
internal const val BLOCKS = "/api/v1/me/blocks"
internal const val BLOCK_USER = "/api/v1/me/blocks/{userId}"
internal const val CONTENTS = "/api/v1/contents"
internal const val CONTENT_ID = "/api/v1/contents/{contentId}"
internal const val CONTENT_CHILDREN = "$CONTENT_ID/children"
internal const val TAGS = "/api/v1/tags"
internal const val CATEGORIES = "/api/v1/categories"
internal const val CONTENT_LIKE = "$CONTENT_ID/like"
internal const val CONTENT_REVIEWS = "$CONTENT_ID/reviews"
internal const val CONTENT_REVIEW = "$CONTENT_REVIEWS/{reviewId}"

internal const val SPACE_READ = "community.space:read"
internal const val SPACE_WRITE = "community.space:write"
internal const val OPENINGS = "/api/v1/space-openings"
internal const val OPENING = "/api/v1/space-openings/{openingId}"
internal const val MY_SPACES = "/api/v1/me/spaces"
internal const val SPACE = "/api/v1/spaces/{spaceId}"
internal const val SPACE_STATUS = "/api/v1/spaces/{spaceId}/status-transitions"
internal const val SPACE_POLICY = "/api/v1/spaces/{spaceId}/policy"
internal const val SPACE_ROLES = "/api/v1/spaces/{spaceId}/roles"
internal const val SPACE_MEMBERS = "/api/v1/spaces/{spaceId}/members"
internal const val SPACE_MEMBER = "/api/v1/spaces/{spaceId}/members/{userId}"
internal const val JOIN_REQUESTS = "/api/v1/spaces/{spaceId}/join-requests"
internal const val JOIN_REQUEST = "/api/v1/spaces/{spaceId}/join-requests/{joinRequestId}"
internal const val JOIN_APPROVAL = "/api/v1/spaces/{spaceId}/join-requests/{joinRequestId}/approval"
internal const val INVITATIONS = "/api/v1/spaces/{spaceId}/invitations"
internal const val INVITATION = "/api/v1/spaces/{spaceId}/invitations/{invitationId}"
internal const val MY_INVITATIONS = "/api/v1/me/space-invitations"
internal const val MY_INVITATION = "/api/v1/me/space-invitations/{invitationId}"
internal const val ACCEPT_INVITATION = "/api/v1/me/space-invitations/{invitationId}/acceptance"

internal const val DEFAULT_RESPONSE_BYTES = 256 * 1024

// Jackson UTF-8: up to six bytes per code point (escaped control character), plus fixed fields and page envelope.
internal const val REVIEW_PAGE_BYTES = 100 * (2000 * 6 + 512) + 256

// MySpacePage: escaped surrogate pairs, fixed space/membership fields, cursor and page envelope.
internal const val MY_SPACES_PAGE_BYTES = 100 * ((50 + 1000) * 12 + 2048) + 512 * 12 + 256

// Description, title and original title, tags, external IDs and attribute values. README details the overhead.
private const val CONTENT_TEXT_CHARS = 5000 + 2 * 200 + 20 * 50 + 10 * 128 + 50 * 500
internal const val CONTENT_PAGE_BYTES = 100 * (CONTENT_TEXT_CHARS * 6 + 4096) + 256

private val CURSOR_PAGE = setOf("cursor", "limit")
private val NUMBER_PAGE = setOf("page", "size")

/**
 * One contract operation: the method and path the browser calls, the delegated scope the forwarded token must carry,
 * the query parameters and request headers passed on, the request body type, and the success statuses accepted.
 */
internal data class RelayRoute(
    val operationId: String,
    val method: HttpMethod,
    val path: String,
    val service: RelayService,
    val scope: String,
    val success: Set<HttpStatus>,
    val query: Set<String> = emptySet(),
    val body: MediaType? = null,
    val requestHeaders: Set<String> = emptySet(),
    val maxSuccessBytes: Int = DEFAULT_RESPONSE_BYTES,
) {
    val matcher: PathPatternRequestMatcher = PathPatternRequestMatcher.withDefaults().matcher(method, path)
}

private val OK = setOf(HttpStatus.OK)
private val NO_CONTENT = setOf(HttpStatus.NO_CONTENT)

private fun social(
    operationId: String,
    method: HttpMethod,
    path: String,
    query: Set<String> = emptySet(),
): RelayRoute {
    val scope = if (method == HttpMethod.GET) SOCIAL_READ else SOCIAL_WRITE
    val success = if (method == HttpMethod.DELETE) NO_CONTENT else OK
    return RelayRoute(operationId, method, path, RelayService.SOCIAL, scope, success, query)
}

internal val RELAY_ROUTES: List<RelayRoute> =
    listOf(
        RelayRoute(
            "requestSpaceOpening",
            HttpMethod.POST,
            OPENINGS,
            RelayService.COMMUNITY,
            SPACE_WRITE,
            setOf(HttpStatus.CREATED),
            body = MediaType.APPLICATION_JSON,
            requestHeaders = setOf(IDEMPOTENCY_KEY),
        ),
        RelayRoute("getSpaceOpening", HttpMethod.GET, OPENING, RelayService.COMMUNITY, SPACE_READ, OK),
        RelayRoute(
            "listMySpaces",
            HttpMethod.GET,
            MY_SPACES,
            RelayService.COMMUNITY,
            SPACE_READ,
            OK,
            CURSOR_PAGE + "type",
            maxSuccessBytes = MY_SPACES_PAGE_BYTES,
        ),
        RelayRoute("getSpace", HttpMethod.GET, SPACE, RelayService.COMMUNITY, SPACE_READ, OK),
        RelayRoute(
            "updateSpace",
            HttpMethod.PATCH,
            SPACE,
            RelayService.COMMUNITY,
            SPACE_WRITE,
            OK,
            body = MediaType.parseMediaType(MERGE_PATCH),
            requestHeaders = setOf(HttpHeaders.IF_MATCH),
        ),
        RelayRoute(
            "changeSpaceStatus",
            HttpMethod.POST,
            SPACE_STATUS,
            RelayService.COMMUNITY,
            SPACE_WRITE,
            OK,
            body = MediaType.APPLICATION_JSON,
            requestHeaders = setOf(IDEMPOTENCY_KEY),
        ),
        RelayRoute("getSpacePolicy", HttpMethod.GET, SPACE_POLICY, RelayService.COMMUNITY, SPACE_READ, OK),
        RelayRoute(
            "updateSpacePolicy",
            HttpMethod.PATCH,
            SPACE_POLICY,
            RelayService.COMMUNITY,
            SPACE_WRITE,
            OK,
            body = MediaType.parseMediaType(MERGE_PATCH),
            requestHeaders = setOf(HttpHeaders.IF_MATCH),
        ),
        RelayRoute("listSpaceRoles", HttpMethod.GET, SPACE_ROLES, RelayService.COMMUNITY, SPACE_READ, OK),
        RelayRoute("listSpaceMembers", HttpMethod.GET, SPACE_MEMBERS, RelayService.COMMUNITY, SPACE_READ, OK, CURSOR_PAGE),
        RelayRoute("getSpaceMembership", HttpMethod.GET, SPACE_MEMBER, RelayService.COMMUNITY, SPACE_READ, OK),
        RelayRoute(
            "changeSpaceMemberRole",
            HttpMethod.PATCH,
            SPACE_MEMBER,
            RelayService.COMMUNITY,
            SPACE_WRITE,
            OK,
            body = MediaType.APPLICATION_JSON,
        ),
        RelayRoute("removeSpaceMember", HttpMethod.DELETE, SPACE_MEMBER, RelayService.COMMUNITY, SPACE_WRITE, NO_CONTENT),
        RelayRoute(
            "createSpaceJoinRequest",
            HttpMethod.POST,
            JOIN_REQUESTS,
            RelayService.COMMUNITY,
            SPACE_WRITE,
            setOf(HttpStatus.CREATED),
            requestHeaders = setOf(IDEMPOTENCY_KEY),
        ),
        RelayRoute(
            "listSpaceJoinRequests",
            HttpMethod.GET,
            JOIN_REQUESTS,
            RelayService.COMMUNITY,
            SPACE_READ,
            OK,
            CURSOR_PAGE + "status",
        ),
        RelayRoute("closeSpaceJoinRequest", HttpMethod.DELETE, JOIN_REQUEST, RelayService.COMMUNITY, SPACE_WRITE, NO_CONTENT),
        RelayRoute("approveSpaceJoinRequest", HttpMethod.POST, JOIN_APPROVAL, RelayService.COMMUNITY, SPACE_WRITE, OK),
        RelayRoute(
            "createSpaceInvitation",
            HttpMethod.POST,
            INVITATIONS,
            RelayService.COMMUNITY,
            SPACE_WRITE,
            setOf(HttpStatus.OK, HttpStatus.CREATED),
            body = MediaType.APPLICATION_JSON,
            requestHeaders = setOf(IDEMPOTENCY_KEY),
        ),
        RelayRoute(
            "listSpaceInvitations",
            HttpMethod.GET,
            INVITATIONS,
            RelayService.COMMUNITY,
            SPACE_READ,
            OK,
            CURSOR_PAGE + "status",
        ),
        RelayRoute("revokeSpaceInvitation", HttpMethod.DELETE, INVITATION, RelayService.COMMUNITY, SPACE_WRITE, NO_CONTENT),
        RelayRoute(
            "listMySpaceInvitations",
            HttpMethod.GET,
            MY_INVITATIONS,
            RelayService.COMMUNITY,
            SPACE_READ,
            OK,
            CURSOR_PAGE + "status",
        ),
        RelayRoute("declineSpaceInvitation", HttpMethod.DELETE, MY_INVITATION, RelayService.COMMUNITY, SPACE_WRITE, NO_CONTENT),
        RelayRoute("acceptSpaceInvitation", HttpMethod.POST, ACCEPT_INVITATION, RelayService.COMMUNITY, SPACE_WRITE, OK),
        social("listMyFollowing", HttpMethod.GET, FOLLOWING, CURSOR_PAGE + "state"),
        social("followUser", HttpMethod.PUT, FOLLOWING_USER),
        social("unfollowUser", HttpMethod.DELETE, FOLLOWING_USER),
        social("listMyFollowers", HttpMethod.GET, FOLLOWERS, CURSOR_PAGE),
        social("removeFollower", HttpMethod.DELETE, FOLLOWER_USER),
        social("listReceivedFollowRequests", HttpMethod.GET, FOLLOW_REQUESTS, CURSOR_PAGE),
        social("approveFollowRequest", HttpMethod.POST, FOLLOW_REQUEST_APPROVAL),
        social("rejectFollowRequest", HttpMethod.DELETE, FOLLOW_REQUEST_USER),
        social("getRelationshipStatus", HttpMethod.GET, RELATIONSHIP_USER),
        social("listMyBlocks", HttpMethod.GET, BLOCKS, CURSOR_PAGE),
        social("blockUser", HttpMethod.PUT, BLOCK_USER),
        social("unblockUser", HttpMethod.DELETE, BLOCK_USER),
        RelayRoute(
            "searchContents",
            HttpMethod.GET,
            CONTENTS,
            RelayService.CONTENT,
            CATALOG_READ,
            OK,
            NUMBER_PAGE + setOf("query", "categoryKey", "tag", "parentId", "mine", "sort"),
            maxSuccessBytes = CONTENT_PAGE_BYTES,
        ),
        RelayRoute("searchTags", HttpMethod.GET, TAGS, RelayService.CONTENT, CATALOG_READ, OK, setOf("prefix", "limit")),
        RelayRoute(
            "registerContent",
            HttpMethod.POST,
            CONTENTS,
            RelayService.CONTENT,
            CATALOG_WRITE,
            setOf(HttpStatus.CREATED),
            body = MediaType.APPLICATION_JSON,
            requestHeaders = setOf(IDEMPOTENCY_KEY),
        ),
        RelayRoute("getContent", HttpMethod.GET, CONTENT_ID, RelayService.CONTENT, CATALOG_READ, OK),
        RelayRoute(
            "listContentChildren",
            HttpMethod.GET,
            CONTENT_CHILDREN,
            RelayService.CONTENT,
            CATALOG_READ,
            OK,
            NUMBER_PAGE,
            maxSuccessBytes = CONTENT_PAGE_BYTES,
        ),
        RelayRoute(
            "updateContent",
            HttpMethod.PATCH,
            CONTENT_ID,
            RelayService.CONTENT,
            CATALOG_WRITE,
            OK,
            body = MediaType.parseMediaType(MERGE_PATCH),
            requestHeaders = setOf(HttpHeaders.IF_MATCH),
        ),
        RelayRoute("getContentLike", HttpMethod.GET, CONTENT_LIKE, RelayService.CONTENT, CATALOG_READ, OK),
        RelayRoute(
            "listContentUserReviews",
            HttpMethod.GET,
            CONTENT_REVIEWS,
            RelayService.CONTENT,
            CATALOG_READ,
            OK,
            NUMBER_PAGE,
            maxSuccessBytes = REVIEW_PAGE_BYTES,
        ),
        RelayRoute("getContentUserReview", HttpMethod.GET, CONTENT_REVIEW, RelayService.CONTENT, CATALOG_READ, OK),
        RelayRoute(
            "listCategories",
            HttpMethod.GET,
            CATEGORIES,
            RelayService.CONTENT,
            CATALOG_READ,
            OK,
            NUMBER_PAGE + "parentKey",
        ),
    )

internal const val IDEMPOTENCY_KEY = "Idempotency-Key"

/** The scopes each configured resource server needs in `BFF_SCOPES` so the issued session token can reach it. */
internal fun requiredScopes(service: RelayService): Set<String> = RELAY_ROUTES.filter { it.service == service }.map { it.scope }.toSet()

internal fun relayRoute(request: HttpServletRequest): Pair<RelayRoute, Map<String, String>>? =
    RELAY_ROUTES.firstNotNullOfOrNull { route ->
        route.matcher
            .matcher(request)
            .takeIf { it.isMatch }
            ?.let { route to it.variables }
    }
