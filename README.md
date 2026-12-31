# web-bff

Phase 06의 웹 세션 및 로그인 서비스. Java 25와 Redis가 필요하다.

## 릴리스

- main에 있는 커밋에 `vX.Y.Z` 태그를 push하면 `release.yml`이 기존 CI를 다시 실행하고, 통과한 실행 JAR을 GitHub Release에 올립니다. 형식이 다르거나 main에 없는 커밋의 태그, 이미 릴리스(초안 포함)가 있는 태그는 실패하며 덮어쓰지 않습니다.
- 게시 job은 초안을 만들기 직전, 공개 직전, 공개 직후에 원격 태그가 빌드한 커밋을 가리키는지 확인하고 다르면 실패합니다. 공개 전에 실패하면 초안이 남으므로 사람이 확인해 지웁니다. 공개 후 확인이 실패하면 먼저 실제 릴리스 상태(공개 여부, 태그가 가리키는 커밋, 파일)를 확인합니다. 파일 잠금(Immutable Releases)을 켠 뒤에는 릴리스를 지워도 같은 태그 이름을 다시 쓸 수 없으므로 새 버전으로 복구합니다. 확인과 게시 사이의 짧은 틈은 코드로 막을 수 없으며, 저장소의 태그 보호 규칙(태그 수정·삭제 금지)으로 막습니다. 이 규칙은 별도로 설정해야 합니다.
- 올리는 파일은 `web-bff.jar`, `web-bff.jar.sha256`, 버전·커밋 SHA·SHA-256을 기록한 `web-bff.release.json`입니다. 받은 디렉터리에서 `sha256sum --check --strict web-bff.jar.sha256`으로 확인합니다.
- PR의 CI는 같은 파일을 만들어 검사하고 workflow artifact `release-web-bff`로 3일간 보관합니다. 릴리스는 만들지 않습니다.
- 저장소와 릴리스는 공개입니다. `scripts/release-package.sh`는 JAR의 리소스가 커밋된 `src/main/resources`와 다르거나 예상하지 않은 파일이 있으면 실패합니다.

## 런타임 설정

기동 시 Auth의 OIDC discovery와 검증을 마쳐야 요청을 받습니다. 첫 조회는 즉시 수행합니다. 연결 거절이나 연결·응답 시간 초과가 발생하면 실패 시점부터 1초 후 다시 시도합니다. TLS 검증 실패, issuer 불일치, HTTP 오류나 잘못된 메타데이터는 재시도하지 않고 `OIDC discovery failed`와 원인을 남깁니다.

첫 조회를 시작할 때부터 **총 60초**를 허용합니다. 단조 시계로 조회와 대기 시간을 함께 계산합니다. 한도에 도달하면 진행 중인 조회를 취소하고 `OIDC discovery timed out`으로 기동을 중단합니다. 만료 시각과 그 이후에 완료된 결과는 받지 않습니다. 만료 직전에 Auth가 준비되어도 다음 조회와 검증까지 마칠 시간이 없으면 실패합니다.

R-18의 29.08초는 지연 재현에 사용한 기준값입니다. 실제 BFF 첫 조회와 Auth 준비 사이의 시차와 편차는 확인되지 않았습니다. 연결이 즉시 거절되는 경우 기존 30초 한도에서는 29초 조회 후 다음 기회가 없어 실패할 수 있습니다. 60초 한도는 29.08초에 재시도 한 주기(1초)를 더하고도 약 29.92초를 남겨 기동 편차, 스케줄링 지연과 응답 처리 시간을 흡수하도록 정했습니다. Compose 기동 순서에 의존하지 않습니다.

| 환경 변수 | 값 |
| --- | --- |
| `BFF_ISSUER` | auth-service의 공개 OIDC issuer URL |
| `BFF_BROWSER_ORIGIN` | HTTPS 브라우저 origin, 경로와 끝 슬래시 제외 |
| `BFF_POST_LOGOUT_REDIRECT_URI` | 같은 출처의 OP에 등록된 로그아웃 후 이동 URL |
| `BFF_SIGNING_JWK` | 시크릿 저장소가 마운트한 비공개 RS256 RSA JWK 파일 경로 |
| `BFF_SCOPES` | 등록된 사용자 스코프. `openid`와 적어도 하나의 audience 매핑 스코프 필요 |
| `BFF_ACCESS_TOKEN_AUDIENCE` | 로그인용 Access Token에 반드시 포함되어야 하는 대상. 요청 스코프의 audience 매핑과 일치해야 함 |
| `BFF_SESSION_LIFETIME` | 로그인 이후 절대 수명 |
| `BFF_IDLE_TIMEOUT` | Redis 세션 유휴 타임아웃 |
| `SPRING_DATA_REDIS_URL` | 환경에서 주입하는 Redis 연결 URL |
| `BFF_CLIENT_ID` | OP에 등록된 client ID. 기본값 `web-bff` |
| `BFF_USER_SERVICE_BASE_URL` | user-service의 HTTP(S) origin. 경로·쿼리 없이 지정 |
| `BFF_SOCIAL_SERVICE_BASE_URL` | 선택. social-service의 HTTP(S) origin. 지정하면 `BFF_SCOPES`에 `social.relationship:read`·`social.relationship:write`가 있어야 기동한다 |
| `BFF_COMMUNITY_SERVICE_BASE_URL` | 선택. community-service의 HTTP(S) origin. 지정하면 `BFF_SCOPES`에 `community.space:read`와 `community.space:write`가 필요하다 |
| `BFF_TRUSTED_PROXIES` | 선택. BFF에 직접 연결하는 프록시의 IP·CIDR 목록(쉼표 구분). 프록시 뒤에 배포하면 지정한다. [요청 제한](#가입이메일-인증-요청-제한) 참고 |
| `BFF_CONTENT_SERVICE_BASE_URL` | 선택. content-service의 HTTP(S) origin. 지정하면 `BFF_SCOPES`에 `content.catalog:read`·`content.catalog:write`가 있어야 기동한다 |

OP에는 BFF 공개 키의 JWKS URL과 `<BFF_BROWSER_ORIGIN>/api/v1/auth/callback`을 등록한다.
유휴·절대 수명과 운영 URL/스코프는 환경별 값이다. Redis 접근은 BFF로 제한한다.

## 브라우저 가입 및 이메일 인증

먼저 같은 출처에서 `GET /api/v1/session`을 호출한다. 익명 세션 쿠키와 응답의
`csrfToken`을 사용해 아래 요청에 `X-CSRF-Token`을 보낸다. 로그인 상태에서는 두 요청을 거부한다.
브라우저가 보낸 Origin이 설정값과 같아야 한다. Origin이 없으면 `Sec-Fetch-Site: same-origin`이 필요하다.

| 요청 | JSON 본문과 추가 헤더 | 성공 |
|---|---|---|
| `POST /api/v1/registrations` | `{"email":"user@example.invalid","password":"…","locale":"ko-KR"}`, `Idempotency-Key`에 소문자 UUID v7 | 202 `{"status":"VERIFICATION_PENDING"}` |
| `POST /api/v1/email-verifications` | `{"token":"…"}` | 204, 본문 없음 |

두 요청은 쿼리 없이 `application/json`으로 전송한다. 본문 상한은 4096바이트다.
공통 계약과 Auth 구현의 공통 범위로 이메일은 최대 254자, 비밀번호는 최대 128자(최솟값은 Auth 정책),
인증 토큰은 16~128자다. BFF는 locale을 검증하고 Auth의 `POST /api/v1/accounts`에는 이메일과
비밀번호만 전달한다. 현재 Auth는 locale을 저장하지 않는다. 인증 페이지는 메일 링크에서 토큰을 읽자마자
`history.replaceState`로 URL에서 제거한다. 프록시와 분석 도구에도 쿼리, 인증 헤더와 본문을 기록하지 않는다.

가입 입력을 변경하면 새 키를 사용한다. 같은 익명 세션의 같은 키로 접수된 202는 Redis에 하루 동안
성공 표시와 요청의 HMAC만 남겨 재사용한다. 같은 키로 이메일·비밀번호·locale 중 하나라도 다른 요청이 오면
Auth를 호출하지 않고 422 `IDEMPOTENCY_KEY_MISMATCH`로 거부한다. HMAC에는 세션과 멱등 키도 넣어 같은 입력끼리 연결되지 않게 한다.
저장 형식이나 서명 키가 달라 비교할 수 없는 값은 접수나 불일치로 단정하지 않고 503으로 거부한다. 처리 중에는 최대 30초간 중복 요청을 막는다. 429는 `Retry-After`를 따른다.
잘못된 입력은 400, CSRF·출처 거부는 403, 의존성 오류는 503이다.

### 가입·이메일 인증 요청 제한

아래 제한을 모두 적용한다. 가입과 이메일 인증은 카운터를 따로 써서 서로 막지 않는다. 재발송 API는 없으며,
같은 이메일로 다시 가입을 요청하면 가입 제한에 포함된다.

| 제한 | 환경 변수(`_LIMIT` 횟수, `_WINDOW` 시간) | 기본값 | 근거 |
|---|---|---|---|
| 세션별. 가입과 인증에 각각 적용 | `BFF_REGISTRATION_SESSION_LIMIT`, `BFF_REGISTRATION_SESSION_WINDOW` | 10회/1분 | 기존 값 유지 |
| 가입, 이메일 주소별 | `BFF_REGISTRATION_EMAIL_LIMIT`, `BFF_REGISTRATION_EMAIL_WINDOW` | 5회/1시간 | 오타 수정과 재시도는 허용하고 한 주소에 메일이 몰리는 것을 막는다 |
| 가입, 접속 출처별 | `BFF_REGISTRATION_SOURCE_LIMIT`, `BFF_REGISTRATION_SOURCE_WINDOW` | 30회/1시간 | 회사·학교·통신사 NAT의 여러 사용자를 고려하되 전체 상한의 10%로 제한한다 |
| 가입 메일 발송 전체 | `BFF_REGISTRATION_TOTAL_LIMIT`, `BFF_REGISTRATION_TOTAL_WINDOW` | 300회/1시간 | 하루 최대 7,200건. 실측값이 아닌 시작값이므로 메일 발송 한도와 예상 가입량에 맞춰 조정한다 |
| 인증, 접속 출처별 | `BFF_VERIFICATION_SOURCE_LIMIT`, `BFF_VERIFICATION_SOURCE_WINDOW` | 60회/10분 | 메일을 보내지 않으므로 가입보다 넉넉하게 두고 Auth 부하만 제한한다 |

횟수는 1~1,000,000, 시간은 1초~1일이다. 단위 없는 시간은 초로 읽는다. 범위를 벗어나거나 형식이 틀리면 기동하지 않는다.

- 이메일은 Auth와 같이 앞뒤 공백을 제거하고 소문자로 바꿔 센다. 이메일과 접속 출처는 `BFF_SIGNING_JWK`에서 파생한 키로
  HMAC-SHA-256을 계산해 Redis 키로만 쓰고, 원문은 저장하거나 로그에 남기지 않는다. 모든 인스턴스가 같은 JWK를 써야
  카운터를 공유한다. JWK를 교체하면 카운터가 새로 시작된다.
- 가입의 출처·이메일·전체 카운터는 Redis Lua 스크립트 하나로 확인하고 올린다. 하나라도 한도에 닿으면 셋 다 올리지 않으므로
  거부된 요청은 전체 상한을 소모하지 않는다. Auth로 보내지 않는 멱등 재사용 응답도 이 세 카운터에 포함하지 않는다.
- 전체 상한은 실제 발송 수가 아니라 Auth로 보내는 가입 요청 수를 센다. Auth가 실패하거나 메일을 보내지 않은 요청도 포함한다.
- 시간 창은 첫 요청부터 고정된다. 거부된 요청이 창을 늘리지 않는다. 창 경계에서는 짧은 시간에 한도의 두 배까지 통과할 수 있다.
- 어느 제한이든 429 `RATE_LIMITED`와 `Retry-After: 60`으로 응답이 같다. Auth의 결과와 무관하게 요청 수만 세므로 계정 존재 여부를
  드러내지 않는다. `Retry-After`는 고정값이라 1시간 창에서는 60초 뒤에도 429일 수 있다. 어떤 제한인지는 서버 로그의 `limit=`에만 남는다.
- Redis 오류로 셀 수 없으면 Auth를 호출하지 않고 503 `DEPENDENCY_UNAVAILABLE`로 거부한다.
- 새 카운터는 값과 만료를 한 명령으로 만든다. 만료가 없는 카운터를 발견하면 값은 유지하고 설정된 시간 창만큼 만료를 건다.
- 올리기 전에 모든 카운터의 형식과 값을 검사한다. 잘못된 값이 있으면 어떤 카운터도 올리지 않고 위와 같은 503으로 거부한다.
  잘못된 값에 만료가 없으면 시간 창만큼 만료를 걸어, 그 뒤에는 새로 센다.
- Redis 스크립트는 롤백되지 않는다. 검사를 통과한 뒤 쓰기 도중 Redis가 실패하면 일부 카운터만 올라갈 수 있다. 이때 요청은 거부되고,
  올라간 값은 해당 시간 창이 끝나면 사라진다.

접속 출처는 BFF에 직접 연결한 주소다. IPv6는 /64 단위로 묶고, IPv4가 매핑된 IPv6 주소는 IPv4로 센다.
`BFF_TRUSTED_PROXIES`에 쉼표로 구분한 IP나 CIDR을 지정하면, 그 주소에서 온 요청만 `X-Forwarded-For`의 **맨 끝** 주소를 출처로 쓴다.
맨 끝 값이 없거나 IP 주소가 아니면(포트가 붙은 값 포함) 앞의 값을 보지 않고 프록시 주소로 센다. 앞의 값은 클라이언트가 보낸 것일 수 있다.
호스트 이름, `/0`, 호스트 비트가 남은 CIDR(예: `10.0.0.1/8`)은 기동을 거부한다.

- 신뢰 프록시에는 BFF에 직접 연결하는 프록시의 주소만 최소 범위로 지정한다. 그 프록시는 클라이언트 주소를 `X-Forwarded-For`에
  덮어쓰거나 맨 끝에 붙여야 한다. 앞단이 여러 단계면 BFF 바로 앞 프록시가 실제 클라이언트 주소를 확인해 맨 끝에 넣어야 한다.
- `BFF_TRUSTED_PROXIES`를 비워 두면 전달 헤더를 무시한다. 이때 BFF가 프록시 뒤에 있으면 모든 사용자가 한 주소로 보여
  **서비스 전체의 가입이 출처별 한도(기본 1시간 30회)로 제한된다.** 제한을 끄는 대신 더 엄격하게 동작하는 쪽을 택했다.
  기동 로그에 경고를 남긴다. 프록시가 `X-Forwarded-For`를 비워 보내는 경우도 같다. 배포 전에 프록시와 이 값을 함께 설정한다.
- BFF가 실제 연결 주소를 봐야 하므로 `server.forward-headers-strategy`는 `none`이어야 한다. 다른 값이나
  `server.tomcat.remoteip.*` 헤더 설정이 있으면 기동하지 않는다.

Auth의 `web-bff` 클라이언트에는 서비스 전용 `auth.account:register`가 필요하다.
사용자용 `BFF_SCOPES`에 넣으면 기동을 거부한다. BFF가 private_key_jwt로 client_credentials를 요청하고
서명, 발급자, 만료, 대상(auth-service), 클라이언트, 단일 스코프 및 roles 부재를 검사한다.

## 현재 세션 로그아웃

`BFF_SCOPES`와 Auth의 사용자 스코프에 `auth.session:manage`가 필요하다.
로그인 후 다시 받은 CSRF 헤더로 `POST /api/v1/auth/logout`을 호출한다.
BFF는 로컬 세션을 먼저 폐기하고 잠금을 푼다. 이어서 검증된 사용자 토큰의 sid로
`DELETE /api/v1/sessions/{sid}`를 호출해 Auth의 해당 로그인까지 폐기한다.
Auth가 활성 refresh grant를 조회하므로 RFC 7009 폐기 요청은 그 뒤에 수행한다.

Auth의 204 확인 시 200과 `{"redirectTo":"<BFF_POST_LOGOUT_REDIRECT_URI>"}`를 반환한다.
공통 초안의 OP 종료 URL은 현재 Auth에서 ID 토큰을 요구하므로 서버에서 종료한 뒤 같은 출처로 직접 복귀한다.
스코프 누락이나 Auth 종료 미확인 시 로컬 로그아웃 후 503 `BFF_LOGOUT_INCOMPLETE`를 반환한다.
프론트는 세션을 다시 조회하고 이 경우 인증 서버 종료가 확인되지 않았음을 별도로 표시한다.

## OIDC Back-Channel Logout

auth-service에서 BFF client의 `auth.oauth.clients[<index>].back-channel-logout-uri`를
`https://<auth-service에서 접근 가능한 BFF 호스트>/api/v1/auth/backchannel-logout`으로 설정한다.
BFF는 OIDC discovery의 JWKS로 RS256 서명을 검증하고 기존 `BFF_ISSUER`와
`BFF_CLIENT_ID`를 사용한다. 발신 요청은 `application/x-www-form-urlencoded` 본문에
`logout_token`을 담는다. 등록된 URI는 리다이렉트 없이 응답해야 한다.

유효한 알림은 대상 세션이 없어도 200을 반환한다. 동일한 outbox ID(`jti`)는 Redis에
24시간 보관한다. 이미 처리된 ID의 유효한 알림은 세션을 다시 폐기하지 않고 200을 반환한다. 세션 폐기도 Redis에
기록하며, 기존 세션 쿠키가 다시 들어오면 해당 Spring Session을 제거한다.

Back-Channel Logout 알림을 처리할 때 Redis에 세션 폐기를 기록하지 못하면
HTTP 503 `DEPENDENCY_UNAVAILABLE`을 반환한다. 세션 요청에서 Redis로 폐기 여부를
확인하지 못해도 요청 처리를 중단하고 같은 코드의 HTTP 503 Problem을 반환한다(fail-closed).

`logout_token` 서명을 검증할 때 OP의 JWKS를 조회하지 못해도(연결 실패, 시간 초과, 오류 응답 등)
HTTP 503 `{"error":"DEPENDENCY_UNAVAILABLE"}`을 반환하고 세션을 폐기하지 않는다. 토큰이 유효한지 판단할 수 없으므로
400 `LOGOUT_TOKEN_INVALID`와 구분한다. JWKS 조회에 성공했지만 토큰의 서명 키가 없으면 400이다.

Back-Channel Logout 엔드포인트의 오류 본문은 Problem이 아니라 `application/json`의 `{"error": "<코드>"}`이다.
OAuth/OIDC 프로토콜 엔드포인트는 Problem 규약의 예외다. 유효하지 않은 `logout_token`에는 400 `LOGOUT_TOKEN_INVALID`를 반환한다.

## 공통 오류 응답

컨테이너의 내부 오류 디스패치는 원래 상태를 유지한 채 공통 Problem으로 응답한다. 외부에서 직접 부르는 `/error`는
계속 401·403으로 막는다. 접근 권한이 없는 경로와 메서드도 405가 아니라 기존처럼 401·403이다.

| 상태 | `code` | 비고 |
|---|---|---|
| 400 | `VALIDATION_FAILED` | 방화벽이 거부한 URL·메서드, 콜백의 잘못된 쿼리 인코딩. 로그인 쿼리는 `BFF_RETURN_TO_INVALID` |
| 405 | `METHOD_NOT_ALLOWED` | `Allow` 헤더 포함 |
| 406 | `NOT_ACCEPTABLE` | 로그아웃은 세션을 종료하기 전에 거부한다 |
| 415 | `UNSUPPORTED_MEDIA_TYPE` | 가입·이메일 인증의 잘못된 미디어 타입은 400 `VALIDATION_FAILED` |
| 500 | `INTERNAL_ERROR` | 하위 서비스의 500은 검증한 `code`·`type`·`traceId`를 유지한다 |

500은 자체 오류와 하위 오류 모두 `title`이 `Internal Server Error`이고 필수 6개 필드만 있다. 예외 메시지는 응답에 넣지 않는다.
처리되지 않은 예외는 로그에도 메시지와 스택 없이 고정 코드(`UNHANDLED_FAILURE` 등), 예외 클래스명, `traceId`만 남긴다.
응답 전송이 시작된 뒤의 실패는 연결을 끊어 본문이 불완전함을 알린다.

## 본인 프로필

`GET /api/v1/me/profile`과 `PATCH /api/v1/me/profile`은 user-service의
`/api/v1/profiles/me`에 연결한다. 단독 GET 계약은 `docs/contracts/my-profile.openapi.yaml`에 정의한다.
조합 조회 `GET /api/v1/me`의 계약은 별개다.
`BFF_SCOPES`에 조회용 `user.profile:read`와 수정용 `user.profile:write`를 등록하고,
발급된 Access Token이 user-service용 audience를 포함하도록 OP를 구성한다.

PATCH는 `application/merge-patch+json`, 선택적인 `If-Match`, 필수 `X-CSRF-Token`을 받는다.
브라우저 출처는 `Origin` 또는 Origin이 없는 경우 `Sec-Fetch-Site: same-origin`으로 검사한다.
성공 응답의 `ETag`를 전달하고 모든 응답에 `Cache-Control: no-store`를 적용한다.
하위 서비스 연결과 응답에는 각각 3초, 5초 제한을 적용한다. 연결·응답 실패는 503 Problem으로 반환한다.
user-service의 4xx(401 제외)·5xx Problem은 계약 형식에 맞으면 상태 코드, `code`, `traceId`를 유지해 전달하고, 맞지 않으면 503 `DEPENDENCY_UNAVAILABLE`로 바꾼다.
전달하는 Problem의 `title`은 상태별 고정 문구로 바꾸고 `detail`은 모두 제거한다. 4xx의 `errors`에는 `code`와 일반 필드 이름으로 된 `pointer`만 남긴다. 5xx에서는 `errors`도 제거하고
필수 필드(`type`, `title`, `status`, `instance`, `code`, `traceId`)만 전달한다. 이 규칙은 프로필·프로필 이미지·소셜·콘텐츠 경로에 똑같이 적용한다.
하위 서비스의 `Retry-After` 헤더는 전달하지 않는다.

Access Token 만료 30초 전 또는 최초 하위 401에서 토큰을 1회 갱신한다.
OP에 연결하지 못해 갱신 요청을 보내지 못했으면(연결 거부, 연결 시간 초과, DNS 조회 실패 등) 세션을 유지하고 503 `DEPENDENCY_UNAVAILABLE`을 반환한다.
그 밖에 OP와의 갱신이 실패하면 세션을 폐기하고 401 `BFF_SESSION_REQUIRED`를 반환한다. OP의 OAuth 오류(`invalid_grant`, `invalid_client` 등)와 5xx,
요청을 보낸 뒤의 연결 끊김·응답 시간 초과, 갱신한 토큰의 검증 실패가 여기에 해당한다.
요청을 보낸 뒤에는 OP가 refresh token을 이미 교체했을 수 있다. 이전 토큰을 다시 보내면 OP가 재사용으로 감지해 세션을 폐기하므로 재시도하지 않는다.
갱신된 토큰이 하위 서비스에서 다시 거부되면 세션을 유지하고 401 `BFF_SESSION_REQUIRED`를 반환한다.

### 세션 잠금과 503 처리

BFF는 같은 세션의 일반 요청을 직렬화하지 않는다. 유효한 Access Token으로 처리하는 요청은 읽기와 쓰기 모두
서로 겹쳐도 잠금 없이 병렬로 하위 서비스에 전달하며, BFF는 처리 순서를 보장하지 않는다.
Redis의 세션 잠금은 다음 두 경우에만 잡는다.

- 토큰 갱신: Access Token 만료까지 30초 이하로 남았거나 하위 서비스가 첫 401을 반환했을 때.
  잠금 안에서 최신 토큰을 다시 읽고 필요하면 갱신·저장한 뒤, 잠금을 풀고 하위 서비스를 호출한다.
- `POST /api/v1/auth/logout`: 로컬 세션을 폐기하는 동안. OP에 refresh token 폐기를 요청하기 전에 푼다.

잠금이 필요한 요청끼리 겹치면 나중 요청은 기다리지 않고 즉시 503을 받는다. 예를 들어 토큰 만료 직전에
요청 여러 개를 동시에 보내면 하나가 갱신하는 동안 나머지는 503을 받을 수 있다.

위 경로에서 503 `DEPENDENCY_UNAVAILABLE`이 나오는 원인은 크게 두 가지다.

1. 세션 잠금 충돌: 같은 세션의 다른 요청이 토큰을 갱신하거나 로그아웃하는 중이다.
2. 의존 서비스 장애: 하위 서비스의 연결 실패·시간 초과·잘못된 응답, Redis 오류, 토큰 갱신 중 OP 연결 실패 등이다.
   하위 서비스가 계약 형식의 503 `DEPENDENCY_UNAVAILABLE` Problem을 반환한 경우도 그대로 전달되므로 여기에 포함된다.

두 경우의 상태와 `code`가 같고 잠금 충돌에도 `Retry-After`가 없어 클라이언트는 둘을 구분할 수 없다.
잠금 충돌은 서버 로그에만 `reason=SESSION_LOCK_BUSY`로 남는다. 이와 별개로 이미지와 콘텐츠 목록의
동시 처리 한도를 넘은 503에는 `Retry-After: 1`이 붙는다.

클라이언트는 다음과 같이 호출한다.

- GET은 병렬로 보낸다. 503을 받으면 짧은 지연 뒤 횟수를 제한해 재시도하고, `Retry-After`가 있으면 따른다.
- 쓰기만 직렬화한다. 같은 세션의 쓰기는 앞 쓰기의 응답을 받은 뒤 다음 쓰기를 보낸다.
- 멱등이 아닌 쓰기는 503이나 하위 서비스에서 전달된 다른 5xx를 받아도 자동으로 재시도하지 않는다. 시간 초과라면 하위 서비스가 이미 처리했을 수 있으므로
  현재 상태를 다시 조회한 뒤 재시도 여부를 정한다.
- 변경 요청의 503은 처리 여부를 보장하지 않는다. 하위 서비스가 변경을 마친 뒤 BFF가 세션을 저장하지 못해도 503을 반환하므로,
  재시도하기 전에 반드시 현재 상태를 다시 조회한다.

세션 잠금은 2분 임대이고, 잡고 있는 동안 임대 시간의 3분의 1(40초)마다 백그라운드에서 다시 2분으로 늘린다.
OP에 갱신을 요청하기 직전과 갱신한 토큰을 저장할 때 잠금 소유권과 세션의 토큰 버전을 원자적으로 확인한다.
소유권을 잃었거나 버전이 다르면 갱신하거나 저장하지 않고 503을 반환하며, 그 사이 세션이 삭제됐으면 401 `BFF_SESSION_REQUIRED`를 반환한다.
OP에 갱신 요청을 보낸 뒤 결과를 저장하지 못한 세션은 같은 refresh token을 다시 보내지 않도록
다음 갱신 시도에서 폐기하고 401을 반환한다.

### 다른 사용자의 프로필 이미지

`GET /api/v1/profiles/{userId}/image`는 user-service의 같은 경로에 연결하고 `user.profile:read`를 사용한다.
`userId`가 소문자 UUID v7이 아니면 하위 호출 전에 400 `VALIDATION_FAILED`를 반환한다.
200 응답은 JPEG·PNG·WebP 원본 바이트를 최대 5 MiB까지 그대로 전달하고
`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Cross-Origin-Resource-Policy: same-origin`을 붙인다.
하위 400·403·404와 5xx Problem은 상태 코드, `code`, `traceId`를 유지한다. 계약 형식을 검사해 계약 필드만 남기고 `instance`를 브라우저 경로로 바꿔 전달한다.
비공개 이미지와 없는 이미지는 하위에서 같은 404이므로, 5xx와 마찬가지로 404에서도 원인을 담을 수 있는 `errors`를 제거한다.
형식이 맞지 않는 Problem(5xx 포함), 그 밖의 상태, 연결 실패·시간 초과·상한 초과는 503 `DEPENDENCY_UNAVAILABLE`이다.

이미지 GET은 BFF 인스턴스마다 동시 처리 한도 8건을 둔다(`bff.profile-image.max-concurrent`,
환경 변수 `BFF_PROFILE_IMAGE_MAX_CONCURRENT`). 한도를 넘으면 하위 호출 없이 즉시 503
`DEPENDENCY_UNAVAILABLE`과 `Retry-After: 1`을 반환한다. 슬롯은 응답을 다 쓸 때까지 유지한다.

## 소셜 관계와 콘텐츠 카탈로그

쿠키 세션 경로로 social-service와 content-service의 사용자 API를 중계한다. 브라우저 경로는
ai-team `contracts/common-platform/e1-v0.1.0`의 두 서비스 OpenAPI 경로와 같다.

| 서비스 | 경로 | 필요한 scope |
| --- | --- | --- |
| social-service | `GET /api/v1/me/following`(`state`, `cursor`, `limit`), `GET /api/v1/me/followers`, `GET /api/v1/me/follow-requests`, `GET /api/v1/me/blocks`(`cursor`, `limit`), `GET /api/v1/me/relationships/{userId}` | `social.relationship:read` |
| social-service | `PUT`·`DELETE /api/v1/me/following/{userId}`, `DELETE /api/v1/me/followers/{userId}`, `POST /api/v1/me/follow-requests/{userId}/approval`, `DELETE /api/v1/me/follow-requests/{userId}`, `PUT`·`DELETE /api/v1/me/blocks/{userId}` | `social.relationship:write` |
| content-service | `GET /api/v1/contents`(`query`, `categoryKey`, `tag`, `parentId`, `mine`, `page`, `size`, `sort`), `GET /api/v1/tags`(필수 `prefix`, 선택 `limit`) | `content.catalog:read` |
| content-service | `GET /api/v1/contents/{contentId}/children`(`page`, `size`) | `content.catalog:read` |
| content-service | `GET /api/v1/contents/{contentId}`, `GET /api/v1/categories`(`parentKey`, `page`, `size`) | `content.catalog:read` |
| content-service | `POST /api/v1/contents`(`application/json`, `Idempotency-Key`), `PATCH /api/v1/contents/{contentId}`(`application/merge-patch+json`, `If-Match`) | `content.catalog:write` |

하위 콘텐츠 조회는 [content-service PR #10](https://github.com/Team-JEGL/content-service/pull/10)의 선행 병합이 필요하다.
content-service는 조회 가능한 직계 하위 콘텐츠만 페이지로 반환하며, 부모가 없거나 조회 권한이 없으면 동일하게 404 `CONTENT_NOT_FOUND`를 반환한다.

이 scope 4개를 `BFF_SCOPES`와 auth-service 배포 설정의 `web-bff` `user-scopes`에 함께 등록한다.
auth-service는 이 scope에 audience `social-service`·`content-service`를 매핑한다.
BFF는 세션 Access Token의 `aud`에 해당 서비스가 있고 `scope`에 경로의 scope가 있을 때만 토큰을 보낸다.
조건이 맞지 않으면 하위 호출 없이 403 `BFF_FORBIDDEN`을 반환한다.

경로 변수(`userId`, `contentId`, `reviewId`)는 소문자 UUID v7이어야 하고, 계약에 있는 쿼리 파라미터와 헤더만 전달한다.
상태 변경 요청에는 프로필과 같은 Origin·`X-CSRF-Token` 검사를 적용한다. 쿠키나 CSRF 헤더는 하위로 보내지 않는다.
성공 응답은 JSON 객체만 전달하고 `ETag`와 content-service의 `Location`만 넘긴다.
하위 4xx(401 제외)와 5xx는 계약 Problem 스키마로 검사하고, 맞으면 상태 코드, `code`, `traceId`를 유지한다. 필드 타입·형식·길이가 맞고 `errors` 항목이 정확히 FieldError(`pointer`, `code`, `detail`)일 때만
계약 필드(`type`, `title`, `status`, `instance`, `code`, `traceId`, `errors`)를 위와 같이 정리해 전달하고, `detail`과 확장 필드는 버린다. 5xx에서는 `errors`도 버린다. 맞지 않으면 503이다.
형식이 맞지 않는 응답(5xx 포함), 세션 토큰이 섞인 응답, 연결 실패·시간 초과는 하위 세부 정보 없이 503 `DEPENDENCY_UNAVAILABLE`로 반환한다.
base URL을 지정하지 않은 서비스의 경로도 503을 반환한다. 토큰 갱신, 401 재시도, 세션 잠금과 503 처리는 프로필 경로와 같다.
관리자 경로(카테고리 관리, 검수)와 데스크톱 Bearer 경로는 열지 않는다.

### E4-01 좋아요와 후기 조회

`GET /api/v1/contents/{contentId}` 아래의 `/like`, `/reviews`, `/reviews/{reviewId}`는
`content.catalog:read`를 사용한다. 목록만 `page`와 `size`를 전달하고 값 검증은 content-service에 맡긴다.
후기 상세의 `ETag`와 열람자에게 보이는 목록 및 합계를 그대로 전달한다.

브라우저용 web-bff OpenAPI 초안에는 이 세 경로의 별도 UUID 오류 규정이 없다.
기존 BFF 중계 정책에 따라 경로에 매칭된 요청에서 소문자 UUID v7 형식이 틀리면 하위 호출 전에
400 `VALIDATION_FAILED`를 반환한다. content-service에 직접 요청하면 잘못된 ID도 404로 처리한다.
형식이 유효해도 없거나 숨겨진 후기, 다른 콘텐츠에 속한 후기는 하위 404 `CONTENT_REVIEW_NOT_FOUND`를 유지한다.

후기 목록의 200 응답은 최대 1,251,456바이트까지 읽는다. Jackson 3.1.8의 기본 UTF-8 출력에서
한 코드 포인트는 최대 4바이트이고 제어 문자의 JSON 이스케이프는 최대 6바이트다.
후기마다 본문 외에 UUID 3개, 작성자 유형, 공개 범위, 버전, 시각 2개, 키와 구분자에 512바이트를 잡고
페이지 외곽과 숫자 4개에 256바이트를 더했다. 계산식은 `100 × (2,000 × 6 + 512) + 256`이다.

콘텐츠 검색과 하위 콘텐츠 목록 GET의 200 응답은 최대 20,017,856바이트까지 읽는다.
content-service OpenAPI의 `ContentPage`는 최대 100건이다. 한 건의 설명, 제목과 원제, 태그,
외부 ID의 `id`, 속성 문자열은 합계 최대 `5,000 + 2 × 200 + 20 × 50 + 10 × 128 + 50 × 500 = 32,680`자다.
속성 숫자는 계약에 자릿수 제한이 없어 값마다 문자열과 같은 3,000바이트 이내로 가정한다.
건당 ASCII 속성 키(50 × 40), 제공자 키(10 × 40), 카테고리 키(40), UUID, 등록자, 상태, 버전,
날짜·시각과 JSON 키·구분자에 4,096바이트를 잡았다. 페이지 외곽을 포함한 계산식은
`100 × (32,680 × 6 + 4,096) + 256`이다.

내 공간 목록 `GET /api/v1/me/spaces`의 200 응답은 최대 1,471,200바이트까지 읽는다.
Community v0.2.0의 `MySpacePage`는 최대 100건이며 공간명 50자, 설명 1,000자, 페이지 커서 512자까지 허용한다.
한글 1,000자 설명만 100건이어도 UTF-8로 300,000바이트가 된다. 코드 포인트당 UTF-8은 최대 4바이트,
JSON 제어 문자 이스케이프는 6바이트, 보조 문자를 서로게이트 쌍으로 이스케이프하면 12바이트다.
건당 UUID 6개, 권한 열거값 최대 15개, 역할·상태, 시각 5개, 버전·인원수, 키와 구분자에 2,048바이트를 잡았다.
숫자와 시각은 서비스의 64비트 정수 범위와 소수점 이하 최대 9자리의 UTC 시각 직렬화를 가정한다.
페이지 외곽 256바이트를 더한 계산식은 `100 × ((50 + 1,000) × 12 + 2,048) + 512 × 12 + 256`이다.

다른 중계 성공 및 Problem 본문은 기존 256 KiB 제한을 유지한다. 길이 헤더가 없어도 상한보다
한 바이트까지만 더 읽고 초과하면 503으로 처리한다.

콘텐츠 검색·하위 콘텐츠 목록·내 공간 목록은 BFF 인스턴스마다 동시 처리 한도 4건을 공유한다.
세 경로를 합쳐 4건을 처리 중이면 추가 요청에 즉시 HTTP 503과 `Retry-After: 1`을 반환한다.
클라이언트는 1초 후 재시도할 수 있다. `bff.content-page.max-concurrent`는
환경 변수 `BFF_CONTENT_PAGE_MAX_CONCURRENT`로 재정의한다.

Tomcat 작업 스레드는 Spring Boot 4.2의 기본값인 최대 200개(`SERVER_TOMCAT_THREADS_MAX`),
최소 대기 10개(`SERVER_TOMCAT_THREADS_MIN_SPARE`)를 유지한다. 모든 경로가 이 풀을 쓰므로
큰 페이지를 처리하는 세 경로에 별도 한도를 둔다. 가장 큰 콘텐츠 페이지 200건이 동시에 상한까지 읽으면
본문만 약 3.73 GiB지만 4건은 `4 × 20,017,856 = 80,071,424`바이트(약 76.4 MiB)다.
프로필 이미지도 200건이 동시에 5 MiB를 읽으면 약 1,000 MiB이므로 별도 한도 8건을 둔다.
이미지 본문은 `8 × 5,242,880 = 41,943,040`바이트(40 MiB)이고, 두 한도를 합친 본문은
`80,071,424 + 41,943,040 = 122,014,464`바이트(약 116.4 MiB)다.

힙 초기값 512 MiB, 최대값 1 GiB를 시작점으로 권장한다. 최대 힙의 약 11.4%를 이 본문들이
차지하며 나머지는 `readNBytes` 임시 버퍼, Jackson JSON 트리, 응답 직렬화와 다른 요청에 쓴다.
이는 원문 기준 추정치다. 동시 처리 한도를 높이기 전에 부하 테스트로 힙 사용량과 GC를 확인하고
컨테이너 메모리에는 스레드 스택과 메타스페이스 등 힙 외 메모리도 포함한다.

`application.yml`의 힙 주석은 참고용이다. 실제 힙 크기는 JVM 시작 시 지정한다.
예를 들어 `./gradlew bootJar`로 빌드한 뒤 다음과 같이 실행한다.

```bash
java -Xms512m -Xmx1g -jar build/libs/web-bff-0.1.0-SNAPSHOT.jar
```

모의 서버 검증은 세션별 위임과 응답 보존을 다룬다. 실제 팔로우·차단 판정, DB 집계, 콘텐츠와 후기의
소속 검사, 페이지 값 검증은 content-service의 책임이며 이 테스트에서 실행하지 않는다.

`./gradlew build`는 Redis Testcontainers와 모의 OIDC 발급자 통합 테스트,
ktlint, detekt, Kover 커버리지 검사를 실행한다.

## Community 사용자 API (C2)

ai-team `community-v0.2.0`(4a7724f)과 community-service `contracts/openapi/community-service.openapi.yaml`(7436e10)의
1차 사용자 작업 23개를 같은 경로로 중계한다. 세션 토큰에 `community-service` audience와
GET은 `community.space:read`, POST·PATCH·DELETE는 `community.space:write`가 필요하다.
실제 발급 설정은 별도다. 주소는 경로·쿼리 없는 origin만 허용한다.

- 개설 요청·조회는 `/api/v1/space-openings`와 그 하위 ID 경로를 사용한다. 1차 동기 개설(201)의 상대 Location만 허용한다.
- `/api/v1/me/spaces`와 `/api/v1/spaces/{spaceId}` 아래의 공간 정보·상태 전환·정책·역할·멤버·가입 신청(`join-requests`)·초대를 지원한다.
- `/api/v1/me/space-invitations`에서 내 초대를 조회·거절·수락한다.
- 별도 모집 API는 두 계약에 없다. 관리자·접근 판정·내부 API·2차 하위 공간 및 외부 연동은 중계하지 않는다.
  공간별 역할과 가입 가능 여부는 community-service가 판정한다.
