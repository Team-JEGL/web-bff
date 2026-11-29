# web-bff

Phase 06의 웹 세션 및 로그인 서비스. Java 25와 Redis가 필요하다.

## 런타임 설정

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

OP에는 BFF 공개 키의 JWKS URL과 `<BFF_BROWSER_ORIGIN>/api/v1/auth/callback`을 등록한다.
유휴·절대 수명과 운영 URL/스코프는 환경별 값이다. Redis 접근은 BFF로 제한한다.

로그아웃에서는 로컬 세션을 먼저 폐기하고 OP에 refresh token 폐기를 요청한다.
현재 auth-service의 OIDC 로그아웃 처리는 "id_token_hint"를 요구하며,
로그아웃 후 이동 URL 등록과 Back-Channel Logout 송신도 지원 범위에 포함되지 않았다.
토큰을 브라우저에 전달하지 않는 형태의 OP 로그아웃은 auth-service 연동 과제로 남는다.
토큰 갱신은 하위 서비스 호출을 도입할 때 적용한다.

`./gradlew build`는 Redis Testcontainers와 모의 OIDC 발급자 통합 테스트,
ktlint, detekt, Kover 커버리지 검사를 실행한다.
