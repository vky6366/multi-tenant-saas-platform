# 06. Security Controls, Known Limitations & Test Evidence

## 1. Implemented Security Controls Summary

- **JWT & Token Integrity:** Asymmetric `RS256` signature verification against Cognito JWKS, strict `iss`, `exp`, `iat`, `sub`, `token_use == "access"`, and `client_id` validation ([`app/auth/jwt.py`](../app/auth/jwt.py)). ID tokens and wrong-client tokens are rejected with `401`.
- **No Browser Token Exposure:** Cognito `AccessToken`, `IdToken`, `RefreshToken`, and challenge `Session` strings stay strictly server-side. No `localStorage`, `sessionStorage`, or `innerHTML` sinks exist in [`app/static/`](../app/static/).
- **Cookie & CSRF Defense:** Signed `HttpOnly`, `SameSite=lax`, `https_only=(APP_ENV == "production")` cookies paired with `CSRFMiddleware` (`X-CSRF-Token` verified via `secrets.compare_digest`). Empty or malformed `Authorization` headers do not bypass CSRF or fall back to cookies.
- **Non-Mutating GET Logout:** `GET /auth/logout` returns `405 Method Not Allowed`; `POST /auth/logout` enforces CSRF, revokes refresh token (best-effort), wipes tokens, deletes BFF session, and clears the cookie.
- **Tenant Isolation & RBAC Separation:** Tenant identity is sourced solely from `ACTIVE` DynamoDB `User` records. Platform Admin operations require `PlatformAdmins` group membership in verified JWT claims plus an `ACTIVE` DB record. Tenant `ADMIN`s cannot cross tenant boundaries or escalate to platform endpoints.
- **Atomic Transactions & Sentinel Isolation:** DynamoDB `TransactWriteItems` binds user invitation activation, admin activate/deactivate status updates, SSO provisioning + `SUB#<cognito_sub>` uniqueness locks, and feature flag mutations/removals with their `AuditLogs` entries. Lock records (`SUB#...` / `COGNITO_SUB_LOCK`) are filtered from queries/scans and return `404` on user routes.
- **Strict Input & Pagination Validation:** Extra Pydantic fields forbidden on tenant/user creation; Base64 `next_token` cursor keys validated strictly for exact key schema, non-blank strings, and matching `tenant_id`.
- **Safe Logging:** Zero token, secret, password, or MFA code logging across application routes.

---

## 2. Known Limitations

1. **In-Memory Single-Worker Session & Challenge Stores:**
   - [`BFFSessionStore` and `ChallengeStore`](../app/services/session_store.py) store sessions in process RAM. Multi-worker (`--workers > 1`) or multi-instance horizontal scaling is unsupported until migrated to DynamoDB TTL or Redis, and process restarts clear active browser logins.
2. **Cross-Service Eventual Consistency (Cognito vs DynamoDB):**
   - AWS does not provide distributed ACID transactions spanning Cognito and DynamoDB. `activate_user` and `deactivate_user` execute Cognito changes and DynamoDB atomic transactions sequentially: `deactivate_user` blocks DynamoDB + writes `USER_DEACTIVATED` first so authorization revokes immediately even if Cognito disable fails (`502` + `USER_COGNITO_DISABLE_FAILED` audit), while `activate_user` enables Cognito first and leaves DynamoDB `INACTIVE` on DynamoDB failure (`500` with no false audit). Both are safely retryable.
3. **TrustedHost Static Allowlist / No CORS Middleware:**
   - `TrustedHostMiddleware` in [`app/main.py`](../app/main.py) defaults to `multi-tenant-saas-platform-1-hzc9.onrender.com`, `localhost`, and `127.0.0.1` (extending via non-wildcard `RENDER_EXTERNAL_HOSTNAME` / `ALLOWED_HOSTS`). Cross-origin browser requests would require explicit `CORSMiddleware` configuration (same-origin SPA works without CORS).
4. **External Deployment Settings Outside Git:**
   - No `render.yaml` exists in the repository; Render worker concurrency, auto-deploy triggers, TLS, secret env vars, and AWS IAM policies live outside the repo.
5. **Pre-Existing Tracked Helper Script:**
   - `test_user_lookup.py` was already committed in `HEAD` prior to adding it to `.gitignore` (contains no secrets, only a dev helper query).
6. **External HTTP/S & Rate Limiting:**
   - No application-level rate limiting is implemented in FastAPI (`SlowAPI` / API Gateway / WAF / Render proxy limits would be needed for DDoS/brute-force defense beyond Cognito's built-in lockouts).

---

## 3. Test Execution & Verification Evidence

### Automated Offline Checks (Mocked AWS / Cognito / JWKS)
- **Syntax Compilation (`python -m compileall -q app tests`):** Passed (`exit code 0`).
- **Git Diff Whitespace/Markers (`git diff --check`):** Passed (`exit code 0`).
- **GitHub Actions YAML Validation (system Python `yaml.safe_load`):** Validated `.github/workflows/ci.yaml` (`name`, `on`, `permissions`, `jobs.validate`, `jobs.deployment-check`, `needs == 'validate'`, `if == "github.event_name == 'push' && github.ref == 'refs/heads/main'"`).
- **Complete Unit Test Suite (`python -m unittest discover -s tests -v`):** **59 tests ran, 59 passed, 0 failed, 0 skipped** (all mocked AWS/Cognito/JWKS):
  - `tests/test_audit_and_users.py`: 3 tests (audit pagination, malformed token 400s, deactivation failures, `COGNITO_SUB_LOCK` exclusion/404 handling, `activate_user` failures)
  - `tests/test_auth_lifecycle.py`: 15 tests (BFF login, MFA challenge, invite password change, refresh CSRF + concurrency single-flight, expired/revoked refresh cleanup, safe `POST` / `405` `GET` logout + revocation error resilience, MFA enrollment, dev vs prod refresh interval, tenant isolation, health/UI)
  - `tests/test_feature_flags.py`: 3 tests (priority `TENANT > ENV > GLOBAL`, `app.config.APP_ENV` default, expiry/status/rollout fail-closed, lifecycle & conditional `409` conflict)
  - `tests/test_invite_flow.py`: 12 tests (`SECRET_HASH`, atomic `PENDING -> ACTIVE` activation, concurrent activation idempotency, transaction rollback recovery, identity mismatch, MFA follow-up, safe logging)
  - `tests/test_jwt_and_csrf.py`: 2 tests (RS256 signature, `iss`, `exp`, `token_use`, `client_id`, missing claims; CSRF missing/invalid/valid, empty/malformed Bearer anti-bypass, valid Bearer bypass)
  - `tests/test_rbac.py`: 7 tests (`BASIC`, `PRO`, `ADVANCED`, `ADMIN`, unknown roles, role self-escalation prevention, Platform Admin separation)
  - `tests/test_sso_provisioning.py`: 9 tests (callback JWT claims-only identity, `userinfo` ignored, missing claims, inactive/pending blocking, forced `BASIC` role, concurrent `SUB#` lock uniqueness, audit rollback, session cleanup, OAuth state validation)
  - `tests/test_tenant_isolation.py`: 8 tests (`POST /tenants/` 401/403/200+validation, `GET /tenants/{tenant_id}` own vs cross-tenant 403 vs Platform Admin, atomic activation audit ordering, legacy `get_current_user` stale session rejection)

### Non-Destructive Development Environment Verification (`saas-dev`, `ap-south-1`)
- **Verified locally against ASGI app:** `GET /health` (`200`), `GET /` JSON (`200`), `GET /` HTML (`200 text/html; charset=utf-8`), `APP_ENV=dev`.
- **Verified live against AWS `saas-dev`:**
  - All 5 DynamoDB tables confirmed `ACTIVE`: `Tenants` (~4 items), `User` (~12 items, GSIs `tenant_id-email-index` & `cognito_sub-index`), `AuditLogs` (~18 items), `FeatureFlags` (~3 items), `EnterpriseIdentityMappings` (~1 item).
  - Cognito JWKS URL reachable (HTTP `200`).
  - Read-only `evaluate_feature_flag` against dev `FeatureFlags` returned `False` for disabled `advanced_analytics` and fail-closed `False` for nonexistent flags.
  - Cognito pool introspection (`DescribeUserPool` / `DescribeUserPoolClient`) returned `AccessDeniedException` on `saas-dev` IAM profile (confirms `saas-dev` IAM omits admin pool read permissions, so pool callback/logout URLs could not be read programmatically).
- **Hosted Render check (`https://multi-tenant-saas-platform-1-hzc9.onrender.com`):** Prior to updating `TrustedHostMiddleware`, live probes returned `400 Bad Request: Invalid host header` (confirming the updated code was deployed there and needs the `-1-hzc9.onrender.com` allowlist fix pushed).
- **Live Interactive Auth / Multi-User Flows (`NOT RUN`):** Password+MFA login, BFF cookie login, `/users/me`, CSRF logout, and dedicated two-tenant live isolation tests require real interactive test credentials and were **NOT RUN** (no credential files read or modified).
- **CI Execution (`NOT RUN`):** Local changes have not been pushed to GitHub; actual GitHub Actions runner execution will occur upon commit/push.
