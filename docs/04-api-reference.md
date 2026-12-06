# 04. API Usage & Endpoint Reference

All authenticated routes accept either:
- **Browser BFF Session Cookie (`HttpOnly`):** Requires `X-CSRF-Token` header on `POST`, `PUT`, `PATCH`, and `DELETE` requests (except `CSRF_EXEMPT_PATHS`).
- **Programmatic Bearer Token:** `Authorization: Bearer <access_token>`. Empty or malformed `Authorization` headers always return `401 Unauthorized` without cookie fallback or CSRF bypass.

---

## Health & Frontend Portal

| Method | Path | Auth | Behavior |
| --- | --- | --- | --- |
| `GET` | `/health` | None | Returns `{"status": "healthy"}`. |
| `GET` | `/` | None | Returns [`app/static/index.html`](../app/static/index.html) when `Accept` includes `text/html`; otherwise `{"status": "healthy"}`. |
| `GET` | `/static/*` | None | Serves static frontend assets (`app.js`, `auth.js`, `styles.css`, `index.html`). |

---

## Authentication, MFA & Invitations (`/auth`)

| Method | Path | Auth / CSRF | Description |
| --- | --- | --- | --- |
| `GET` | `/auth/session` | Session cookie | Returns `{ authenticated, needs_refresh, expires_at, expires_in, refresh_interval_seconds, csrf_token, user }` or `{ authenticated: false }`. Never returns tokens. |
| `POST` | `/auth/login/password` | None (CSRF exempt) | Body: `{ username, password }`. Signs in via Cognito `USER_PASSWORD_AUTH`; returns BFF session metadata or `{ authenticated: false, challenge, challenge_id, username }`. |
| `POST` | `/auth/login/new-password` | None (CSRF exempt) | Body: `{ username, challenge_id, new_password }`. Completes `NEW_PASSWORD_REQUIRED` (activates `PENDING` invited user atomically); returns BFF session or follow-up `SOFTWARE_TOKEN_MFA` challenge. |
| `POST` | `/auth/login/mfa` | None (CSRF exempt) | Body: `{ username, challenge_id, code }` (`^[0-9]{6}$`). Completes `SOFTWARE_TOKEN_MFA` and creates BFF session. |
| `GET` | `/auth/login` | None | Redirects to Cognito Hosted UI (`COGNITO_CALLBACK_URL`). |
| `GET` | `/auth/login/entra` | None | Redirects to Cognito Hosted UI with `identity_provider=MicrosoftEntraID`. |
| `GET` | `/auth/login/google` | None | Redirects to Cognito Hosted UI with `identity_provider=Google`. |
| `GET` | `/auth/callback` | OAuth `state` | Validates OAuth state & access token JWT; creates BFF session (`ACTIVE` user), blocks `INACTIVE`/`PENDING` (`403`), or stores temporary `sso_pending` session for first-time SSO. Redirects browsers (`text/html`) to `/`. |
| `POST` | `/auth/refresh` | Cookie + CSRF | Single-flight BFF token refresh (`REFRESH_TOKEN_AUTH`); verifies `sub` and DynamoDB `ACTIVE` status; clears session (`401`) if expired/revoked. |
| `POST` | `/auth/logout` | Cookie + CSRF | Best-effort Cognito `RevokeToken`, deletes server `BFFSession`, clears session cookie, returns `{ message, authenticated: false, cognito_logout_url }`. |
| `GET` | `/auth/logout` | None | Non-mutating; returns `405 Method Not Allowed` with `Allow: POST`. |
| `POST` | `/auth/invite/login` | None (CSRF exempt) | Body: `{ username, temporary_password }`. Set `X-Auth-Mode: bff` for BFF session/challenge mode; otherwise returns challenge/tokens JSON. |
| `POST` | `/auth/invite/complete` | None (CSRF exempt) | Body: `{ username, challenge_id?, session?, new_password }`. Completes invitation password challenge and activates user. |
| `POST` | `/auth/invite/mfa` | None (CSRF exempt) | Body: `{ username, challenge_id?, session?, code }`. Completes MFA after invitation password setup and activates user. |
| `POST` | `/auth/invite/activate` | Bearer | Activates `PENDING` user matched by verified token `sub`. |
| `POST` | `/auth/mfa/setup` | Auth + CSRF (if cookie) | Calls `associate_software_token`; returns `{ message, secret, otpauth_uri }`. |
| `POST` | `/auth/mfa/verify` | Auth + CSRF (if cookie) | Body: `{ code }` (`6` digits). Verifies TOTP, enables TOTP MFA in Cognito, and updates `bff_session.mfa_enabled`. |
| `GET` | `/auth/me` | `require_permission("profile:read")` | Returns `{ user_id, email, tenant_id, role }`. |
| `GET` | `/auth/profile` | Authenticated `ACTIVE` user | Returns `{ message, user }`. |
| `GET` | `/auth/jwt-test` | Authenticated `ACTIVE` user | Returns `{ message, user }`. |
| `GET` | `/auth/admin-test` | `require_permission("tenant:manage")` | Returns `{ message, user }`. |

---

## Enterprise SSO (`/sso`)

| Method | Path | Auth / CSRF | Description |
| --- | --- | --- | --- |
| `POST` | `/sso/auto-provision` | `sso_pending` session + CSRF | Consumes `request.session["sso_pending"]` (`purpose="sso_auto_provision"`), validates `EnterpriseIdentityMappings` & tenant status, rejects duplicate subs (`409`), cross-tenant subs (`403`), or existing emails (`409`), atomically provisions user with forced role `BASIC`, `COGNITO_SUB_LOCK`, and `SSO_USER_AUTO_PROVISIONED` audit, and always clears `sso_pending` in `finally`. |

---

## Tenants (`/tenants`)

| Method | Path | Auth / CSRF | Description |
| --- | --- | --- | --- |
| `POST` | `/tenants/` | `require_platform_admin` + CSRF (if cookie) | Body (`extra="forbid"`): `{ name (2..120), plan ("BASIC"\|"PRO"\|"ADVANCED"\|"ENTERPRISE") }`. Generates server-side `tenant_id` (`uuid4`). |
| `GET` | `/tenants/{tenant_id}` | Authenticated (`ACTIVE`) | Returns tenant item if `tenant_id == current_user["tenant_id"]` or `is_platform_admin`. Returns `403` for cross-tenant requests, `400` if blank ID, `404` if missing. |

---

## Users & Audit Logs

| Method | Path | Auth / CSRF | Description |
| --- | --- | --- | --- |
| `GET` | `/users/me` | Authenticated (`ACTIVE`) | Returns `{ user_id, email, tenant_id, role, status: "ACTIVE", authenticated: true, mfa_enabled }`. |
| `POST` | `/users` | `require_permission("users:create")` + CSRF (if cookie) | Body (`extra="forbid"`): `{ email, role ("BASIC"\|"PRO"\|"ADVANCED"\|"ADMIN") }`. `ADVANCED`/`ADMIN` require `roles:assign`. Creates Cognito user, writes `PENDING` DynamoDB record (rolling back Cognito on failure), and logs `USER_INVITED`. |
| `GET` | `/tenants/{tenant_id}/users` | `require_permission("users:read")` | Enforces same-tenant (`403`) + `ACTIVE` tenant. Paginates `tenant_id-email-index` and excludes `COGNITO_SUB_LOCK` items. |
| `PATCH` | `/users/{user_id}/deactivate` | `require_permission("users:update")` + CSRF (if cookie) | Rejects `SUB#`/lock records (`404`), cross-tenant (`403`), missing `cognito_username` (`400`). Atomically sets `INACTIVE` + `USER_DEACTIVATED` in DynamoDB (`500` on failure), then disables Cognito (`502` + `USER_COGNITO_DISABLE_FAILED` audit on failure). |
| `PATCH` | `/users/{user_id}/activate` | `require_permission("users:update")` + CSRF (if cookie) | Rejects `SUB#`/lock records (`404`), cross-tenant (`403`), missing `cognito_username` (`400`). Enables Cognito (`502` on failure), then atomically sets `ACTIVE` + `USER_ACTIVATED` (`500` on failure, no audit). |
| `GET` | `/tenants/{tenant_id}/audit-logs` | `require_permission("audit:read")` | Query params: `limit` (`1..100`, default `20`), `next_token` (strictly validated Base64 JSON `{tenant_id, event_id}`). Returns newest-first logs + `next_token`. |

---

## Feature Flags (`/features`)

| Method | Path | Auth / CSRF | Description |
| --- | --- | --- | --- |
| `GET` | `/features/admin/stale` | `require_platform_admin` | Paginated scan returning `DEPRECATED`, `EXPIRED`, and `INVALID_EXPIRY` flags. |
| `GET` | `/features/admin` | `require_platform_admin` | Query params: `status?`, `owner?`, `scope_type?`. Filtered paginated inventory scan. |
| `GET` | `/features/{flag_key}` | Authenticated (`ACTIVE`) | Evaluates flag for caller's `tenant_id`, `user_id`, and `app.config.APP_ENV`. Fails closed (`false`). |
| `PUT` | `/features/{flag_key}` | `require_platform_admin` + CSRF (if cookie) | Body: `scope_type`, `scope_value?`, `enabled`, `rollout_percentage? (0..100)`, `description?`, `owner?`, `expires_at? (tz-aware)`, `status?`. Rejects updating `REMOVED` (`409`). Atomically saves flag + `FEATURE_FLAG_UPDATED` diff audit. |
| `POST` | `/features/{flag_key}/remove` | `require_platform_admin` + CSRF (if cookie) | Query params: `scope_type`, `scope_value?`. Requires prior status `PENDING_REMOVAL`; atomically transitions to `REMOVED` + `FEATURE_FLAG_REMOVED` audit (`409` on conditional conflict). |
