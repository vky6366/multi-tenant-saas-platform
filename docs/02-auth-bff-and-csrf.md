# 02. Authentication, MFA, BFF Session & CSRF Design

## 1. JWT Verification

[`app/auth/jwt.py`](../app/auth/jwt.py) validates every Cognito access token (both Bearer headers and tokens stored inside a server-side `BFFSession`) via PyJWT + `PyJWKClient`:

- Downloads public signing keys from `https://cognito-idp.<AWS_REGION>.amazonaws.com/<COGNITO_USER_POOL_ID>/.well-known/jwks.json`.
- Enforces `RS256` signature verification and exact `iss` (`COGNITO_ISSUER`) match.
- Requires claims `exp`, `iat`, `sub`, `iss`, and `token_use`.
- Rejects ID tokens (`token_use != "access"`) with HTTP `401`.
- Enforces `claims["client_id"] == COGNITO_CLIENT_ID`, rejecting tokens from other app clients with HTTP `401`.

---

## 2. Authentication & MFA Flows

Implemented in [`app/routes/auth.py`](../app/routes/auth.py) and [`app/services/cognito.py`](../app/services/cognito.py):

### A. Password Sign-In & Challenges
1. `POST /auth/login/password` calls Cognito `InitiateAuth` (`USER_PASSWORD_AUTH` with HMAC-SHA256 `SECRET_HASH`).
2. If Cognito returns `NEW_PASSWORD_REQUIRED` or `SOFTWARE_TOKEN_MFA`, the server stores the opaque Cognito `Session` string inside `challenge_store` and returns only a random `challenge_id` to the browser — never exposing the Cognito challenge `Session` in the DOM.
3. Subsequent calls (`POST /auth/login/new-password`, `POST /auth/login/mfa`) consume (`pop`) the single-use `challenge_id`, verify username/challenge type match, and complete the challenge. If a `PENDING` invited user completes `NEW_PASSWORD_REQUIRED` (optionally followed by `SOFTWARE_TOKEN_MFA`), `_activate_invited_user` atomically activates their DynamoDB account and logs `USER_INVITATION_ACCEPTED`.

### B. Federated SSO & Hosted UI Callback
1. `GET /auth/login`, `GET /auth/login/entra`, and `GET /auth/login/google` redirect via Authlib to Cognito with OAuth `state` stored in the signed session.
2. `GET /auth/callback`:
   - Exchanges authorization code via Authlib (`authorize_access_token`) while preserving OAuth `state` CSRF validation.
   - Verifies the returned `access_token` via `verify_cognito_access_token()` and uses **only** verified JWT claims (`sub`, `email`, `custom:entra_tid`), ignoring `userinfo`.
   - Does not log or print tokens or write `.local_access_token`.
   - For `ACTIVE` existing users: creates a full BFF session (`auth_source="hosted_ui"`).
   - For `INACTIVE` or unrecognized non-`ACTIVE` DB statuses: clears any session and returns HTTP `403`.
   - For first-time SSO users (`db_user is None`): requires both `email` and `custom:entra_tid` claims, clears any existing BFF session, sets a CSRF token, and stores an isolated `request.session["sso_pending"]` payload (`purpose="sso_auto_provision"`) accepted **only** by `POST /sso/auto-provision`.

### C. TOTP MFA Enrollment
- `POST /auth/mfa/setup` calls `associate_software_token` and returns the secret + `otpauth://totp/...` URI for QR code setup.
- `POST /auth/mfa/verify` validates the 6-digit code (`^[0-9]{6}$`), calls `enable_totp`, and sets `bff_session.mfa_enabled = True` when operating inside a BFF session.

---

## 3. BFF Session Store & Refresh Lifecycle

### Backend Session Architecture ([`app/services/session_store.py`](../app/services/session_store.py))
- **`BFFSessionStore`:** Thread-safe (`threading.RLock`) in-memory store mapping random `sid` (`secrets.token_urlsafe(32)`) -> `BFFSession(sub, cognito_username, email, user_id, tenant_id, role, access_token, expires_at, refresh_token, id_token, mfa_enabled, lock)`. Default TTL is 7 days (`86400 * 7` seconds).
- **`ChallengeStore`:** Thread-safe short-lived (300s) single-use (`pop`) store for `NEW_PASSWORD_REQUIRED` and `SOFTWARE_TOKEN_MFA` challenges.
- **Session Cookie (`SessionMiddleware`):** Holds only `sid`, `csrf_token`, and minimal display metadata (`sub`, `email`, `entra_tid`). Signed via `itsdangerous` with `SameSite=lax`, `HttpOnly`, and `https_only=(APP_ENV == "production")`.
- **Single-Flight Token Refresh:**
  - Frontend (`AuthService.refreshSession` in [`app/static/auth.js`](../app/static/auth.js)) deduplicates concurrent refresh calls using `this._refreshPromise` and schedules proactive refresh ~60s before `expires_at` (or every `DEV_REFRESH_INTERVAL_SECONDS` exclusively when `APP_ENV == "dev"`).
  - Backend (`POST /auth/refresh`) acquires `bff_session.lock`, reuses tokens refreshed within 5s, verifies the refreshed JWT `sub` matches `current.sub`, re-checks DynamoDB `status == "ACTIVE"`, and clears the session (`401`) if Cognito returns an expired/revoked refresh token.
- **Safe Logout (`POST /auth/logout` vs `GET /auth/logout`):**
  - `GET /auth/logout` is strictly non-mutating (`405 Method Not Allowed`, `Allow: POST`).
  - `POST /auth/logout` (CSRF-protected) runs `_clear_bff_session`: performs best-effort `RevokeToken` against Cognito while the refresh token is still available, catches `(ClientError, BotoCoreError)` safely, wipes token fields from the in-memory `BFFSession` object, deletes `sid` from `session_store`, and calls `request.session.clear()`.

---

## 4. CSRF Protection ([`app/auth/csrf.py`](../app/auth/csrf.py))

`CSRFMiddleware` protects all `POST`, `PUT`, `PATCH`, and `DELETE` endpoints except pre-auth login/challenge entrypoints (`CSRF_EXEMPT_PATHS`).

- **Non-empty Bearer requests skip CSRF** only when `Authorization` matches `Bearer <non-empty-token>`.
- **Empty or malformed `Authorization` headers do NOT bypass CSRF** and are subsequently rejected with `401` by [`_resolve_token_and_claims`](../app/auth/dependencies.py).
- **Cookie-authenticated requests** (whenever `sid`, `user`, or `sso_pending` exists in `request.session`) must provide `X-CSRF-Token` matching `request.session["csrf_token"]` via `secrets.compare_digest`, or receive `403 {"detail": "CSRF validation failed"}`.

---

## 5. Single-Worker Release Constraint & Persistent Store Migration Design

### Current Decision (Release Candidate)
Render free/single-instance Python web services running `uvicorn app.main:app --host 0.0.0.0 --port $PORT` execute in a single worker process. Keeping `BFFSessionStore` and `ChallengeStore` in memory avoids introducing unverified distributed state changes right before release while preserving all thread locks and single-flight refresh guarantees.

**Constraints of the current in-memory store:**
1. Cannot run `--workers > 1` or horizontally scaled replicas without sticky sessions (other workers will not share `sid` or `challenge_id`).
2. Active browser sessions and in-flight challenge IDs reset on server restart or redeploy (users simply re-authenticate).

### Migration Design (Required Before Multi-Worker / Multi-Instance Scaling)
1. **Option A — DynamoDB with TTL (serverless AWS-native):**
   - Add table `Sessions` (`PK: session_id`, TTL attribute `ttl_epoch`) with KMS encryption at rest and `Challenges` (`PK: challenge_id`, TTL attribute `ttl_epoch`).
   - Implement conditional `delete` / `pop` (`ReturnValues="ALL_OLD"`) for single-use challenges and optimistic/distributed lock (`version` or short lease attribute via `ConditionExpression`) for `POST /auth/refresh` across workers.
2. **Option B — Managed Redis:**
   - Store JSON-encrypted session payloads keyed by `bff:sid:<sid>` (`EX <ttl>`) and `chal:<challenge_id>` (`GETDEL` for atomic single-use pop), using Redis `SET ... NX EX` for cross-worker single-flight refresh locking.
3. Preserve the existing `BFFSessionStore` / `ChallengeStore` Python interface so [`app/routes/auth.py`](../app/routes/auth.py) and [`app/auth/dependencies.py`](../app/auth/dependencies.py) require minimal changes.
