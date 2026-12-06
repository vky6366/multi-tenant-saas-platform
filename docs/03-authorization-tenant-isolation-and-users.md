# 03. Tenant Isolation, RBAC, User Lifecycle, Audit & Feature Flags

## 1. Authentication Dependencies & Tenant Isolation

[`app/auth/dependencies.py`](../app/auth/dependencies.py) provides a single unified resolver (`_resolve_token_and_claims`) supporting Bearer JWTs and BFF session cookies:

- **Identity source of truth:** After cryptographic JWT validation, every protected route looks up the user in DynamoDB (`get_user_by_cognito_sub(claims["sub"])`) and requires `user.get("status") == "ACTIVE"`.
- **Legacy `get_current_user()`:** Delegates directly to `get_current_user_from_token` so no route can trust unvalidated or stale `request.session["user"]` data.
- **Tenant isolation guarantees:**
  - `tenant_id` is always derived from the authenticated DynamoDB `User` record — never from client payloads.
  - `POST /tenants/` generates `tenant_id = str(uuid4())` server-side and requires `require_platform_admin`.
  - `GET /tenants/{tenant_id}` requires `tenant_id == current_user["tenant_id"]` unless `current_user["is_platform_admin"]` is `True` (returns `403` on cross-tenant access).
  - Tenant user management (`/users`, `/tenants/{tenant_id}/users`, `/users/{user_id}/activate`, `/users/{user_id}/deactivate`) and tenant audit logs (`/tenants/{tenant_id}/audit-logs`) verify both tenant ownership (`403` on cross-tenant access) and tenant status (`ACTIVE`).

---

## 2. RBAC & Platform Admin Separation

[`app/auth/permissions.py`](../app/auth/permissions.py) defines immutable (`frozenset`) role-to-permission mappings:

| Role | Granted Permissions |
| --- | --- |
| `BASIC` | `profile:read` |
| `PRO` | `profile:read`, `reports:read` |
| `ADVANCED` | `profile:read`, `reports:read`, `reports:export` |
| `ADMIN` | `profile:read`, `reports:read`, `reports:export`, `users:read`, `users:create`, `users:update`, `audit:read`, `tenant:manage`, `roles:assign` |
| Unknown roles | Empty `frozenset()` (deny-by-default) |

**Separation from Platform Admin:**
- Tenant `ADMIN` privileges operate strictly inside the admin's own tenant.
- Platform-level endpoints (`POST /tenants/`, `PUT /features/{flag_key}`, `POST /features/{flag_key}/remove`, `GET /features/admin`, `GET /features/admin/stale`, cross-tenant `GET /tenants/{tenant_id}`) require `PlatformAdmins` membership in the verified Cognito access token's `cognito:groups` claim **plus** an `ACTIVE` DynamoDB user record (`require_platform_admin`). Tenant `ADMIN`s without `PlatformAdmins` group membership receive HTTP `403`.

---

## 3. User Invitation, Lifecycle & Cognito Identity Locks

### Invitation Flow (`PENDING -> ACTIVE`)
1. Tenant `ADMIN` calls `POST /users` (`UserCreate` uses `ConfigDict(extra="forbid")`, `role` checked against `roles:assign` for `ADVANCED`/`ADMIN`).
2. Cognito account is created via `create_cognito_user` (without pre-setting `email_verified=true`).
3. DynamoDB `User` record is created with `status="PENDING"` (`ConditionExpression="attribute_not_exists(user_id)"`). If DynamoDB write fails, Cognito creation is rolled back via `delete_cognito_user`.
4. Only after DynamoDB succeeds is `USER_INVITED` written to `AuditLogs`.
5. When the invited user signs in via `/auth/invite/login` -> `/complete` -> `/mfa` (or `/auth/login/new-password` / `/auth/invite/activate`), `_activate_invited_user` calls `activate_invited_user_with_audit` (`TransactWriteItems`), atomically verifying `#status = PENDING AND cognito_sub = :sub`, setting `status="ACTIVE"`, recording `activated_at` and `invitation_accepted_at`, and putting the `USER_INVITATION_ACCEPTED` audit record.

### Admin Activation & Deactivation
- **`PATCH /users/{user_id}/deactivate`:**
  1. Verifies target user exists, is not a lock record, belongs to `current_user["tenant_id"]`, and has `cognito_username`.
  2. Executes `deactivate_user_with_audit` (`TransactWriteItems` atomically sets `status="INACTIVE"` and logs `USER_DEACTIVATED`). If this fails, Cognito is untouched and HTTP `500` is returned.
  3. Calls `cognito_client.admin_disable_user`. If Cognito fails, DynamoDB remains `INACTIVE` (blocking API/BFF authorization immediately), logs a best-effort `USER_COGNITO_DISABLE_FAILED` (`result="FAILURE"`) audit event, and returns HTTP `502` so the operation can be safely retried.
- **`PATCH /users/{user_id}/activate`:**
  1. Verifies user, tenant ownership, non-lock status, and `cognito_username` (`400` if missing).
  2. Enables Cognito user (`admin_enable_user`; returns `502` on failure without changing DynamoDB).
  3. Calls `activate_user_with_audit` (`TransactWriteItems` sets `status="ACTIVE"` and logs `USER_ACTIVATED`; returns `500` on failure with no audit record created).

### Enterprise SSO Auto-Provisioning & `COGNITO_SUB_LOCK` Isolation
- `POST /sso/auto-provision` reads identity exclusively from `request.session["sso_pending"]` (`purpose == "sso_auto_provision"`), validates active `EnterpriseIdentityMappings` (`auto_provision is True`) and active tenant, blocks duplicate Cognito subs (`409`), cross-tenant subs (`403`), and pre-existing tenant emails (`409`), forces `role="BASIC"` (ignoring `mapping["default_role"]`), and calls `provision_sso_user_with_audit`.
- `provision_sso_user_with_audit` writes **three** items in one `TransactWriteItems` call:
  1. Lock sentinel: `{"user_id": f"SUB#{cognito_sub}", "locked_user_id": user_id, "item_type": "COGNITO_SUB_LOCK", "created_at": timestamp}` (`ConditionExpression="attribute_not_exists(user_id)"`).
  2. Ordinary `User` record (`status="ACTIVE"`, `role="BASIC"`).
  3. `AuditLogs` record (`SSO_USER_AUTO_PROVISIONED`).
- `request.session.pop("sso_pending", None)` runs in `finally:` on both success and failure.
- **Lock Isolation:** [`is_cognito_sub_lock`](../app/database/dynamodb.py) and guards in [`app/routes/users.py`](../app/routes/users.py) guarantee that `SUB#...` / `COGNITO_SUB_LOCK` records are excluded from paginated `get_user_by_cognito_sub`, `get_user_by_cognito_username`, and `GET /tenants/{tenant_id}/users`, and return HTTP `404` on `/users/{user_id}/activate` and `/deactivate`.

---

## 4. Audit Logging & Pagination

- **Atomic writes ([`app/services/audit.py`](../app/services/audit.py)):** Critical user/flag mutations bundle their `AuditLogs` `Put` into the same `dynamodb_client.transact_write_items` call with `attribute_not_exists(#tenant_id) AND attribute_not_exists(#event_id)`.
- **Paginated Retrieval (`GET /tenants/{tenant_id}/audit-logs` in [`app/routes/audit.py`](../app/routes/audit.py)):**
  - Enforces `audit:read` permission, exact `tenant_id` match (`403`), and `ACTIVE` tenant status (`403`).
  - Queries newest-first (`ScanIndexForward=False`, `Limit` 1..100).
  - Strictly validates `next_token` (Base64 URL-safe JSON dict with exact keys `{"tenant_id", "event_id"}`, non-blank strings, and `last_key["tenant_id"] == tenant_id`), returning `400` on malformed/tampered tokens or DynamoDB `ValidationException`, and `500` on other DynamoDB `ClientError`s.

---

## 5. Feature Flag Design

Implemented in [`app/services/feature_flags.py`](../app/services/feature_flags.py) and [`app/routes/features.py`](../app/routes/features.py):

- **Resolution hierarchy:** `TENANT#<tenant_id>` > `ENV#<APP_ENV>` > `GLOBAL`. When `environment` is omitted, defaults to `app.config.APP_ENV` (fail-closed `"production"` default).
- **Fail-closed checks:** Returns `False` if missing, `enabled` is not `bool`, `status != "ACTIVE"`, timezone-naive or expired `expires_at`, invalid/out-of-range `rollout_percentage`, or missing `tenant_id`/`user_id` for partial rollouts (`0 < rollout < 100`).
- **Deterministic rollout bucketing:** `int(sha256(f"{tenant_id}:{flag_key}:{user_id}")[:8], 16) % 100`.
- **Managed Lifecycle:**
  - `PUT /features/{flag_key}` (`require_platform_admin`) atomically saves flag + `FEATURE_FLAG_UPDATED` diff audit (`tenant_id="PLATFORM"`). Blocks modifying `REMOVED` flags (`409`).
  - `POST /features/{flag_key}/remove` requires prior `status == "PENDING_REMOVAL"` and executes conditional atomic removal (`#status = :expected_status`), mapping `ConditionalCheckFailed` / `TransactionCanceledException` to `409 Conflict` and other errors to `500`.
  - `GET /features/admin` (filtered inventory) and `GET /features/admin/stale` (deprecated, expired, invalid expiry) use paginated DynamoDB scans and require `require_platform_admin`.
