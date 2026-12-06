# Multi-Tenant SaaS Platform

FastAPI multi-tenant SaaS backend and Backend-for-Frontend (BFF) portal built on AWS Cognito and Amazon DynamoDB, featuring strict tenant isolation, role-based access control (RBAC), TOTP MFA, atomic DynamoDB audit logging, environment-aware feature flags with deterministic rollouts, and enterprise SSO auto-provisioning.

## Documentation Index

| Document | Topics Covered |
| --- | --- |
| [Architecture & AWS Inventory](docs/01-architecture.md) | System overview, Mermaid architecture diagrams, DynamoDB schema, GSIs, Cognito setup |
| [Authentication, MFA, BFF & CSRF](docs/02-auth-bff-and-csrf.md) | Password/SSO/invite flows, TOTP MFA, `BFFSessionStore` & `ChallengeStore`, CSRF protection, single-worker constraint & Redis/DynamoDB TTL migration plan |
| [Tenant Isolation, RBAC, Audit & Feature Flags](docs/03-authorization-tenant-isolation-and-users.md) | `BASIC`/`PRO`/`ADVANCED`/`ADMIN` RBAC, `PlatformAdmins` separation, user lifecycle, `COGNITO_SUB_LOCK` handling, transactional audits, paginated logs, feature flags |
| [API Usage & Endpoint Reference](docs/04-api-reference.md) | Complete endpoint catalog, auth/CSRF rules, request/response shapes |
| [Setup, CI/CD & Deployment](docs/05-setup-deployment-and-operations.md) | Local development setup, environment variable reference (no secrets), GitHub Actions CI/CD, Render deployment & teardown |
| [Security Controls, Testing & Limitations](docs/06-security-testing-and-limitations.md) | Security posture, known limitations, mocked unit test evidence (59 tests), dev verification results |

## Architecture Summary

- **Backend-for-Frontend (BFF) Session & CSRF:** Cognito `AccessToken`, `IdToken`, and `RefreshToken` remain strictly on the server in [`app/services/session_store.py`](app/services/session_store.py). Browsers receive only an `HttpOnly`, signed, `SameSite=lax` cookie (`Secure` when `APP_ENV=production`) paired with `X-CSRF-Token` validation in [`app/auth/csrf.py`](app/auth/csrf.py).
- **Bearer API Support:** Programmatic clients sending valid `Authorization: Bearer <access_token>` headers bypass cookie CSRF checks; empty or malformed `Authorization` headers are rejected with HTTP `401` without falling back to session cookies.
- **Database & Cognito Integrity:** Critical state transitions (`USER_INVITED`, `USER_INVITATION_ACCEPTED`, `USER_ACTIVATED`, `USER_DEACTIVATED`, `SSO_USER_AUTO_PROVISIONED`, `FEATURE_FLAG_UPDATED`, `FEATURE_FLAG_REMOVED`) execute atomically inside DynamoDB via `transact_write_items`. Internal `SUB#<cognito_sub>` lock items are filtered out of user listings and rejected with HTTP `404` on user routes.
- **Single-Worker Note:** `BFFSessionStore` and `ChallengeStore` use in-process memory for the single-worker release candidate; multi-worker horizontal scaling requires migrating to DynamoDB TTL or Redis (see [Authentication, MFA, BFF & CSRF](docs/02-auth-bff-and-csrf.md)).

## Endpoint Quick Summary

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/` | Serves Authentication & Portal UI (`Accept: text/html`) or `{"status": "healthy"}` |
| `GET` | `/health` | Health check endpoint returning `{"status": "healthy"}` |
| `GET` | `/auth/session` | Returns BFF session metadata and `csrf_token` without exposing Cognito tokens |
| `POST` | `/auth/login/password` | Password sign-in (`USER_PASSWORD_AUTH`); creates BFF session or returns `challenge_id` |
| `POST` | `/auth/login/new-password` | Completes `NEW_PASSWORD_REQUIRED` challenge (activates invited `PENDING` users atomically) |
| `POST` | `/auth/login/mfa` | Completes `SOFTWARE_TOKEN_MFA` challenge and creates BFF session |
| `GET` | `/auth/login`, `/auth/login/entra`, `/auth/login/google` | Redirects to Cognito Hosted UI, Microsoft Entra ID, or Google SSO |
| `GET` | `/auth/callback` | Validates OAuth state + JWT claims, creates BFF session or temporary `sso_pending` session |
| `POST` | `/auth/refresh` | CSRF-protected single-flight token refresh via server-stored `RefreshToken` |
| `POST` | `/auth/logout` | CSRF-protected logout: best-effort Cognito `RevokeToken`, clears BFF session and cookie |
| `GET` | `/auth/logout` | Non-mutating; returns `405 Method Not Allowed` (`Allow: POST`) |
| `POST` | `/auth/invite/login`, `/complete`, `/mfa`, `/activate` | Invited user onboarding and atomic `PENDING -> ACTIVE` activation |
| `POST` | `/auth/mfa/setup`, `/auth/mfa/verify` | TOTP MFA enrollment and verification |
| `POST` | `/sso/auto-provision` | CSRF-protected first-time Entra SSO provisioning (forced `BASIC` role + atomic lock) |
| `GET` | `/users/me` | Authenticated user profile (`user_id`, `email`, `tenant_id`, `role`, `status`, `mfa_enabled`) |
| `POST` / `GET` / `PATCH` | `/tenants/...`, `/users/...`, `/features/...` | Platform Admin tenant & feature flag management, tenant-scoped user lifecycle, and paginated audit logs |

## Local Development & Verification

```bash
python -m compileall -q app tests
python -m unittest discover -s tests -v
uvicorn app.main:app --reload
```

- Set `APP_ENV=dev` in `.env` for local HTTP development (`https_only=False` on session cookies) and keep `APP_ENV=production` in production (`https_only=True`). Blank/unset `APP_ENV` defaults to `production`.
- Automated unit tests in `tests/` mock AWS Cognito, DynamoDB, and JWKS so no live AWS resources or user records are modified.
