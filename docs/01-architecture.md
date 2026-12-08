# 01. Architecture Overview & AWS Resource Inventory

## 1. Architecture Overview

The Multi-Tenant SaaS Platform is a Python 3.11 / FastAPI application backed by **AWS Cognito** (identity provider, MFA, federation, token issuance/revocation) and **Amazon DynamoDB** (tenants, users, uniqueness locks, audit logs, feature flags, and enterprise identity mappings).

It serves both:
1. **Interactive Browsers** via a Backend-for-Frontend (BFF) single-page application in [`app/static/`](../app/static/) using signed `HttpOnly` session cookies and `X-CSRF-Token` validation.
2. **Programmatic / API Clients** sending signed Cognito JWTs in `Authorization: Bearer <access_token>` headers.

### Request Pipeline & Middleware Stack

Requests traverse middleware in outer-to-inner execution order defined in [`app/main.py`](../app/main.py):

1. **`TrustedHostMiddleware`**: Restricts `Host` header to `multi-tenant-saas-platform-1-hzc9.onrender.com`, `localhost`, `127.0.0.1`, plus optional `RENDER_EXTERNAL_HOSTNAME` / `ALLOWED_HOSTS` (rejecting wildcards).
2. **`SessionMiddleware`**: Signs/verifies the `HttpOnly`, `SameSite=lax` cookie using `APP_SESSION_SECRET` with `https_only=(APP_ENV == "production")`.
3. **`CSRFMiddleware`**: Enforces `X-CSRF-Token` validation on cookie-authenticated `POST`, `PUT`, `PATCH`, and `DELETE` requests (exempting pre-auth entrypoints and valid non-empty Bearer requests).
4. **FastAPI Routers & Dependencies**: Enforces JWT signature/claims verification ([`app/auth/jwt.py`](../app/auth/jwt.py)), active DynamoDB user validation ([`app/auth/dependencies.py`](../app/auth/dependencies.py)), RBAC permissions ([`app/auth/permissions.py`](../app/auth/permissions.py)), and tenant ownership.

---

## 2. Architecture Diagrams

### Component Architecture

```mermaid
flowchart LR
    Browser["Browser SPA (app/static)"] -->|HttpOnly Cookie + X-CSRF-Token| MW
    Client["API Client"] -->|Authorization: Bearer JWT| MW

    subgraph API["FastAPI Application (Single Uvicorn Worker)"]
        MW["TrustedHost -> SessionMiddleware -> CSRFMiddleware"]
        Routes["Auth, SSO, Tenants, Users, Audit, Features"]
        AuthDep["JWT Verifier + Active User Resolver + RBAC"]
        Stores["BFFSessionStore & ChallengeStore (In-Memory)"]
        MW --> Routes
        Routes --> AuthDep
        Routes --> Stores
    end

    AuthDep -->|"JWKS (.well-known/jwks.json)"| Cognito["AWS Cognito User Pool"]
    Routes -->|"Auth / MFA / Admin User Ops / RevokeToken"| Cognito
    Routes -->|"boto3 + TransactWriteItems"| DDB["Amazon DynamoDB (ap-south-1)"]

    Cognito <-->|"OIDC / Federation"| IdPs["Microsoft Entra ID & Google"]
```

### BFF Authentication & Token Lifecycle Flow

```mermaid
sequenceDiagram
    participant U as Browser (app/static/auth.js)
    participant B as FastAPI BFF (/auth/*)
    participant S as BFFSessionStore (Server RAM)
    participant C as AWS Cognito
    participant D as DynamoDB (User Table)

    U->>B: POST /auth/login/password (username, password)
    B->>C: InitiateAuth(USER_PASSWORD_AUTH)
    alt MFA / New Password Challenge
        C-->>B: ChallengeName + Session
        B->>S: Store Cognito Session under random challenge_id
        B-->>U: { authenticated: false, challenge, challenge_id }
        U->>B: POST /auth/login/mfa or /new-password
        B->>C: RespondToAuthChallenge
    end
    C-->>B: AccessToken, IdToken, RefreshToken
    B->>B: verify_cognito_access_token(AccessToken)
    B->>D: Query User (cognito_sub-index, status == ACTIVE)
    B->>S: Create BFFSession (stores tokens server-side)
    B-->>U: Set-Cookie (HttpOnly sid) + { authenticated: true, csrf_token, expires_at }

    Note over U,B: Subsequent API calls use cookie + X-CSRF-Token (state-changing)
    U->>B: POST /auth/refresh + X-CSRF-Token
    B->>S: Acquire per-session lock
    B->>C: InitiateAuth(REFRESH_TOKEN_AUTH)
    B->>S: Update AccessToken / IdToken / RefreshToken
    B-->>U: { authenticated: true, expires_at, csrf_token }
```

---

## 3. AWS Resource Inventory

All DynamoDB tables reside in `AWS_REGION` (`ap-south-1` in development).

### DynamoDB Tables

| Table Name | Purpose | Keys & Global Secondary Indexes | Status in `saas-dev` |
| --- | --- | --- | --- |
| `Tenants` | SaaS tenant records (`tenant_id`, `name`, `plan`, `status`, `created_at`) | PK: `tenant_id` | `ACTIVE` |
| `User` | Tenant users **and** internal `SUB#<cognito_sub>` uniqueness lock records (`item_type="COGNITO_SUB_LOCK"`) | PK: `user_id`; GSIs: `cognito_sub-index`, `tenant_id-email-index` | `ACTIVE` |
| `AuditLogs` | Immutable security/lifecycle audit events per tenant (`tenant_id="PLATFORM"` for platform flags) | PK: `tenant_id`, SK: `event_id` (`<iso_timestamp>#<uuid4>`) | `ACTIVE` |
| `FeatureFlags` | Scoped feature flags (`GLOBAL`, `ENV#<env>`, `TENANT#<tenant_id>`) | PK: `flag_key`, SK: `scope_key` | `ACTIVE` |
| `EnterpriseIdentityMappings` | Maps verified `entra_tenant_id` to target `tenant_id`, `status`, and `auto_provision` policy | PK: `entra_tenant_id` | `ACTIVE` |

> [!NOTE]
> Lock sentinel items stored in the `User` table (`user_id = "SUB#<cognito_sub>"`, `item_type = "COGNITO_SUB_LOCK"`) do not represent user accounts and are excluded by [`is_cognito_sub_lock`](../app/database/dynamodb.py) across user lookups and tenant user listings.

### AWS Cognito Resources

- **User Pool (`COGNITO_USER_POOL_ID`):** Stores Cognito identities, TOTP MFA preferences, `PlatformAdmins` group membership (`cognito:groups` claim), and custom attributes (`custom:entra_tid` for Entra federation).
- **App Client (`COGNITO_CLIENT_ID` + `COGNITO_CLIENT_SECRET`):** Confidential app client computing `SECRET_HASH` on `USER_PASSWORD_AUTH`, `REFRESH_TOKEN_AUTH`, and challenge responses, plus `RevokeToken`.
- **Hosted UI / Identity Providers (`COGNITO_DOMAIN`):** Configured for Cognito Hosted UI, `MicrosoftEntraID`, and `Google` federated sign-in callbacks (`COGNITO_CALLBACK_URL`) and sign-out redirect (`COGNITO_LOGOUT_URI`).

### Credential Initialization

In [`app/database/dynamodb.py`](../app/database/dynamodb.py):
- When `RENDER` is set in the environment, `boto3.Session(region_name=AWS_REGION)` uses default AWS environment/instance credentials.
- Locally (when `RENDER` is unset), `boto3.Session(profile_name="saas-dev", region_name=AWS_REGION)` is used.
