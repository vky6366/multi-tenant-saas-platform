# 05. Setup, Environment Variables, CI/CD & Deployment Guide

## 1. Local Development Setup

### Prerequisites
- Python 3.11+
- AWS CLI profile `saas-dev` configured for local non-Render execution (used in [`app/database/dynamodb.py`](../app/database/dynamodb.py) when `RENDER` is unset).
- Provisioned dev Cognito User Pool and 5 DynamoDB tables in `ap-south-1`.

### Steps
```bash
# 1. Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1   # Windows PowerShell
# source .venv/bin/activate    # Linux/macOS

# 2. Install runtime dependencies
pip install -r requirements.txt

# 3. Configure .env (never commit .env!)
# Set APP_ENV=dev, AWS_REGION, COGNITO_*, and a strong APP_SESSION_SECRET

# 4. Syntax check & offline mocked unit test suite
python -m compileall -q app tests
python -m unittest discover -s tests -v

# 5. Start local single-worker server
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Visit `http://localhost:8000/` in a browser for the BFF UI, or query `http://localhost:8000/health`.

---

## 2. Environment Variable Reference (Without Secrets)

| Variable | Required | Default | Purpose & Security Notes |
| --- | --- | --- | --- |
| `APP_ENV` | Recommended | `"production"` | Normalized lowercase in [`app/config.py`](../app/config.py); blank/unset defaults to `"production"`. Controls `SessionMiddleware` `https_only` (`True` when `"production"`), default `FeatureFlags` environment scope, and `get_dev_refresh_interval_seconds()` gating. Set to `dev` locally over HTTP and `production` on Render. |
| `APP_SESSION_SECRET` | **Yes** | None (raises `RuntimeError` if missing) | Secret signing key for Starlette `SessionMiddleware` cookies (`itsdangerous`). Must be high-entropy random string; never commit or reuse dev secret in prod. |
| `AWS_REGION` | **Yes** | None (`ap-south-1` fallback in `dynamodb.py`) | AWS region for Cognito issuer URL, JWKS URL, and `boto3` clients/tables (e.g., `ap-south-1`). |
| `COGNITO_USER_POOL_ID` | **Yes** | None | Target AWS Cognito User Pool ID (used for `iss`, JWKS URL, and admin operations). |
| `COGNITO_CLIENT_ID` | **Yes** | None | Target Cognito App Client ID (`client_id` claim validation, `SECRET_HASH`, OAuth Hosted UI). |
| `COGNITO_CLIENT_SECRET` | **Yes** | None | Confidential Cognito App Client secret used for HMAC `SECRET_HASH` and `RevokeToken`. Store only in `.env` / Render Environment Secrets. |
| `COGNITO_DOMAIN` | **Yes** (Hosted UI / Logout URL) | None | Full HTTPS Cognito Hosted UI domain base URL (no trailing slash). |
| `COGNITO_CALLBACK_URL` | **Yes** (Hosted UI / SSO) | None | Exact Registered OAuth callback URL (`https://<host>/auth/callback` or `http://localhost:8000/auth/callback`). |
| `COGNITO_LOGOUT_URI` | Recommended | Request scheme/host root `/` | Allowed Sign-out URL in Cognito App Client; returned in `POST /auth/logout` `cognito_logout_url`. |
| `DEV_REFRESH_INTERVAL_SECONDS` | Optional (`dev` only) | `None` | Forces faster proactive frontend refresh testing (minimum 5s). Ignored unconditionally whenever `APP_ENV != "dev"`. |
| `RENDER` | Production (Render) | Unset | Set to `1` on Render (Render also sets `RENDER` automatically). Instructs [`app/database/dynamodb.py`](../app/database/dynamodb.py) to use environment/IAM credentials instead of local `saas-dev` AWS CLI profile. |

---

## 3. CI/CD Pipeline ([`.github/workflows/ci.yaml`](../.github/workflows/ci.yaml))

The repository defines two workflow jobs triggered on `push` or `pull_request` to `main` (with least-privilege `permissions: contents: read`):

1. **`validate`** (runs on `ubuntu-latest`, Python 3.11, cached pip):
   - Installs `requirements.txt`.
   - Runs `python -m compileall -q app tests`.
   - Sets non-secret CI dummy environment variables (`RENDER="1"`, test pool/client IDs, `APP_SESSION_SECRET`) and runs `python -m unittest discover -s tests -v`.
2. **`deployment-check`** (`needs: validate`, `if: github.event_name == 'push' && github.ref == 'refs/heads/main'`):
   - Runs only after `validate` passes and only on pushes to `main`.
   - Sends `curl --fail --silent --show-error --max-time 30 --retry 6 --retry-delay 15 --retry-all-errors https://multi-tenant-saas-platform-1-hzc9.onrender.com/health` (allowing Render cold starts or post-push deployments to finish cleanly).

---

## 4. Render Deployment & Operations

### Single-Worker Start Command
Run FastAPI with **exactly one worker** while `BFFSessionStore` and `ChallengeStore` are in-process:
```bash
uvicorn app.main:app --host 0.0.0.0 --port $PORT
```
*(Do not set `--workers > 1` or `WEB_CONCURRENCY > 1` until `session_store.py` is migrated to DynamoDB TTL or Redis.)*

### Render Configuration Checklist
- **Allowed Hosts:** Ensure the deployed hostname matches [`app/main.py`](../app/main.py) `TrustedHostMiddleware` (`multi-tenant-saas-platform-1-hzc9.onrender.com`, or via `RENDER_EXTERNAL_HOSTNAME` / `ALLOWED_HOSTS`).
- **Environment Variables:** Set `APP_ENV=production`, `RENDER=1`, a dedicated production `APP_SESSION_SECRET`, `AWS_REGION`, Cognito settings, and AWS IAM credentials (`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` or IAM role) in Render's secret environment group. Do **not** set `DEV_REFRESH_INTERVAL_SECONDS`.
- **Cognito App Client URLs:** Verify Cognito Allowed Callback URLs include `https://multi-tenant-saas-platform-1-hzc9.onrender.com/auth/callback` and Allowed Sign-out URLs include `https://multi-tenant-saas-platform-1-hzc9.onrender.com/` (matching `COGNITO_LOGOUT_URI`).
- **Auto-Deploy Note:** Render Auto-Deploy settings live outside Git in the Render Dashboard. Because no `render.yaml` exists in the repo, verify manually in Render Dashboard that Auto-Deploy on `main` matches your release process (manual deploy vs auto-deploy after CI).

---

## 5. Deployment & Teardown Instructions

### Pre-Deployment Steps
1. Run `python -m compileall -q app tests` and `python -m unittest discover -s tests -v` locally.
2. Push approved commits to `main` (or open a PR first so `validate` runs cleanly).
3. Wait for GitHub Actions `validate` job to pass, deploy the new commit on Render (if manual deploy is enabled) or allow Render auto-deploy, and verify `GET /health` returns HTTP `200 {"status": "healthy"}` and `GET /` serves the UI cleanly.

### Safe Teardown (Development Only)
- **Local process:** Stop `uvicorn` (`Ctrl+C`) — all in-memory BFF sessions and challenge states are cleared immediately.
- **Render service:** Suspend or delete the web service from Render Dashboard and revoke its IAM credentials / `APP_SESSION_SECRET`.
- **AWS resources (dev cleanup only):** Remove test items from DynamoDB or delete dev stacks via AWS Console/IaC **only** after verifying the target account/region is development — never delete production tables (`AuditLogs`, `User`, `Tenants`, `FeatureFlags`, `EnterpriseIdentityMappings`) without approved backups.
