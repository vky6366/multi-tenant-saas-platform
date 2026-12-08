import logging
import os
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.auth.csrf import CSRFMiddleware
from app.config import APP_ENV, APP_SESSION_SECRET
from app.routes import auth, tenants, users
from app.routes.audit import router as audit_router
from app.routes.features import router as features_router
from app.routes.sso import router as sso_router

STATIC_DIR = Path(__file__).resolve().parent / "static"
logging.basicConfig(level=logging.INFO)


def _build_allowed_hosts() -> list[str]:
    """Build strict TrustedHost allowlist without permitting wildcards."""
    hosts = [
        "multi-tenant-saas-platform-1-hzc9.onrender.com",
        "localhost",
        "127.0.0.1",
    ]
    render_host = (os.getenv("RENDER_EXTERNAL_HOSTNAME") or "").strip().lower()
    if render_host and render_host != "*" and render_host not in hosts:
        hosts.append(render_host)

    extra_hosts = os.getenv("ALLOWED_HOSTS") or ""
    for raw_host in extra_hosts.split(","):
        cleaned = raw_host.strip().lower()
        if cleaned and cleaned != "*" and "*" not in cleaned and cleaned not in hosts:
            hosts.append(cleaned)

    return hosts


app = FastAPI(
    title="Multi-Tenant SaaS Platform",
    version="1.0.0"
)

# Middleware execution order is outer-to-inner (last added runs first):
# TrustedHostMiddleware -> SessionMiddleware -> CSRFMiddleware -> routes
app.add_middleware(CSRFMiddleware)
app.add_middleware(
    SessionMiddleware,
    secret_key=APP_SESSION_SECRET,
    same_site="lax",
    https_only=APP_ENV == "production"
)
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=_build_allowed_hosts()
)

app.include_router(sso_router)
app.include_router(tenants.router)
app.include_router(users.router)
app.include_router(auth.router)
app.include_router(audit_router)
app.include_router(features_router)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/health")
def health_endpoint():
    return {"status": "healthy"}


@app.get("/")
def root(request: Request):
    accept = request.headers.get("accept", "")
    index_file = STATIC_DIR / "index.html"
    if "text/html" in accept and index_file.exists():
        return FileResponse(index_file)
    return {"status": "healthy"}
