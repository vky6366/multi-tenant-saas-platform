from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from app.routes.audit import router as audit_router
from app.config import APP_SESSION_SECRET
from app.routes import tenants, users, auth
from app.routes.sso import router as sso_router
from app.routes.features import router as features_router

app = FastAPI(
    title="Multi-Tenant SaaS Platform",
    version="1.0.0"
)

app.add_middleware(
    SessionMiddleware,
    secret_key=APP_SESSION_SECRET,
    same_site="lax",
    https_only=True
)

app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=[
        "multi-tenant-saas-platform-3.onrender.com",
        "localhost",
        "127.0.0.1"
    ]
)
app.include_router(sso_router)
app.include_router(tenants.router)
app.include_router(users.router)
app.include_router(auth.router)
app.include_router(audit_router)
app.include_router(features_router)

@app.get("/")
def health_check():
    return {"status": "healthy"}