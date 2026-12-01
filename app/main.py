from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.config import APP_SESSION_SECRET
from app.routes import tenants, users, auth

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

app.include_router(tenants.router)
app.include_router(users.router)
app.include_router(auth.router)


@app.get("/")
def health_check():
    return {"status": "healthy"}