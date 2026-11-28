from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware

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
    https_only=False  # Local development only
)

app.include_router(tenants.router)
app.include_router(users.router)
app.include_router(auth.router)


@app.get("/")
def health_check():
    return {"status": "healthy"}