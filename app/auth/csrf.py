import secrets

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

# Unauthenticated entrypoints that establish or progress a pre-auth flow
CSRF_EXEMPT_PATHS = {
    "/auth/login/password",
    "/auth/login/mfa",
    "/auth/login/new-password",
    "/auth/invite/login",
    "/auth/invite/complete",
    "/auth/invite/mfa",
}


class CSRFMiddleware(BaseHTTPMiddleware):
    """Enforce X-CSRF-Token on cookie-authenticated state-changing requests."""

    async def dispatch(self, request: Request, call_next):
        if (
            request.method in STATE_CHANGING_METHODS
            and request.url.path not in CSRF_EXEMPT_PATHS
        ):
            auth_header = request.headers.get("authorization", "")
            parts = auth_header.split(None, 1)
            has_bearer = (
                len(parts) == 2
                and parts[0].lower() == "bearer"
                and bool(parts[1].strip())
            )

            # Only non-empty Bearer-authenticated API requests skip cookie CSRF.
            if not has_bearer and "session" in request.scope:
                sid = request.session.get("sid")
                session_user = request.session.get("user")
                sso_pending = request.session.get("sso_pending")
                if sid or session_user or sso_pending:
                    expected_csrf = request.session.get("csrf_token")
                    provided_csrf = request.headers.get("x-csrf-token")
                    if (
                        not expected_csrf
                        or not provided_csrf
                        or not secrets.compare_digest(expected_csrf, provided_csrf)
                    ):
                        return JSONResponse(
                            status_code=403,
                            content={"detail": "CSRF validation failed"},
                        )

        return await call_next(request)
