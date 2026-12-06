from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.auth.jwt import verify_cognito_access_token
from app.auth.permissions import has_permission
from app.database.dynamodb import get_user_by_cognito_sub
from app.services.session_store import session_store

bearer_scheme = HTTPBearer(auto_error=False)


def _resolve_token_and_claims(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None
) -> tuple[str, dict, str | None]:
    """Resolve and verify JWT from Bearer header or server-side BFF session."""
    raw_auth_header = request.headers.get("authorization")
    if raw_auth_header is not None:
        if (
            credentials is None
            or credentials.scheme.lower() != "bearer"
            or not credentials.credentials
            or not credentials.credentials.strip()
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid authorization header"
            )
        token = credentials.credentials
        claims = verify_cognito_access_token(token)
        return token, claims, None

    if credentials is not None and credentials.credentials:
        token = credentials.credentials
        claims = verify_cognito_access_token(token)
        return token, claims, None

    if "session" in request.scope:
        sid = request.session.get("sid")
        bff_session = session_store.get(sid)
        if bff_session is not None:
            claims = verify_cognito_access_token(bff_session.access_token)
            if claims.get("sub") != bff_session.sub:
                session_store.delete(sid)
                request.session.clear()
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid session"
                )
            return bff_session.access_token, claims, sid

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Not authenticated"
    )


async def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)
):
    """Unified authenticated user resolver (Bearer JWT or active BFF session)."""
    return await get_current_user_from_token(request, credentials)


async def get_current_user_from_token(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)
):
    _, claims, _ = _resolve_token_and_claims(request, credentials)

    user = get_user_by_cognito_sub(claims["sub"])

    if not user or user.get("status") != "ACTIVE":
        raise HTTPException(
            status_code=403,
            detail="User is not authorized"
        )

    return {
        "user_id": user["user_id"],
        "email": user["email"],
        "tenant_id": user["tenant_id"],
        "role": user["role"]
    }


async def get_current_user_with_token(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)
):
    token, claims, sid = _resolve_token_and_claims(request, credentials)

    user = get_user_by_cognito_sub(claims["sub"])

    if not user or user.get("status") != "ACTIVE":
        raise HTTPException(
            status_code=403,
            detail="User is not authorized"
        )

    current_user = {
        "user_id": user["user_id"],
        "email": user["email"],
        "tenant_id": user["tenant_id"],
        "role": user["role"]
    }

    return {
        "user": current_user,
        "access_token": token,
        "session_id": sid
    }


def require_permission(permission: str):

    async def permission_checker(
        current_user: dict = Depends(get_current_user_from_token)
    ):
        role = current_user["role"]

        if not has_permission(role, permission):
            raise HTTPException(
                status_code=403,
                detail="You do not have permission to perform this action"
            )

        return current_user

    return permission_checker


async def require_platform_admin(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)
):
    # 1. Verify the Cognito access token (Bearer or BFF session)
    _, claims, _ = _resolve_token_and_claims(request, credentials)

    # 2. Check the trusted Cognito group claim
    groups = claims.get("cognito:groups", [])

    if "PlatformAdmins" not in groups:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Platform administrator access required"
        )

    # 3. Find the user in our database
    user = get_user_by_cognito_sub(claims["sub"])

    if not user or user.get("status") != "ACTIVE":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User is not authorized"
        )

    # 4. Return trusted identity and tenant information
    return {
        "user_id": user["user_id"],
        "email": user["email"],
        "tenant_id": user["tenant_id"],
        "role": user["role"],
        "is_platform_admin": True
    }


async def get_current_user_with_platform_role(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)
):
    """Resolve active user from Bearer or BFF session, including PlatformAdmins flag."""
    _, claims, _ = _resolve_token_and_claims(request, credentials)
    user = get_user_by_cognito_sub(claims["sub"])

    if not user or user.get("status") != "ACTIVE":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User is not authorized"
        )

    groups = claims.get("cognito:groups", [])
    return {
        "user_id": user["user_id"],
        "email": user["email"],
        "tenant_id": user["tenant_id"],
        "role": user["role"],
        "is_platform_admin": "PlatformAdmins" in groups
    }
