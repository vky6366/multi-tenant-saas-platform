from fastapi import Request, HTTPException, status
from app.database.dynamodb import get_user_by_cognito_sub
from fastapi import Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from app.auth.permissions import has_permission
from app.auth.jwt import verify_cognito_access_token
bearer_scheme = HTTPBearer()

async def get_current_user(request: Request):
    # 1. Get authenticated identity from server-side session
    session_user = request.session.get("user")

    if not session_user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated"
        )

    cognito_sub = session_user.get("sub")

    if not cognito_sub:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid session"
        )

    # 2. Find the user in DynamoDB
    user = get_user_by_cognito_sub(cognito_sub)

    if not user:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User is not associated with any tenant"
        )

    # 3. Check user status
    if user.get("status") != "ACTIVE":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive"
        )

    # 4. Return trusted user and tenant information
    return {
        "user_id": user["user_id"],
        "email": user["email"],
        "tenant_id": user["tenant_id"],
        "role": user["role"]
    }






async def get_current_user_from_token(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)
):
    claims = verify_cognito_access_token(credentials.credentials)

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
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)
):
    token = credentials.credentials

    claims = verify_cognito_access_token(token)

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
        "access_token": token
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
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)
):
    # 1. Verify the Cognito access token
    claims = verify_cognito_access_token(credentials.credentials)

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
