from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse
from authlib.integrations.starlette_client import OAuth
from app.auth.dependencies import get_current_user as resolve_current_user
from fastapi import Depends
from app.auth.dependencies import get_current_user_from_token
from app.auth.dependencies import require_permission
from app.config import (
    COGNITO_CLIENT_ID,
    COGNITO_CLIENT_SECRET,
    COGNITO_USER_POOL_ID,
    COGNITO_CALLBACK_URL
)

from urllib.parse import urlencode
from fastapi.responses import RedirectResponse
import os
router = APIRouter(prefix="/auth", tags=["Authentication"])

oauth = OAuth()
COGNITO_DOMAIN = os.getenv("COGNITO_DOMAIN")

import logging

logger = logging.getLogger(__name__)

issuer = (
    f"https://cognito-idp.ap-south-1.amazonaws.com/"
    f"{COGNITO_USER_POOL_ID}"
)

oauth.register(
    name="cognito",
    client_id=COGNITO_CLIENT_ID,
    client_secret=COGNITO_CLIENT_SECRET,
    server_metadata_url=(
        f"{issuer}/.well-known/openid-configuration"
    ),
    client_kwargs={
        "scope": "openid email"
    }
)


@router.get("/login")
async def login(request: Request):
    response = await oauth.cognito.authorize_redirect(
        request,
        COGNITO_CALLBACK_URL
    )

    logger.info(
        "LOGIN: session_keys=%s",
        list(request.session.keys())
    )

    return response


@router.get("/callback")
async def auth_callback(request: Request):

    token = await oauth.cognito.authorize_access_token(request)

    user = token.get("userinfo")

    if not user:
        return {
            "error": "Unable to retrieve authenticated user information"
        }

    # Store only minimal user information in the session.
    request.session["user"] = {
        "sub": user["sub"],
        "email": user.get("email")
    }

    return {
        "message": "Authentication successful",
        "user": {
            "sub": user["sub"],
            "email": user.get("email")
        },
        "access_token": token["access_token"]
    }   


@router.get("/me")
async def get_current_user(request: Request):

    user = request.session.get("user")

    if not user:
        return {
            "authenticated": False
        }

    return {
        "authenticated": True,
        "user": user
    }


@router.get("/logout")
async def logout(request: Request):
    # Clear FastAPI session
    request.session.clear()

    # Cognito logout URL
    params = urlencode({
        "client_id": COGNITO_CLIENT_ID,
        "logout_uri": "http://localhost:8000/"
    })

    logout_url = f"{COGNITO_DOMAIN}/logout?{params}"

    return RedirectResponse(logout_url)

@router.get("/profile")
async def get_profile(
    current_user: dict = Depends(resolve_current_user)
):
    return {
        "message": "Authenticated user profile",
        "user": current_user
    }

@router.get("/jwt-test")
async def jwt_test(
    current_user: dict = Depends(get_current_user_from_token)
):
    return {
        "message": "JWT validation successful",
        "user": current_user
    }

@router.get("/admin-test")
async def admin_test(
    current_user: dict = Depends(
        require_permission("tenant:manage")
    )
):
    return {
        "message": "Admin permission verified",
        "user": current_user
    }