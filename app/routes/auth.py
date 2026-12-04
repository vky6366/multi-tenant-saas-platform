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

from fastapi import Depends, HTTPException
from pydantic import BaseModel, Field
from urllib.parse import quote

from app.auth.dependencies import get_current_user_with_token
from app.services.mfa import (
    associate_software_token,
    verify_software_token,
    enable_totp
)
from app.auth.jwt import verify_cognito_access_token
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
        "scope": "openid email profile aws.cognito.signin.user.admin"
    }
)

class MFAVerifyRequest(BaseModel):
    code: str = Field(
        min_length=6,
        max_length=6,
        pattern=r"^[0-9]{6}$"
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
        raise HTTPException(
            status_code=401,
            detail="Unable to retrieve authenticated user information"
        )

    request.session["user"] = {
        "sub": user["sub"],
        "email": user.get("email"),
        "entra_tid": user.get("custom:entra_tid")
    }

    # Validate access token and inspect trusted group claims.
    claims = verify_cognito_access_token(token["access_token"])
    if os.getenv("APP_ENV") == "dev":
        with open(".local_access_token", "w") as f:
            f.write(token["access_token"])

    return {
        "message": "Authentication successful",
        "user": {
            "sub": user["sub"],
            "email": user.get("email"),
            "entra_tid": user.get("custom:entra_tid")
        },
        "platform_admin": (
            "PlatformAdmins" in claims.get("cognito:groups", [])
        )
    }




@router.get("/me")
async def get_my_profile(
    current_user: dict = Depends(require_permission("profile:read"))
):
    return {
        "user_id": current_user["user_id"],
        "email": current_user["email"],
        "tenant_id": current_user["tenant_id"],
        "role": current_user["role"]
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

@router.post("/mfa/setup")
async def setup_mfa(
    auth: dict = Depends(get_current_user_with_token)
):
    user = auth["user"]
    access_token = auth["access_token"]

    try:
        response = associate_software_token(access_token)

        secret = response["SecretCode"]
        issuer = "MultiTenant SaaS"

        account = quote(user["email"], safe="")
        issuer_encoded = quote(issuer, safe="")

        otpauth_uri = (
            f"otpauth://totp/{issuer_encoded}:{account}"
            f"?secret={secret}"
            f"&issuer={issuer_encoded}"
            f"&algorithm=SHA1&digits=6&period=30"
        )

        return {
            "message": "MFA setup initiated",
            "secret": secret,
            "otpauth_uri": otpauth_uri
        }

    except Exception:
        raise HTTPException(
            status_code=400,
            detail="Could not initiate MFA setup"
        )

@router.post("/mfa/verify")
async def verify_mfa(
    request: MFAVerifyRequest,
    auth: dict = Depends(get_current_user_with_token)
):
    access_token = auth["access_token"]

    try:
        response = verify_software_token(
            access_token,
            request.code
        )

        if response.get("Status") != "SUCCESS":
            raise HTTPException(
                status_code=400,
                detail="Invalid verification code"
            )

        enable_totp(access_token)

        return {
            "message": "MFA enabled successfully"
        }

    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=400,
            detail="MFA verification failed"
        )

@router.get("/login/entra")
async def login_with_entra(request: Request):
    redirect_uri = COGNITO_CALLBACK_URL

    return await oauth.cognito.authorize_redirect(
        request,
        redirect_uri,
        identity_provider="MicrosoftEntraID"
    )

@router.get("/login/google")
async def login_with_google(request: Request):
    redirect_uri = COGNITO_CALLBACK_URL

    return await oauth.cognito.authorize_redirect(
        request,
        redirect_uri,
        identity_provider="Google"
    )