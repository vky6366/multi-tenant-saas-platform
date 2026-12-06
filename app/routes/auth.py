import logging
import os
import secrets
import time
from datetime import datetime, timezone
from urllib.parse import quote, urlencode

from authlib.integrations.starlette_client import OAuth
from botocore.exceptions import BotoCoreError, ClientError
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel, Field, field_validator

from app.auth.dependencies import (
    bearer_scheme,
    get_current_user as resolve_current_user,
    get_current_user_from_token,
    get_current_user_with_token,
    require_permission
)
from app.auth.jwt import verify_cognito_access_token
from app.config import (
    AWS_REGION,
    COGNITO_CALLBACK_URL,
    COGNITO_CLIENT_ID,
    COGNITO_CLIENT_SECRET,
    COGNITO_LOGOUT_URI,
    COGNITO_USER_POOL_ID,
    get_dev_refresh_interval_seconds
)
from app.database.dynamodb import get_user_by_cognito_sub
from app.services.audit import activate_invited_user_with_audit
from app.services.cognito import (
    get_cognito_user_mfa_status,
    initiate_password_auth,
    refresh_access_token,
    respond_to_mfa_challenge,
    respond_to_new_password_challenge,
    revoke_cognito_token
)
from app.services.mfa import (
    associate_software_token,
    enable_totp,
    verify_software_token
)
from app.services.session_store import challenge_store, session_store

router = APIRouter(prefix="/auth", tags=["Authentication"])

oauth = OAuth()
COGNITO_DOMAIN = os.getenv("COGNITO_DOMAIN")
logger = logging.getLogger(__name__)

issuer = (
    f"https://cognito-idp.{AWS_REGION or 'ap-south-1'}.amazonaws.com/"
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


def _validate_non_blank_str(value: str, field_name: str = "Field") -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} cannot be blank")
    return cleaned


def _validate_password_chars(value: str, *, allow_edge_spaces: bool = False) -> str:
    if not value.strip():
        raise ValueError("Invalid password format")
    if not allow_edge_spaces and value != value.strip():
        raise ValueError("Invalid password format")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("Invalid password format")
    return value


class MFAVerifyRequest(BaseModel):
    code: str = Field(
        min_length=6,
        max_length=6,
        pattern=r"^[0-9]{6}$"
    )


class LoginPasswordRequest(BaseModel):
    username: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1, max_length=256)

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str) -> str:
        return _validate_non_blank_str(value, "Username")

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        return _validate_password_chars(value, allow_edge_spaces=True)


class LoginNewPasswordRequest(BaseModel):
    username: str = Field(min_length=1, max_length=254)
    challenge_id: str = Field(min_length=16, max_length=128)
    new_password: str = Field(min_length=8, max_length=256)

    @field_validator("username", "challenge_id")
    @classmethod
    def validate_non_blank(cls, value: str) -> str:
        return _validate_non_blank_str(value)

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, value: str) -> str:
        return _validate_password_chars(value)


class LoginMfaRequest(BaseModel):
    username: str = Field(min_length=1, max_length=254)
    challenge_id: str = Field(min_length=16, max_length=128)
    code: str = Field(
        min_length=6,
        max_length=6,
        pattern=r"^[0-9]{6}$"
    )

    @field_validator("username", "challenge_id")
    @classmethod
    def validate_non_blank(cls, value: str) -> str:
        return _validate_non_blank_str(value)


class InviteLoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=254)
    temporary_password: str = Field(min_length=1, max_length=256)

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str) -> str:
        return _validate_non_blank_str(value, "Username")

    @field_validator("temporary_password")
    @classmethod
    def validate_temporary_password(cls, value: str) -> str:
        return _validate_password_chars(value, allow_edge_spaces=True)


class InviteCompleteRequest(BaseModel):
    username: str = Field(min_length=1, max_length=254)
    session: str | None = Field(default=None, min_length=20, max_length=4096)
    challenge_id: str | None = Field(default=None, min_length=16, max_length=128)
    new_password: str = Field(min_length=8, max_length=256)

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str) -> str:
        return _validate_non_blank_str(value, "Username")

    @field_validator("session", "challenge_id")
    @classmethod
    def validate_optional_non_blank(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_non_blank_str(value)

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, value: str) -> str:
        return _validate_password_chars(value)


class InviteMfaRequest(BaseModel):
    username: str = Field(min_length=1, max_length=254)
    session: str | None = Field(default=None, min_length=20, max_length=4096)
    challenge_id: str | None = Field(default=None, min_length=16, max_length=128)
    code: str = Field(
        min_length=6,
        max_length=6,
        pattern=r"^[0-9]{6}$"
    )

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str) -> str:
        return _validate_non_blank_str(value, "Username")

    @field_validator("session", "challenge_id")
    @classmethod
    def validate_optional_non_blank(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_non_blank_str(value)


def _session_refresh_config_payload() -> dict:
    """Expose dev-only refresh interval metadata; always None in production."""
    return {
        "refresh_interval_seconds": get_dev_refresh_interval_seconds()
    }


def _create_bff_session(
    request: Request,
    *,
    auth_result: dict,
    claims: dict,
    user: dict,
    cognito_username: str,
    auth_source: str
) -> dict:
    """Create a server-side BFF session and bind an HttpOnly cookie."""
    access_token = auth_result["AccessToken"]
    expires_at = float(
        claims.get("exp")
        or (time.time() + int(auth_result.get("ExpiresIn", 3600)))
    )
    mfa_enabled = get_cognito_user_mfa_status(access_token)

    old_sid = request.session.get("sid")
    if old_sid:
        session_store.delete(old_sid)

    bff_session = session_store.create(
        sub=claims["sub"],
        cognito_username=cognito_username,
        email=user["email"],
        user_id=user["user_id"],
        tenant_id=user["tenant_id"],
        role=user["role"],
        access_token=access_token,
        expires_at=expires_at,
        refresh_token=auth_result.get("RefreshToken"),
        id_token=auth_result.get("IdToken"),
        mfa_enabled=mfa_enabled,
        auth_source=auth_source
    )

    csrf_token = secrets.token_urlsafe(32)
    request.session.clear()
    request.session["sid"] = bff_session.session_id
    request.session["csrf_token"] = csrf_token
    request.session["user"] = {
        "sub": claims["sub"],
        "email": user["email"],
        "entra_tid": claims.get("custom:entra_tid")
    }

    refresh_config = _session_refresh_config_payload()
    expires_in = max(0, int(bff_session.expires_at - time.time()))
    logger.info(
        "BFF session created: user_id=%s source=%s expires_in=%ss dev_refresh_interval=%s",
        user["user_id"],
        auth_source,
        expires_in,
        refresh_config["refresh_interval_seconds"]
    )

    return {
        "authenticated": True,
        "expires_at": bff_session.expires_at,
        "expires_in": expires_in,
        **refresh_config,
        "csrf_token": csrf_token,
        "user": {
            "user_id": user["user_id"],
            "email": user["email"],
            "tenant_id": user["tenant_id"],
            "role": user["role"],
            "mfa_enabled": mfa_enabled
        }
    }


def _clear_bff_session(request: Request, *, revoke: bool = True) -> None:
    """Revoke Cognito refresh token (best-effort) before deleting server-side session."""
    sid = request.session.get("sid") if "session" in request.scope else None
    bff_session = session_store.get(sid)

    try:
        if revoke and bff_session and bff_session.refresh_token:
            try:
                revoke_cognito_token(bff_session.refresh_token)
            except (ClientError, BotoCoreError) as exc:
                error_code = (
                    exc.response.get("Error", {}).get("Code")
                    if isinstance(exc, ClientError)
                    else type(exc).__name__
                )
                logger.warning(
                    "Cognito token revocation failed during logout: code=%s",
                    error_code
                )
    finally:
        if bff_session is not None:
            bff_session.refresh_token = None
            bff_session.access_token = ""
            bff_session.id_token = None
        session_store.delete(sid)
        if "session" in request.scope:
            request.session.clear()


def _build_cognito_logout_url(request: Request) -> str | None:
    if not COGNITO_DOMAIN or not COGNITO_CLIENT_ID:
        return None
    logout_uri = COGNITO_LOGOUT_URI or f"{request.url.scheme}://{request.url.netloc}/"
    params = urlencode({
        "client_id": COGNITO_CLIENT_ID,
        "logout_uri": logout_uri
    })
    return f"{COGNITO_DOMAIN}/logout?{params}"


@router.get("/session")
async def get_session_status(request: Request):
    """Return current BFF authentication metadata without exposing tokens."""
    sid = request.session.get("sid") if "session" in request.scope else None
    bff_session = session_store.get(sid)
    if not bff_session:
        return {"authenticated": False}

    user = get_user_by_cognito_sub(bff_session.sub)
    if not user or user.get("status") != "ACTIVE":
        _clear_bff_session(request)
        return {"authenticated": False}

    needs_refresh = False
    try:
        verify_cognito_access_token(bff_session.access_token)
    except HTTPException:
        if not bff_session.refresh_token:
            _clear_bff_session(request)
            return {"authenticated": False}
        needs_refresh = True

    return {
        "authenticated": True,
        "needs_refresh": needs_refresh,
        "expires_at": bff_session.expires_at,
        "expires_in": max(0, int(bff_session.expires_at - time.time())),
        **_session_refresh_config_payload(),
        "csrf_token": request.session.get("csrf_token"),
        "user": {
            "user_id": user["user_id"],
            "email": user["email"],
            "tenant_id": user["tenant_id"],
            "role": user["role"],
            "mfa_enabled": bff_session.mfa_enabled
        }
    }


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


@router.post("/login/password")
async def login_with_password(
    payload: LoginPasswordRequest,
    request: Request
):
    try:
        response = initiate_password_auth(
            payload.username,
            payload.password
        )
    except ClientError as exc:
        logger.warning(
            "Password login failed in Cognito: code=%s",
            exc.response.get("Error", {}).get("Code")
        )
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials or authentication failed"
        )

    auth_result = response.get("AuthenticationResult")
    if auth_result:
        access_token = auth_result.get("AccessToken")
        if not access_token:
            raise HTTPException(status_code=401, detail="Authentication failed")

        claims = verify_cognito_access_token(access_token)
        user = get_user_by_cognito_sub(claims["sub"])
        if not user:
            raise HTTPException(status_code=403, detail="User is not authorized")

        if user.get("status") == "PENDING":
            raise HTTPException(
                status_code=403,
                detail="Account invitation acceptance is required"
            )

        if user.get("status") != "ACTIVE":
            raise HTTPException(status_code=403, detail="User account is inactive")

        cognito_username = (
            user.get("cognito_username")
            or claims.get("username")
            or payload.username
        )
        return _create_bff_session(
            request,
            auth_result=auth_result,
            claims=claims,
            user=user,
            cognito_username=cognito_username,
            auth_source="password"
        )

    challenge = response.get("ChallengeName")
    cognito_session = response.get("Session")
    if challenge in {"NEW_PASSWORD_REQUIRED", "SOFTWARE_TOKEN_MFA"} and cognito_session:
        challenge_id = challenge_store.create(
            challenge_name=challenge,
            username=payload.username,
            cognito_session=cognito_session,
            flow="login"
        )
        return {
            "authenticated": False,
            "challenge": challenge,
            "challenge_id": challenge_id,
            "username": payload.username
        }

    raise HTTPException(
        status_code=400,
        detail="Unsupported authentication challenge"
    )


@router.post("/login/new-password")
async def complete_login_new_password(
    payload: LoginNewPasswordRequest,
    request: Request
):
    record = challenge_store.pop(payload.challenge_id)
    if (
        not record
        or record.challenge_name != "NEW_PASSWORD_REQUIRED"
        or record.username != payload.username
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid or expired authentication challenge"
        )

    try:
        response = respond_to_new_password_challenge(
            username=payload.username,
            session=record.cognito_session,
            new_password=payload.new_password
        )
    except ClientError as exc:
        logger.warning(
            "Login password challenge failed in Cognito: code=%s",
            exc.response.get("Error", {}).get("Code")
        )
        raise HTTPException(
            status_code=400,
            detail="Password update failed"
        )

    auth_result = response.get("AuthenticationResult")
    if auth_result:
        access_token = auth_result.get("AccessToken")
        if not access_token:
            raise HTTPException(status_code=401, detail="Authentication failed")

        claims = verify_cognito_access_token(access_token)
        user = get_user_by_cognito_sub(claims["sub"])
        if not user:
            raise HTTPException(status_code=403, detail="User is not authorized")

        if user.get("status") == "PENDING":
            user, _ = _activate_invited_user(
                claims,
                expected_username=payload.username
            )
        elif user.get("status") != "ACTIVE":
            raise HTTPException(status_code=403, detail="User account is inactive")

        cognito_username = (
            user.get("cognito_username")
            or claims.get("username")
            or payload.username
        )
        return _create_bff_session(
            request,
            auth_result=auth_result,
            claims=claims,
            user=user,
            cognito_username=cognito_username,
            auth_source="password"
        )

    challenge = response.get("ChallengeName")
    cognito_session = response.get("Session")
    if challenge == "SOFTWARE_TOKEN_MFA" and cognito_session:
        next_challenge_id = challenge_store.create(
            challenge_name="SOFTWARE_TOKEN_MFA",
            username=payload.username,
            cognito_session=cognito_session,
            flow="login_new_password"
        )
        return {
            "authenticated": False,
            "challenge": "SOFTWARE_TOKEN_MFA",
            "challenge_id": next_challenge_id,
            "username": payload.username
        }

    raise HTTPException(
        status_code=400,
        detail="Unsupported authentication challenge"
    )


@router.post("/login/mfa")
async def complete_login_mfa(
    payload: LoginMfaRequest,
    request: Request
):
    record = challenge_store.pop(payload.challenge_id)
    if (
        not record
        or record.challenge_name != "SOFTWARE_TOKEN_MFA"
        or record.username != payload.username
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid verification code or authentication failed"
        )

    try:
        response = respond_to_mfa_challenge(
            username=payload.username,
            session=record.cognito_session,
            mfa_code=payload.code
        )
    except ClientError as exc:
        logger.warning(
            "Login MFA challenge failed in Cognito: code=%s",
            exc.response.get("Error", {}).get("Code")
        )
        raise HTTPException(
            status_code=401,
            detail="Invalid verification code or authentication failed"
        )

    auth_result = response.get("AuthenticationResult")
    if not auth_result or not auth_result.get("AccessToken"):
        raise HTTPException(
            status_code=401,
            detail="Invalid verification code or authentication failed"
        )

    claims = verify_cognito_access_token(auth_result["AccessToken"])
    user = get_user_by_cognito_sub(claims["sub"])
    if not user:
        raise HTTPException(status_code=403, detail="User is not authorized")

    if user.get("status") == "PENDING" and record.flow == "login_new_password":
        user, _ = _activate_invited_user(
            claims,
            expected_username=payload.username
        )
    elif user.get("status") != "ACTIVE":
        raise HTTPException(status_code=403, detail="User is not authorized")

    cognito_username = (
        user.get("cognito_username")
        or claims.get("username")
        or payload.username
    )
    return _create_bff_session(
        request,
        auth_result=auth_result,
        claims=claims,
        user=user,
        cognito_username=cognito_username,
        auth_source="password"
    )


@router.get("/callback")
async def auth_callback(request: Request):
    token = await oauth.cognito.authorize_access_token(request)

    access_token = token.get("access_token")
    if not access_token:
        raise HTTPException(
            status_code=401,
            detail="Unable to retrieve authenticated access token"
        )

    # Validate access token and use its verified claims as the sole identity source.
    claims = verify_cognito_access_token(access_token)
    cognito_sub = claims.get("sub")
    if not cognito_sub:
        raise HTTPException(
            status_code=401,
            detail="Invalid authentication token"
        )

    db_user = get_user_by_cognito_sub(cognito_sub)

    if db_user and db_user.get("status") == "INACTIVE":
        _clear_bff_session(request)
        raise HTTPException(
            status_code=403,
            detail="User account is inactive"
        )

    if db_user and db_user.get("status") == "ACTIVE":
        auth_result = {
            "AccessToken": access_token,
            "IdToken": token.get("id_token"),
            "RefreshToken": token.get("refresh_token"),
            "ExpiresIn": token.get("expires_in", 3600),
        }
        cognito_username = (
            db_user.get("cognito_username")
            or claims.get("username")
            or db_user.get("email")
            or cognito_sub
        )
        _create_bff_session(
            request,
            auth_result=auth_result,
            claims=claims,
            user=db_user,
            cognito_username=cognito_username,
            auth_source="hosted_ui"
        )
        response_user = {
            "sub": cognito_sub,
            "email": db_user.get("email"),
            "entra_tid": claims.get("custom:entra_tid")
        }
        csrf_token = None
    elif db_user:
        _clear_bff_session(request)
        raise HTTPException(
            status_code=403,
            detail="User account is not active"
        )
    else:
        email = claims.get("email")
        entra_tid = claims.get("custom:entra_tid")
        if not email or not entra_tid:
            _clear_bff_session(request)
            raise HTTPException(
                status_code=403,
                detail="Required identity claims are missing"
            )

        _clear_bff_session(request)
        csrf_token = secrets.token_urlsafe(32)
        request.session["csrf_token"] = csrf_token
        request.session["sso_pending"] = {
            "purpose": "sso_auto_provision",
            "sub": cognito_sub,
            "email": email,
            "entra_tid": entra_tid
        }
        response_user = {
            "sub": cognito_sub,
            "email": email,
            "entra_tid": entra_tid
        }

    accept_header = request.headers.get("accept", "")
    if "text/html" in accept_header:
        return RedirectResponse(url="/", status_code=302)

    payload = {
        "message": "Authentication successful",
        "authenticated": bool(db_user and db_user.get("status") == "ACTIVE"),
        "sso_provisioning_required": db_user is None,
        "user": response_user,
        "platform_admin": (
            "PlatformAdmins" in claims.get("cognito:groups", [])
        )
    }
    if csrf_token is not None:
        payload["csrf_token"] = csrf_token
    return payload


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


@router.post("/logout")
async def logout_post(request: Request):
    _clear_bff_session(request)
    return {
        "message": "Logged out successfully",
        "authenticated": False,
        "cognito_logout_url": _build_cognito_logout_url(request)
    }


@router.get("/logout")
async def logout_get_not_allowed():
    """Keep GET non-mutating; clients must use CSRF-protected POST /auth/logout."""
    raise HTTPException(
        status_code=405,
        detail="Method Not Allowed. Use POST /auth/logout.",
        headers={"Allow": "POST"}
    )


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
        issuer_name = "MultiTenant SaaS"

        account = quote(user["email"], safe="")
        issuer_encoded = quote(issuer_name, safe="")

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
    request_data: MFAVerifyRequest,
    auth: dict = Depends(get_current_user_with_token)
):
    access_token = auth["access_token"]

    try:
        response = verify_software_token(
            access_token,
            request_data.code
        )

        if response.get("Status") != "SUCCESS":
            raise HTTPException(
                status_code=400,
                detail="Invalid verification code"
            )

        enable_totp(access_token)
        if auth.get("session_id"):
            session_store.set_mfa_enabled(auth["session_id"], True)

        return {
            "message": "MFA enabled successfully",
            "mfa_enabled": True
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


def _activate_invited_user(
    claims: dict,
    expected_username: str | None = None
) -> tuple[dict, bool]:
    """Atomically activate a PENDING invited user matched by verified Cognito sub."""
    cognito_sub = claims.get("sub")
    if not cognito_sub:
        raise HTTPException(
            status_code=401,
            detail="Invalid authentication token"
        )

    user = get_user_by_cognito_sub(cognito_sub)
    if not user:
        raise HTTPException(
            status_code=403,
            detail="No matching user account found"
        )

    if expected_username is not None:
        stored_cognito_username = user.get("cognito_username")
        stored_email = user.get("email")
        matches_username = (
            stored_cognito_username is not None
            and expected_username == stored_cognito_username
        )
        matches_email = (
            stored_email is not None
            and expected_username.lower() == stored_email.lower()
        )
        if not (matches_username or matches_email):
            raise HTTPException(
                status_code=403,
                detail="Authenticated identity does not match user record"
            )

    status_value = user.get("status")
    if status_value == "INACTIVE":
        raise HTTPException(
            status_code=403,
            detail="User account is inactive"
        )

    if status_value == "ACTIVE":
        if user.get("invitation_accepted_at"):
            return user, False
        raise HTTPException(
            status_code=403,
            detail="No pending invitation found"
        )

    if status_value != "PENDING":
        raise HTTPException(
            status_code=403,
            detail="No pending invitation found"
        )

    activated_at = datetime.now(timezone.utc).isoformat()

    try:
        activate_invited_user_with_audit(
            user=user,
            cognito_sub=cognito_sub,
            activated_at=activated_at
        )
    except ClientError as exc:
        error_code = exc.response.get("Error", {}).get("Code")
        reasons = exc.response.get("CancellationReasons", [])
        is_condition_failed = (
            error_code == "ConditionalCheckFailedException"
            or (
                error_code == "TransactionCanceledException"
                and any(
                    reason.get("Code") == "ConditionalCheckFailed"
                    for reason in reasons
                )
            )
        )
        if is_condition_failed:
            latest_user = get_user_by_cognito_sub(cognito_sub)
            if latest_user and latest_user.get("status") == "INACTIVE":
                raise HTTPException(
                    status_code=403,
                    detail="User account is inactive"
                )
            if (
                latest_user
                and latest_user.get("status") == "ACTIVE"
                and latest_user.get("invitation_accepted_at")
            ):
                return latest_user, False
            raise HTTPException(
                status_code=403,
                detail="No pending invitation found"
            )

        logger.error(
            "DynamoDB activation transaction failed: code=%s user_id=%s tenant_id=%s",
            error_code,
            user["user_id"],
            user["tenant_id"]
        )
        raise HTTPException(
            status_code=503,
            detail="Account activation could not be completed. Please retry."
        )

    return {
        **user,
        "status": "ACTIVE",
        "activated_at": activated_at,
        "invitation_accepted_at": activated_at
    }, True


def _handle_cognito_auth_response(
    response: dict,
    username: str,
    *,
    request: Request | None = None,
    bff_mode: bool = False
) -> dict:
    """Process Cognito tokens or follow-up challenge safely."""
    auth_result = response.get("AuthenticationResult")
    if auth_result:
        access_token = auth_result.get("AccessToken")
        if not access_token:
            raise HTTPException(
                status_code=400,
                detail="Authentication failed"
            )

        claims = verify_cognito_access_token(access_token)
        user, newly_activated = _activate_invited_user(
            claims,
            expected_username=username
        )

        if bff_mode and request is not None:
            cognito_username = (
                user.get("cognito_username")
                or claims.get("username")
                or username
            )
            session_payload = _create_bff_session(
                request,
                auth_result=auth_result,
                claims=claims,
                user=user,
                cognito_username=cognito_username,
                auth_source="invite"
            )
            return {
                "message": (
                    "Invitation accepted. Account activated."
                    if newly_activated
                    else "Account already active."
                ),
                "user_id": user["user_id"],
                "status": "ACTIVE",
                **session_payload
            }

        return {
            "message": (
                "Invitation accepted. Account activated."
                if newly_activated
                else "Account already active."
            ),
            "user_id": user["user_id"],
            "status": "ACTIVE",
            "access_token": access_token,
            "id_token": auth_result.get("IdToken"),
            "refresh_token": auth_result.get("RefreshToken"),
            "expires_in": auth_result.get("ExpiresIn"),
            "token_type": auth_result.get("TokenType")
        }

    challenge = response.get("ChallengeName")
    session = response.get("Session")
    if challenge in {"NEW_PASSWORD_REQUIRED", "SOFTWARE_TOKEN_MFA"} and session:
        challenge_id = challenge_store.create(
            challenge_name=challenge,
            username=username,
            cognito_session=session,
            flow="invite"
        )
        if bff_mode:
            return {
                "authenticated": False,
                "challenge": challenge,
                "challenge_id": challenge_id,
                "username": username
            }
        return {
            "challenge": challenge,
            "challenge_id": challenge_id,
            "username": username,
            "session": session
        }

    if challenge:
        logger.warning(
            "Unsupported Cognito challenge during invitation flow: challenge=%s",
            challenge
        )
        raise HTTPException(
            status_code=400,
            detail="Unsupported authentication challenge"
        )

    raise HTTPException(
        status_code=400,
        detail="Authentication challenge could not be completed"
    )


def _resolve_invite_challenge_session(
    *,
    expected_challenge: str,
    username: str,
    challenge_id: str | None,
    raw_session: str | None
) -> tuple[str, bool]:
    """Resolve Cognito challenge session from server challenge_store (BFF) or raw session."""
    if challenge_id:
        record = challenge_store.pop(challenge_id)
        if (
            not record
            or record.challenge_name != expected_challenge
            or record.username != username
        ):
            raise HTTPException(
                status_code=400,
                detail="Invalid or expired authentication challenge"
            )
        return record.cognito_session, True

    if raw_session:
        return raw_session, False

    raise HTTPException(
        status_code=400,
        detail="Challenge session is required"
    )


@router.post("/invite/login")
async def invite_login(payload: InviteLoginRequest, request: Request):
    bff_mode = request.headers.get("x-auth-mode") == "bff"
    try:
        response = initiate_password_auth(
            payload.username,
            payload.temporary_password
        )
        return _handle_cognito_auth_response(
            response,
            payload.username,
            request=request,
            bff_mode=bff_mode
        )

    except HTTPException:
        raise
    except ClientError as exc:
        logger.warning(
            "Invitation login failed in Cognito: code=%s",
            exc.response.get("Error", {}).get("Code")
        )
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials or authentication failed"
        )


@router.post("/invite/complete")
async def complete_invitation(payload: InviteCompleteRequest, request: Request):
    cognito_session, bff_mode = _resolve_invite_challenge_session(
        expected_challenge="NEW_PASSWORD_REQUIRED",
        username=payload.username,
        challenge_id=payload.challenge_id,
        raw_session=payload.session
    )
    if request.headers.get("x-auth-mode") == "bff":
        bff_mode = True

    try:
        response = respond_to_new_password_challenge(
            username=payload.username,
            session=cognito_session,
            new_password=payload.new_password
        )
        return _handle_cognito_auth_response(
            response,
            payload.username,
            request=request,
            bff_mode=bff_mode
        )

    except HTTPException:
        raise
    except ClientError as exc:
        logger.warning(
            "Invitation password completion failed in Cognito: code=%s",
            exc.response.get("Error", {}).get("Code")
        )
        raise HTTPException(
            status_code=400,
            detail="Invitation completion failed"
        )


@router.post("/invite/mfa")
async def complete_invitation_mfa(payload: InviteMfaRequest, request: Request):
    cognito_session, bff_mode = _resolve_invite_challenge_session(
        expected_challenge="SOFTWARE_TOKEN_MFA",
        username=payload.username,
        challenge_id=payload.challenge_id,
        raw_session=payload.session
    )
    if request.headers.get("x-auth-mode") == "bff":
        bff_mode = True

    try:
        response = respond_to_mfa_challenge(
            username=payload.username,
            session=cognito_session,
            mfa_code=payload.code
        )
        return _handle_cognito_auth_response(
            response,
            payload.username,
            request=request,
            bff_mode=bff_mode
        )

    except HTTPException:
        raise
    except ClientError as exc:
        logger.warning(
            "Invitation MFA challenge failed in Cognito: code=%s",
            exc.response.get("Error", {}).get("Code")
        )
        raise HTTPException(
            status_code=401,
            detail="Invalid verification code or authentication failed"
        )


@router.post("/invite/activate")
async def activate_invited_account(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)
):
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=401,
            detail="Not authenticated"
        )

    claims = verify_cognito_access_token(credentials.credentials)
    user, newly_activated = _activate_invited_user(claims)

    return {
        "message": (
            "Invitation accepted. Account activated."
            if newly_activated
            else "Account already active."
        ),
        "user_id": user["user_id"],
        "status": "ACTIVE"
    }


@router.post("/refresh")
async def refresh_token(request: Request):
    """Server-managed BFF token refresh using the HttpOnly session cookie."""
    sid = request.session.get("sid") if "session" in request.scope else None
    bff_session = session_store.get(sid)

    if not bff_session or not bff_session.refresh_token:
        _clear_bff_session(request)
        raise HTTPException(
            status_code=401,
            detail="Refresh token is missing or session expired"
        )

    with bff_session.lock:
        # Re-read under lock so concurrent refreshes share a single Cognito call
        current = session_store.get(sid)
        if not current or not current.refresh_token:
            _clear_bff_session(request)
            raise HTTPException(
                status_code=401,
                detail="Refresh token is missing or session expired"
            )

        now = time.time()
        if (
            current.last_refreshed_at
            and (now - current.last_refreshed_at) < 5
            and (current.expires_at - now) > 60
        ):
            logger.info(
                "Reused recently refreshed BFF session for user_id=%s",
                current.user_id
            )
            return {
                "authenticated": True,
                "expires_at": current.expires_at,
                "expires_in": max(0, int(current.expires_at - now)),
                **_session_refresh_config_payload(),
                "csrf_token": request.session.get("csrf_token")
            }

        logger.info("Refreshing BFF session for user_id=%s", current.user_id)
        try:
            response = refresh_access_token(
                current.cognito_username,
                current.refresh_token
            )
        except ClientError as exc:
            logger.warning(
                "Cognito token refresh failed: code=%s",
                exc.response.get("Error", {}).get("Code")
            )
            _clear_bff_session(request, revoke=False)
            raise HTTPException(
                status_code=401,
                detail="Refresh token is invalid or expired"
            )

        auth_result = response.get("AuthenticationResult", {})
        access_token = auth_result.get("AccessToken")
        if not access_token:
            _clear_bff_session(request)
            raise HTTPException(
                status_code=401,
                detail="Token refresh failed"
            )

        try:
            claims = verify_cognito_access_token(access_token)
        except HTTPException:
            _clear_bff_session(request)
            raise
        if claims.get("sub") != current.sub:
            _clear_bff_session(request)
            raise HTTPException(
                status_code=401,
                detail="Invalid refreshed identity"
            )

        db_user = get_user_by_cognito_sub(current.sub)
        if not db_user or db_user.get("status") != "ACTIVE":
            _clear_bff_session(request)
            raise HTTPException(
                status_code=401,
                detail="User account is no longer active"
            )

        new_expires_at = float(
            claims.get("exp")
            or (time.time() + int(auth_result.get("ExpiresIn", 3600)))
        )
        session_store.update_tokens(
            sid,
            access_token=access_token,
            expires_at=new_expires_at,
            id_token=auth_result.get("IdToken"),
            refresh_token=auth_result.get("RefreshToken")
        )

    expires_in = max(0, int(new_expires_at - time.time()))
    logger.info(
        "BFF session refreshed successfully for user_id=%s (expires_in=%ss)",
        current.user_id,
        expires_in
    )

    return {
        "authenticated": True,
        "expires_at": new_expires_at,
        "expires_in": expires_in,
        **_session_refresh_config_payload(),
        "csrf_token": request.session.get("csrf_token")
    }
