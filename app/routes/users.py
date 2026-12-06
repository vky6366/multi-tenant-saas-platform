
import logging
from datetime import datetime, timezone
from typing import Literal
from uuid import uuid4

from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, EmailStr

from app.auth.dependencies import (
    get_current_user_with_token,
    require_permission
)
from app.auth.permissions import has_permission
from app.config import COGNITO_USER_POOL_ID
from app.database.dynamodb import (
    cognito_client,
    is_cognito_sub_lock,
    tenants_table,
    users_table
)
from app.services.audit import (
    activate_user_with_audit,
    deactivate_user_with_audit,
    log_audit_event
)
from app.services.cognito import (
    create_cognito_user,
    delete_cognito_user,
    get_cognito_user_mfa_status
)
from app.services.session_store import session_store

router = APIRouter(tags=["Users"])
logger = logging.getLogger(__name__)


class UserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    role: Literal["BASIC", "PRO", "ADVANCED", "ADMIN"]


@router.post("/users")
def create_user(
    user: UserCreate,
    current_user: dict = Depends(require_permission("users:create"))
):
    tenant_id = current_user["tenant_id"]

    # Check tenant
    tenant_response = tenants_table.get_item(
        Key={"tenant_id": tenant_id}
    )
    tenant = tenant_response.get("Item")

    if not tenant or tenant.get("status") != "ACTIVE":
        raise HTTPException(
            status_code=403,
            detail="Tenant is unavailable"
        )

    # Prevent duplicate email in this tenant
    existing_user = users_table.query(
        IndexName="tenant_id-email-index",
        KeyConditionExpression=(
            Key("tenant_id").eq(tenant_id) &
            Key("email").eq(str(user.email))
        )
    )

    existing_users = [
        item for item in existing_user.get("Items", [])
        if not is_cognito_sub_lock(item)
    ]
    if existing_users:
        raise HTTPException(
            status_code=409,
            detail="User already exists in this tenant"
        )

    # Elevated roles require separate permission
    if user.role in ["ADVANCED", "ADMIN"]:
        if not has_permission(current_user["role"], "roles:assign"):
            raise HTTPException(
                status_code=403,
                detail="You cannot assign this role"
            )

    # Create Cognito account
    try:
        cognito_user = create_cognito_user(str(user.email))
    except ClientError:
        raise HTTPException(
            status_code=400,
            detail="Unable to create Cognito user"
        )

    user_id = str(uuid4())

    item = {
        "user_id": user_id,
        "tenant_id": tenant_id,
        "email": str(user.email),
        "cognito_username": cognito_user["username"],
        "cognito_sub": cognito_user["cognito_sub"],
        "role": user.role,
        "status": "PENDING",
        "created_at": datetime.now(timezone.utc).isoformat()
    }

    try:
        users_table.put_item(
            Item=item,
            ConditionExpression="attribute_not_exists(user_id)"
        )
    except Exception:
        try:
            delete_cognito_user(cognito_user["username"])
        except Exception:
            logger.exception("Cognito user cleanup failed after DynamoDB put failure")

        raise HTTPException(
            status_code=500,
            detail="User record creation failed"
        )

    # Record only after successful user creation
    log_audit_event(
        tenant_id=tenant_id,
        actor=current_user,
        action="USER_INVITED",
        resource_type="USER",
        resource_id=user_id
    )

    return {
        "message": "Invitation sent successfully",
        "user": item
    }


@router.get("/users/me")
def get_authenticated_user(
    auth: dict = Depends(get_current_user_with_token)
):
    user = auth["user"]
    access_token = auth["access_token"]
    sid = auth.get("session_id")

    mfa_enabled = None
    if sid:
        bff_session = session_store.get(sid)
        if bff_session is not None:
            if bff_session.mfa_enabled is None:
                bff_session.mfa_enabled = get_cognito_user_mfa_status(access_token)
            mfa_enabled = bff_session.mfa_enabled
    else:
        mfa_enabled = get_cognito_user_mfa_status(access_token)

    return {
        "user_id": user["user_id"],
        "email": user["email"],
        "tenant_id": user["tenant_id"],
        "role": user["role"],
        "status": "ACTIVE",
        "authenticated": True,
        "mfa_enabled": mfa_enabled
    }


@router.get("/tenants/{tenant_id}/users")
def get_tenant_users(
    tenant_id: str,
    current_user: dict = Depends(require_permission("users:read"))
):
    authenticated_tenant_id = current_user["tenant_id"]

    if tenant_id != authenticated_tenant_id:
        raise HTTPException(
            status_code=403,
            detail="Access denied: cross-tenant access is forbidden"
        )

    tenant_response = tenants_table.get_item(
        Key={"tenant_id": authenticated_tenant_id}
    )
    tenant = tenant_response.get("Item")

    if not tenant or tenant.get("status") != "ACTIVE":
        raise HTTPException(
            status_code=403,
            detail="Tenant is unavailable"
        )

    query_kwargs = {
        "IndexName": "tenant_id-email-index",
        "KeyConditionExpression": Key("tenant_id").eq(authenticated_tenant_id)
    }
    users = []
    response = users_table.query(**query_kwargs)
    while True:
        users.extend(
            item for item in response.get("Items", [])
            if not is_cognito_sub_lock(item)
        )
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            break
        response = users_table.query(
            **query_kwargs,
            ExclusiveStartKey=last_key
        )

    return {
        "tenant_id": authenticated_tenant_id,
        "users": users
    }


def get_tenant_user(user_id: str, tenant_id: str):
    if not user_id.strip() or user_id.startswith("SUB#"):
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    response = users_table.get_item(
        Key={"user_id": user_id}
    )

    target_user = response.get("Item")

    if not target_user or is_cognito_sub_lock(target_user):
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    if target_user.get("tenant_id") != tenant_id:
        raise HTTPException(
            status_code=403,
            detail="Cross-tenant access is forbidden"
        )

    return target_user


@router.patch("/users/{user_id}/deactivate")
def deactivate_user(
    user_id: str,
    current_user: dict = Depends(require_permission("users:update"))
):
    tenant_id = current_user["tenant_id"]

    target_user = get_tenant_user(user_id, tenant_id)
    cognito_username = target_user.get("cognito_username")
    if not cognito_username:
        raise HTTPException(
            status_code=400,
            detail="User is missing Cognito identity mapping"
        )

    # 1. Atomically block user in DynamoDB and record USER_DEACTIVATED audit.
    try:
        deactivate_user_with_audit(
            user_id=user_id,
            tenant_id=tenant_id,
            actor=current_user
        )
    except ClientError as exc:
        logger.error(
            "Atomic user deactivation failed: code=%s user_id=%s tenant_id=%s",
            exc.response.get("Error", {}).get("Code"),
            user_id,
            tenant_id
        )
        raise HTTPException(
            status_code=500,
            detail="Unable to deactivate user"
        )

    # 2. Disable Cognito account (external service, not atomic with DynamoDB).
    try:
        cognito_client.admin_disable_user(
            UserPoolId=COGNITO_USER_POOL_ID,
            Username=cognito_username
        )
    except ClientError as exc:
        logger.error(
            "Cognito disable failed: code=%s user_id=%s tenant_id=%s",
            exc.response.get("Error", {}).get("Code"),
            user_id,
            tenant_id
        )
        try:
            log_audit_event(
                tenant_id=tenant_id,
                actor=current_user,
                action="USER_COGNITO_DISABLE_FAILED",
                resource_type="USER",
                resource_id=user_id,
                result="FAILURE"
            )
        except Exception:
            logger.exception(
                "Failed to record Cognito disable failure audit: user_id=%s tenant_id=%s",
                user_id,
                tenant_id
            )
        raise HTTPException(
            status_code=502,
            detail="User blocked in application, but Cognito disable failed"
        )

    return {
        "message": "User deactivated successfully",
        "user_id": user_id,
        "status": "INACTIVE"
    }


@router.patch("/users/{user_id}/activate")
def activate_user(
    user_id: str,
    current_user: dict = Depends(require_permission("users:update"))
):
    tenant_id = current_user["tenant_id"]

    target_user = get_tenant_user(user_id, tenant_id)
    cognito_username = target_user.get("cognito_username")
    if not cognito_username:
        raise HTTPException(
            status_code=400,
            detail="User is missing Cognito identity mapping"
        )

    # Enable Cognito account first.
    try:
        cognito_client.admin_enable_user(
            UserPoolId=COGNITO_USER_POOL_ID,
            Username=cognito_username
        )
    except ClientError:
        raise HTTPException(
            status_code=502,
            detail="Unable to enable Cognito account"
        )

    # Activate application user and record audit atomically.
    try:
        activate_user_with_audit(
            user_id=user_id,
            tenant_id=tenant_id,
            actor=current_user
        )
    except ClientError as exc:
        logger.error(
            "Atomic user activation failed: code=%s user_id=%s tenant_id=%s",
            exc.response.get("Error", {}).get("Code"),
            user_id,
            tenant_id
        )
        raise HTTPException(
            status_code=500,
            detail="Cognito enabled, but application activation failed. User remains blocked by application authorization."
        )

    return {
        "message": "User activated successfully",
        "user_id": user_id,
        "status": "ACTIVE"
    }
