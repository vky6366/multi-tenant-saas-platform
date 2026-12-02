
from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel, EmailStr, ConfigDict
from typing import Literal
from boto3.dynamodb.conditions import Key
from datetime import datetime, timezone
from uuid import uuid4
from botocore.exceptions import ClientError

from app.database.dynamodb import users_table, tenants_table
from app.auth.dependencies import require_permission
from app.auth.permissions import has_permission
from app.services.cognito import (
    create_cognito_user,
    delete_cognito_user
)
from app.database.dynamodb import cognito_client
from botocore.exceptions import ClientError
from app.config import COGNITO_USER_POOL_ID
from app.services.audit import log_audit_event
router = APIRouter(tags=["Users"])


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

    if existing_user.get("Items"):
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
        "status": "ACTIVE",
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
        except Exception as cleanup_error:
            print("Cognito cleanup failed:", cleanup_error)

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

    response = users_table.query(
        IndexName="tenant_id-email-index",
        KeyConditionExpression=Key("tenant_id").eq(authenticated_tenant_id)
    )

    return {
        "tenant_id": authenticated_tenant_id,
        "users": response.get("Items", [])
    }


def get_tenant_user(user_id: str, tenant_id: str):
    response = users_table.get_item(
        Key={"user_id": user_id}
    )

    target_user = response.get("Item")

    if not target_user:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    if target_user["tenant_id"] != tenant_id:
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

    # 1. Update DynamoDB
    users_table.update_item(
        Key={"user_id": user_id},
        UpdateExpression="SET #status = :status",
        ExpressionAttributeNames={"#status": "status"},
        ExpressionAttributeValues={
            ":status": "INACTIVE",
            ":tenant": tenant_id
        },
        ConditionExpression="tenant_id = :tenant"
    )

    # 2. Disable Cognito
    try:
        cognito_client.admin_disable_user(
            UserPoolId=COGNITO_USER_POOL_ID,
            Username=target_user["cognito_username"]
        )
    except ClientError as e:
        print("Cognito Error:", e.response["Error"])
        raise HTTPException(
            status_code=502,
            detail="User blocked in application, but Cognito disable failed"
        )

    # 3. Record successful operation
    log_audit_event(
        tenant_id=tenant_id,
        actor=current_user,
        action="USER_DEACTIVATED",
        resource_type="USER",
        resource_id=user_id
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

    # Enable Cognito account first.
    try:
        cognito_client.admin_enable_user(
            UserPoolId=COGNITO_USER_POOL_ID,
            Username=target_user["cognito_username"]
        )
    except ClientError:
        raise HTTPException(
            status_code=502,
            detail="Unable to enable Cognito account"
        )

    log_audit_event(
    tenant_id=tenant_id,
    actor=current_user,
    action="USER_ACTIVATED",
    resource_type="USER",
    resource_id=user_id
    )

    # Activate application user.
    try:
        users_table.update_item(
            Key={"user_id": user_id},
            UpdateExpression="SET #status = :status",
            ExpressionAttributeNames={
                "#status": "status"
            },
            ExpressionAttributeValues={
                ":status": "ACTIVE",
                ":tenant": tenant_id
            },
            ConditionExpression="tenant_id = :tenant"
        )
    except ClientError:
        raise HTTPException(
            status_code=500,
            detail="Cognito enabled, but application activation failed. User remains blocked by application authorization."
        )

    return {
        "message": "User activated successfully",
        "user_id": user_id,
        "status": "ACTIVE"
    }
