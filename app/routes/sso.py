
from datetime import datetime, timezone
from uuid import uuid4

from fastapi import APIRouter, Request, HTTPException
from boto3.dynamodb.conditions import Key

from app.database.dynamodb import (
    tenants_table,
    users_table
)
from app.services.enterprise_mapping import (
    get_enterprise_mapping
)
from app.services.audit import log_audit_event
from app.database.dynamodb import get_user_by_cognito_sub

router = APIRouter(prefix="/sso", tags=["Enterprise SSO"])


@router.post("/auto-provision")
async def auto_provision_user(request: Request):

    # 1. Read identity from the authenticated Cognito session
    session_user = request.session.get("user")

    if not session_user:
        raise HTTPException(401, "Authentication required")

    cognito_sub = session_user.get("sub")
    email = session_user.get("email")
    entra_tid = session_user.get("entra_tid")

    if not cognito_sub or not entra_tid or not email:
        raise HTTPException(403, "Required identity claims are missing")

    # 2. Find the trusted Entra organization mapping
    mapping = get_enterprise_mapping(entra_tid)

    if (
        not mapping
        or mapping.get("status") != "ACTIVE"
        or mapping.get("auto_provision") is not True
    ):
        raise HTTPException(403, "Automatic provisioning is not allowed")

    tenant_id = mapping["tenant_id"]

    # 3. Verify the SaaS tenant
    response = tenants_table.get_item(
        Key={"tenant_id": tenant_id}
    )
    tenant = response.get("Item")

    if not tenant or tenant.get("status") != "ACTIVE":
        raise HTTPException(403, "Tenant is unavailable")

    # 4. Check whether this Cognito identity already exists
    existing_user = get_user_by_cognito_sub(cognito_sub)

    if existing_user:
        if existing_user.get("tenant_id") != tenant_id:
            raise HTTPException(403, "Identity belongs to another tenant")

        if existing_user.get("status") != "ACTIVE":
            raise HTTPException(403, "User account is inactive")

        return {
            "message": "User already provisioned",
            "user_id": existing_user["user_id"],
            "tenant_id": tenant_id,
            "role": existing_user["role"]
        }

    # 5. Prevent automatic linking to an existing email account
    existing_email = users_table.query(
        IndexName="tenant_id-email-index",
        KeyConditionExpression=(
            Key("tenant_id").eq(tenant_id)
            & Key("email").eq(email)
        )
    )

    if existing_email.get("Items"):
        raise HTTPException(
            409,
            "An account with this email already exists. Admin approval is required."
        )

    # 6. Create the new tenant user
    user_id = str(uuid4())
    timestamp = datetime.now(timezone.utc).isoformat()

    user = {
        "user_id": user_id,
        "tenant_id": tenant_id,
        "cognito_sub": cognito_sub,
        "email": email,
        "role": mapping["default_role"],
        "status": "ACTIVE",
        "identity_provider": "MicrosoftEntraID",
        "entra_tenant_id": entra_tid,
        "created_at": timestamp
    }

    users_table.put_item(
        Item=user,
        ConditionExpression="attribute_not_exists(user_id)"
    )

    # 7. Record the audit event
    log_audit_event(
        tenant_id=tenant_id,
        actor={
            "user_id": user_id,
            "email": email
        },
        action="SSO_USER_AUTO_PROVISIONED",
        resource_type="USER",
        resource_id=user_id
    )

    return {
        "message": "User provisioned successfully",
        "user_id": user_id,
        "tenant_id": tenant_id,
        "role": mapping["default_role"]
    }
