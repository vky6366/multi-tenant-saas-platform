import logging
from datetime import datetime, timezone
from uuid import uuid4

from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Request

from app.database.dynamodb import (
    get_user_by_cognito_sub,
    is_cognito_sub_lock,
    tenants_table,
    users_table
)
from app.services.audit import provision_sso_user_with_audit
from app.services.enterprise_mapping import get_enterprise_mapping

router = APIRouter(prefix="/sso", tags=["Enterprise SSO"])
logger = logging.getLogger(__name__)


@router.post("/auto-provision")
async def auto_provision_user(request: Request):

    # 1. Read identity exclusively from the temporary first-time SSO session
    session_user = request.session.get("sso_pending")

    if (
        not isinstance(session_user, dict)
        or session_user.get("purpose") != "sso_auto_provision"
    ):
        request.session.pop("sso_pending", None)
        raise HTTPException(401, "Authentication required")

    try:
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

        # 4. Reject if this Cognito identity already exists
        existing_user = get_user_by_cognito_sub(cognito_sub)

        if existing_user:
            if existing_user.get("tenant_id") != tenant_id:
                raise HTTPException(403, "Identity belongs to another tenant")

            if existing_user.get("status") != "ACTIVE":
                raise HTTPException(403, "User account is inactive")

            raise HTTPException(409, "User identity is already provisioned")

        # 5. Prevent automatic linking to an existing email account
        existing_email = users_table.query(
            IndexName="tenant_id-email-index",
            KeyConditionExpression=(
                Key("tenant_id").eq(tenant_id)
                & Key("email").eq(email)
            )
        )

        existing_emails = [
            item for item in existing_email.get("Items", [])
            if not is_cognito_sub_lock(item)
        ]
        if existing_emails:
            raise HTTPException(
                409,
                "An account with this email already exists. Admin approval is required."
            )

        # 6. Always provision SSO users with least-privilege BASIC role
        user_id = str(uuid4())
        timestamp = datetime.now(timezone.utc).isoformat()
        assigned_role = "BASIC"

        user = {
            "user_id": user_id,
            "tenant_id": tenant_id,
            "cognito_sub": cognito_sub,
            "email": email,
            "role": assigned_role,
            "status": "ACTIVE",
            "identity_provider": "MicrosoftEntraID",
            "entra_tenant_id": entra_tid,
            "created_at": timestamp
        }

        # 7. Atomically reserve cognito_sub uniqueness, create user, and record audit
        try:
            provision_sso_user_with_audit(user)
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
                raise HTTPException(
                    409,
                    "User identity is already provisioned"
                )

            logger.error(
                "SSO provisioning transaction failed: code=%s tenant_id=%s",
                error_code,
                tenant_id
            )
            raise HTTPException(500, "User provisioning failed")

        return {
            "message": "User provisioned successfully",
            "user_id": user_id,
            "tenant_id": tenant_id,
            "role": assigned_role
        }
    finally:
        request.session.pop("sso_pending", None)
        if not request.session.get("sid"):
            request.session.clear()
