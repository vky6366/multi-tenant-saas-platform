
import logging
import re
from datetime import datetime, timezone
from typing import Literal

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query
)
from pydantic import BaseModel, Field, field_validator
from botocore.exceptions import ClientError
from boto3.dynamodb.conditions import Attr

from app.auth.dependencies import (
    get_current_user_from_token,
    require_platform_admin
)
from app.database.dynamodb import (
    feature_flags_table,
    tenants_table
)
from app.services.feature_flags import evaluate_feature_flag
from app.services.audit import (
    save_feature_flag_with_audit,
    remove_feature_flag_with_audit
)


router = APIRouter(prefix="/features", tags=["Feature Flags"])
logger = logging.getLogger(__name__)


# --------------------------------------------------
# Request model
# --------------------------------------------------

class FeatureFlagUpdate(BaseModel):
    scope_type: Literal["GLOBAL", "ENVIRONMENT", "TENANT"]
    scope_value: str | None = None

    enabled: bool

    rollout_percentage: int | None = Field(
        default=None,
        ge=0,
        le=100
    )

    description: str | None = Field(default=None, max_length=500)
    owner: str | None = Field(default=None, min_length=1, max_length=120)

    expires_at: datetime | None = None

    status: Literal[
        "ACTIVE",
        "DEPRECATED",
        "PENDING_REMOVAL",
        "REMOVED"
    ] | None = None

    @field_validator("expires_at")
    @classmethod
    def validate_expiry(cls, value):
        if value is not None and value.tzinfo is None:
            raise ValueError("expires_at must include a timezone")
        return value


# --------------------------------------------------
# Stale feature flag detection
# --------------------------------------------------

@router.get("/admin/stale")
async def get_stale_feature_flags(
    admin: dict = Depends(require_platform_admin)
):
    stale_flags = []
    now = datetime.now(timezone.utc)

    try:
        response = feature_flags_table.scan()

        while True:
            for item in response.get("Items", []):
                reason = None

                if item.get("status") == "DEPRECATED":
                    reason = "DEPRECATED"

                elif item.get("expires_at"):
                    try:
                        expiry = datetime.fromisoformat(
                            item["expires_at"].replace("Z", "+00:00")
                        )

                        if expiry.tzinfo is None:
                            reason = "INVALID_EXPIRY"
                        elif now >= expiry:
                            reason = "EXPIRED"

                    except (ValueError, TypeError, AttributeError):
                        reason = "INVALID_EXPIRY"

                if reason:
                    stale_flags.append({
                        "flag_key": item["flag_key"],
                        "scope_key": item["scope_key"],
                        "reason": reason,
                        "owner": item.get("owner"),
                        "expires_at": item.get("expires_at")
                    })

            last_key = response.get("LastEvaluatedKey")

            if not last_key:
                break

            response = feature_flags_table.scan(
                ExclusiveStartKey=last_key
            )

    except ClientError:
        logger.exception("Unable to scan feature flags")
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve stale feature flags"
        )

    return {
        "count": len(stale_flags),
        "items": stale_flags
    }


# --------------------------------------------------
# Soft removal
# --------------------------------------------------

@router.post("/{flag_key}/remove")
async def remove_feature_flag(
    flag_key: str,
    scope_type: Literal["GLOBAL", "ENVIRONMENT", "TENANT"],
    scope_value: str | None = None,
    admin: dict = Depends(require_platform_admin)
):
    if not re.fullmatch(r"[a-z][a-z0-9_]{2,63}", flag_key):
        raise HTTPException(400, "Invalid feature flag name")

    if scope_type == "GLOBAL":
        if scope_value is not None:
            raise HTTPException(400, "GLOBAL scope cannot have a value")

        scope_key = "GLOBAL"

    elif scope_type == "ENVIRONMENT":
        value = (scope_value or "").strip()

        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,32}", value):
            raise HTTPException(400, "Invalid environment name")

        scope_key = f"ENV#{value}"

    else:
        value = (scope_value or "").strip()

        if not value:
            raise HTTPException(400, "Tenant ID is required")

        scope_key = f"TENANT#{value}"

    key = {
        "flag_key": flag_key,
        "scope_key": scope_key
    }

    previous = feature_flags_table.get_item(
        Key=key
    ).get("Item")

    if not previous:
        raise HTTPException(404, "Feature flag not found")

    if previous.get("status") == "REMOVED":
        raise HTTPException(409, "Feature flag already removed")

    if previous.get("status") != "PENDING_REMOVAL":
        raise HTTPException(
            409,
            "Feature flag must be pending removal first"
        )

    timestamp = datetime.now(timezone.utc).isoformat()

    flag_item = {
        **previous,
        "status": "REMOVED",
        "updated_at": timestamp,
        "updated_by": admin["user_id"]
    }

    try:
        remove_feature_flag_with_audit(
            flag_item=flag_item,
            actor=admin
        )

    except ClientError as exc:
        error_code = exc.response.get("Error", {}).get("Code")
        reasons = exc.response.get("CancellationReasons", [])
        is_conditional_conflict = (
            error_code == "ConditionalCheckFailedException"
            or (
                error_code == "TransactionCanceledException"
                and any(
                    reason.get("Code") == "ConditionalCheckFailed"
                    for reason in reasons
                )
            )
        )
        if is_conditional_conflict:
            raise HTTPException(
                409,
                "Feature flag removal was already processed"
            )

        logger.exception("Feature flag removal transaction failed")
        raise HTTPException(
            500,
            "Unable to remove feature flag"
        )

    except Exception:
        logger.exception(
            "Feature flag removal failed: flag_key=%s scope_key=%s",
            flag_key,
            scope_key
        )
        raise HTTPException(
            500,
            "Unable to remove feature flag"
        )

    return {
        "message": "Feature flag soft-removed",
        "flag_key": flag_key,
        "scope_key": scope_key,
        "status": "REMOVED"
    }


# --------------------------------------------------
# Feature flag inventory with filters
# --------------------------------------------------

@router.get("/admin")
async def get_feature_flag_inventory(
    status: Literal[
        "ACTIVE",
        "DEPRECATED",
        "PENDING_REMOVAL",
        "REMOVED"
    ] | None = None,

    owner: str | None = Query(
        default=None,
        min_length=1,
        max_length=120
    ),

    scope_type: Literal[
        "GLOBAL",
        "ENVIRONMENT",
        "TENANT"
    ] | None = None,

    admin: dict = Depends(require_platform_admin)
):
    items = []

    filter_expression = None

    if status:
        filter_expression = Attr("status").eq(status)

    if owner:
        owner = owner.strip()

        if not owner:
            raise HTTPException(400, "Owner cannot be empty")

        condition = Attr("owner").eq(owner)

        filter_expression = (
            condition if filter_expression is None
            else filter_expression & condition
        )

    if scope_type == "GLOBAL":
        condition = Attr("scope_key").eq("GLOBAL")

    elif scope_type == "ENVIRONMENT":
        condition = Attr("scope_key").begins_with("ENV#")

    elif scope_type == "TENANT":
        condition = Attr("scope_key").begins_with("TENANT#")

    else:
        condition = None

    if condition is not None:
        filter_expression = (
            condition if filter_expression is None
            else filter_expression & condition
        )

    scan_kwargs = {
        "ProjectionExpression": (
            "flag_key, scope_key, enabled, rollout_percentage, #status, "
            "description, #owner, expires_at, "
            "created_at, updated_at, updated_by"
        ),
        "ExpressionAttributeNames": {
            "#status": "status",
            "#owner": "owner"
        }
    }

    if filter_expression is not None:
        scan_kwargs["FilterExpression"] = filter_expression

    try:
        response = feature_flags_table.scan(**scan_kwargs)

        while True:
            items.extend(response.get("Items", []))

            last_key = response.get("LastEvaluatedKey")

            if not last_key:
                break

            response = feature_flags_table.scan(
                **scan_kwargs,
                ExclusiveStartKey=last_key
            )

    except ClientError:
        logger.exception("Unable to retrieve feature flag inventory")
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve feature flag inventory"
        )

    return {
        "count": len(items),
        "filters": {
            "status": status,
            "owner": owner,
            "scope_type": scope_type
        },
        "items": items
    }


# --------------------------------------------------
# Evaluate feature flag
# --------------------------------------------------

@router.get("/{flag_key}")
async def get_feature_flag(
    flag_key: str,
    current_user: dict = Depends(get_current_user_from_token)
):
    if not re.fullmatch(r"[a-z][a-z0-9_]{2,63}", flag_key):
        raise HTTPException(400, "Invalid feature flag name")

    enabled = evaluate_feature_flag(
        flag_key=flag_key,
        tenant_id=current_user["tenant_id"],
        user_id=current_user["user_id"]
    )

    return {
        "flag_key": flag_key,
        "enabled": enabled
    }


# --------------------------------------------------
# Create or update feature flag
# --------------------------------------------------

@router.put("/{flag_key}")
async def update_feature_flag(
    flag_key: str,
    payload: FeatureFlagUpdate,
    admin: dict = Depends(require_platform_admin)
):
    if not re.fullmatch(r"[a-z][a-z0-9_]{2,63}", flag_key):
        raise HTTPException(400, "Invalid feature flag name")

    # Resolve scope.
    if payload.scope_type == "GLOBAL":

        if payload.scope_value is not None:
            raise HTTPException(400, "GLOBAL scope cannot have a value")

        scope_key = "GLOBAL"

    elif payload.scope_type == "ENVIRONMENT":

        value = (payload.scope_value or "").strip()

        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,32}", value):
            raise HTTPException(400, "Invalid environment name")

        scope_key = f"ENV#{value}"

    else:

        value = (payload.scope_value or "").strip()

        if not value:
            raise HTTPException(400, "Tenant ID is required")

        tenant_response = tenants_table.get_item(
            Key={"tenant_id": value}
        )

        tenant = tenant_response.get("Item")

        if not tenant or tenant.get("status") != "ACTIVE":
            raise HTTPException(404, "Active tenant not found")

        scope_key = f"TENANT#{value}"

    key = {
        "flag_key": flag_key,
        "scope_key": scope_key
    }

    # Read previous configuration.
    previous = feature_flags_table.get_item(
        Key=key
    ).get("Item")

    # Prevent reactivation of removed flags.
    if previous and previous.get("status") == "REMOVED":
        raise HTTPException(
            status_code=409,
            detail="Removed feature flags cannot be reactivated"
        )

    timestamp = datetime.now(timezone.utc).isoformat()

    fields = payload.model_fields_set

    # Preserve expiry.
    expires_at = (
        payload.expires_at
        if "expires_at" in fields
        else previous.get("expires_at") if previous else None
    )

    if isinstance(expires_at, datetime):
        expires_at = expires_at.astimezone(timezone.utc).isoformat()

    # Preserve rollout percentage.
    rollout_percentage = (
        payload.rollout_percentage
        if "rollout_percentage" in fields
        else previous.get("rollout_percentage", 100)
        if previous else 100
    )

    flag_item = {
        "flag_key": flag_key,
        "scope_key": scope_key,
        "enabled": payload.enabled,

        "rollout_percentage": rollout_percentage,

        "description": (
            payload.description
            if "description" in fields
            else previous.get("description", "") if previous else ""
        ),

        "owner": (
            payload.owner
            if "owner" in fields
            else previous.get("owner", admin["email"])
            if previous else admin["email"]
        ),

        "created_at": (
            previous.get("created_at", timestamp)
            if previous else timestamp
        ),

        "expires_at": expires_at,

        "status": (
            payload.status
            if "status" in fields
            else previous.get("status", "ACTIVE")
            if previous else "ACTIVE"
        ),

        "updated_at": timestamp,
        "updated_by": admin["user_id"]
    }

    try:
        save_feature_flag_with_audit(
            flag_item=flag_item,
            actor=admin,
            previous=previous
        )

    except Exception:
        logger.exception(
            "Feature flag transaction failed: flag_key=%s scope_key=%s actor_user_id=%s",
            flag_key,
            scope_key,
            admin["user_id"]
        )

        raise HTTPException(
            status_code=500,
            detail="Unable to update feature flag"
        )

    return {
        "message": "Feature flag updated",
        "flag_key": flag_key,
        "scope_key": scope_key,
        "enabled": payload.enabled,
        "rollout_percentage": rollout_percentage
    }
