import base64
import json
import logging

from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError
from fastapi import APIRouter, Depends, HTTPException, Query

from app.auth.dependencies import require_permission
from app.database.dynamodb import audit_logs_table, tenants_table

router = APIRouter(tags=["Audit Logs"])
logger = logging.getLogger(__name__)


@router.get("/tenants/{tenant_id}/audit-logs")
def get_audit_logs(
    tenant_id: str,
    limit: int = Query(default=20, ge=1, le=100),
    next_token: str | None = None,
    current_user: dict = Depends(require_permission("audit:read"))
):
    # Enforce tenant isolation
    if tenant_id != current_user["tenant_id"]:
        raise HTTPException(
            status_code=403,
            detail="Cross-tenant audit access is forbidden"
        )

    # Check tenant status
    tenant_response = tenants_table.get_item(
        Key={"tenant_id": tenant_id}
    )
    tenant = tenant_response.get("Item")

    if not tenant or tenant.get("status") != "ACTIVE":
        raise HTTPException(
            status_code=403,
            detail="Tenant is unavailable"
        )

    query_params = {
        "KeyConditionExpression": Key("tenant_id").eq(tenant_id),
        "ScanIndexForward": False,
        "Limit": limit
    }

    # Decode and strictly validate pagination token key shape and types
    if next_token:
        try:
            decoded = base64.urlsafe_b64decode(
                next_token.encode("utf-8")
            )
            last_key = json.loads(decoded.decode("utf-8"))

            if (
                not isinstance(last_key, dict)
                or set(last_key.keys()) != {"tenant_id", "event_id"}
                or not isinstance(last_key.get("tenant_id"), str)
                or not isinstance(last_key.get("event_id"), str)
                or not last_key["event_id"].strip()
                or last_key["tenant_id"] != tenant_id
            ):
                raise ValueError("Invalid pagination token key shape")

            query_params["ExclusiveStartKey"] = {
                "tenant_id": last_key["tenant_id"],
                "event_id": last_key["event_id"],
            }

        except Exception:
            raise HTTPException(
                status_code=400,
                detail="Invalid pagination token"
            )

    try:
        response = audit_logs_table.query(**query_params)
    except ClientError as exc:
        error_code = exc.response.get("Error", {}).get("Code")
        if error_code == "ValidationException":
            raise HTTPException(
                status_code=400,
                detail="Invalid pagination token"
            )
        logger.error(
            "Audit logs query failed: code=%s tenant_id=%s",
            error_code,
            tenant_id,
        )
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve audit logs"
        )

    # Encode next pagination token
    last_evaluated_key = response.get("LastEvaluatedKey")
    encoded_token = None

    if last_evaluated_key:
        encoded_token = base64.urlsafe_b64encode(
            json.dumps(last_evaluated_key).encode("utf-8")
        ).decode("utf-8")

    return {
        "tenant_id": tenant_id,
        "count": len(response.get("Items", [])),
        "audit_logs": response.get("Items", []),
        "next_token": encoded_token
    }
