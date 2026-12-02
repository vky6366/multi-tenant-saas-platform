
import base64
import json

from fastapi import APIRouter, Depends, HTTPException, Query
from boto3.dynamodb.conditions import Key

from app.database.dynamodb import audit_logs_table, tenants_table
from app.auth.dependencies import require_permission

router = APIRouter(tags=["Audit Logs"])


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

    # Decode pagination token
    if next_token:
        try:
            decoded = base64.urlsafe_b64decode(
                next_token.encode("utf-8")
            )
            last_key = json.loads(decoded)

            if last_key.get("tenant_id") != tenant_id:
                raise ValueError("Invalid tenant in pagination token")

            query_params["ExclusiveStartKey"] = last_key

        except Exception:
            raise HTTPException(
                status_code=400,
                detail="Invalid pagination token"
            )

    response = audit_logs_table.query(**query_params)

    # Encode next pagination token
    last_evaluated_key = response.get("LastEvaluatedKey")
    encoded_token = None

    if last_evaluated_key:
        encoded_token = base64.urlsafe_b64encode(
            json.dumps(last_evaluated_key).encode("utf-8")
        ).decode("utf-8")

    return {
        "tenant_id": tenant_id,
        "count": len(response["Items"]),
        "audit_logs": response["Items"],
        "next_token": encoded_token
    }
