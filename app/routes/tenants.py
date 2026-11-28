
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from datetime import datetime, timezone
from uuid import uuid4

from app.database.dynamodb import tenants_table

router = APIRouter(prefix="/tenants", tags=["Tenants"])


class TenantCreate(BaseModel):
    name: str
    plan: str


@router.post("/")
def create_tenant(tenant: TenantCreate):

    tenant_id = str(uuid4())

    item = {
        "tenant_id": tenant_id,
        "name": tenant.name,
        "plan": tenant.plan,
        "status": "ACTIVE",
        "created_at": datetime.now(timezone.utc).isoformat()
    }

    tenants_table.put_item(Item=item)

    return {
        "message": "Tenant created successfully",
        "tenant": item
    }


@router.get("/{tenant_id}")
def get_tenant(tenant_id: str):

    response = tenants_table.get_item(
        Key={"tenant_id": tenant_id}
    )

    tenant = response.get("Item")

    if not tenant:
        raise HTTPException(
            status_code=404,
            detail="Tenant not found"
        )

    return tenant