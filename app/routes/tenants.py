from datetime import datetime, timezone
from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.auth.dependencies import (
    get_current_user_with_platform_role,
    require_platform_admin
)
from app.database.dynamodb import tenants_table

router = APIRouter(prefix="/tenants", tags=["Tenants"])


class TenantCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=120)
    plan: Literal["BASIC", "PRO", "ADVANCED", "ENTERPRISE"]

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Tenant name must contain at least 2 characters")
        return cleaned

    @field_validator("plan", mode="before")
    @classmethod
    def normalize_plan(cls, value):
        if isinstance(value, str):
            return value.strip().upper()
        return value


@router.post("/")
def create_tenant(
    tenant: TenantCreate,
    admin: dict = Depends(require_platform_admin)
):
    tenant_id = str(uuid4())

    item = {
        "tenant_id": tenant_id,
        "name": tenant.name,
        "plan": tenant.plan,
        "status": "ACTIVE",
        "created_at": datetime.now(timezone.utc).isoformat()
    }

    tenants_table.put_item(
        Item=item,
        ConditionExpression="attribute_not_exists(tenant_id)"
    )

    return {
        "message": "Tenant created successfully",
        "tenant": item
    }


@router.get("/{tenant_id}")
def get_tenant(
    tenant_id: str,
    current_user: dict = Depends(get_current_user_with_platform_role)
):
    if not tenant_id.strip():
        raise HTTPException(
            status_code=400,
            detail="Invalid tenant ID"
        )

    if (
        not current_user.get("is_platform_admin")
        and tenant_id != current_user["tenant_id"]
    ):
        raise HTTPException(
            status_code=403,
            detail="Access denied: cross-tenant access is forbidden"
        )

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
