from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, EmailStr
from boto3.dynamodb.conditions import Key
from datetime import datetime, timezone
from uuid import uuid4

from app.database.dynamodb import users_table, tenants_table

router = APIRouter(tags=["Users"])


class UserCreate(BaseModel):
    tenant_id: str
    email: EmailStr
    role: str


@router.post("/users")
def create_user(user: UserCreate):

    # Check whether the tenant exists
    tenant_response = tenants_table.get_item(
        Key={"tenant_id": user.tenant_id}
    )

    if "Item" not in tenant_response:
        raise HTTPException(
            status_code=404,
            detail="Tenant not found"
        )

    # Check whether this email already exists in the tenant
    existing_user = users_table.query(
        IndexName="tenant_id-email-index",
        KeyConditionExpression=(
            Key("tenant_id").eq(user.tenant_id) &
            Key("email").eq(user.email)
        )
    )

    if existing_user["Items"]:
        raise HTTPException(
            status_code=409,
            detail="User already exists in this tenant"
        )

    user_id = str(uuid4())

    item = {
        "user_id": user_id,
        "tenant_id": user.tenant_id,
        "email": str(user.email),
        "role": user.role,
        "status": "ACTIVE",
        "created_at": datetime.now(timezone.utc).isoformat()
    }

    users_table.put_item(Item=item)

    return {
        "message": "User created successfully",
        "user": item
    }


@router.get("/tenants/{tenant_id}/users")
def get_tenant_users(tenant_id: str):

    # Verify tenant exists
    tenant_response = tenants_table.get_item(
        Key={"tenant_id": tenant_id}
    )

    if "Item" not in tenant_response:
        raise HTTPException(
            status_code=404,
            detail="Tenant not found"
        )

    response = users_table.query(
        IndexName="tenant_id-email-index",
        KeyConditionExpression=Key("tenant_id").eq(tenant_id)
    )

    return {
        "tenant_id": tenant_id,
        "users": response["Items"]
    }