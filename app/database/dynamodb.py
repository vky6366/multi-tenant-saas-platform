import os
import boto3
from boto3.dynamodb.conditions import Key

AWS_REGION = os.getenv("AWS_REGION", "ap-south-1")

if os.getenv("RENDER"):
    session = boto3.Session(region_name=AWS_REGION)
else:
    session = boto3.Session(
        profile_name="saas-dev",
        region_name=AWS_REGION
    )

# AWS service connections
dynamodb = session.resource("dynamodb")
dynamodb_client = session.client("dynamodb")
cognito_client = session.client("cognito-idp")
enterprise_mappings_table = dynamodb.Table(
    "EnterpriseIdentityMappings"
)
# DynamoDB tables
tenants_table = dynamodb.Table("Tenants")
users_table = dynamodb.Table("User")
audit_logs_table = dynamodb.Table("AuditLogs")
feature_flags_table = dynamodb.Table("FeatureFlags")

def is_cognito_sub_lock(item: dict | None) -> bool:
    """Return True for internal COGNITO_SUB_LOCK sentinel records in the User table."""
    if not isinstance(item, dict):
        return False
    user_id = str(item.get("user_id", ""))
    return (
        item.get("item_type") == "COGNITO_SUB_LOCK"
        or user_id.startswith("SUB#")
    )


def get_user_by_cognito_sub(cognito_sub: str):
    if not cognito_sub or not cognito_sub.strip():
        return None

    response = users_table.query(
        IndexName="cognito_sub-index",
        KeyConditionExpression=Key("cognito_sub").eq(cognito_sub)
    )

    items = [
        item for item in response.get("Items", [])
        if not is_cognito_sub_lock(item)
    ]

    if len(items) != 1:
        return None

    return items[0]


def get_user_by_cognito_username(username: str):
    if not username or not username.strip():
        return None

    scan_kwargs = {
        "FilterExpression": "cognito_username = :username",
        "ExpressionAttributeValues": {
            ":username": username
        }
    }

    items = []
    response = users_table.scan(**scan_kwargs)
    while True:
        items.extend(
            item for item in response.get("Items", [])
            if not is_cognito_sub_lock(item)
        )
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            break
        response = users_table.scan(
            **scan_kwargs,
            ExclusiveStartKey=last_key
        )

    if len(items) != 1:
        return None

    return items[0]
