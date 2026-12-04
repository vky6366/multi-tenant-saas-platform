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
def get_user_by_cognito_sub(cognito_sub: str):
    response = users_table.query(
        IndexName="cognito_sub-index",
        KeyConditionExpression=Key("cognito_sub").eq(cognito_sub)
    )

    items = response.get("Items", [])

    if len(items) != 1:
        return None

    return items[0]
