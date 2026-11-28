import boto3
from boto3.dynamodb.conditions import Key

session = boto3.Session(
    profile_name="saas-dev",
    region_name="ap-south-1"
)

dynamodb = session.resource("dynamodb")

tenants_table = dynamodb.Table("Tenants")
users_table = dynamodb.Table("User")


def get_user_by_cognito_sub(cognito_sub: str):
    response = users_table.query(
        IndexName="cognito_sub-index",
        KeyConditionExpression=Key("cognito_sub").eq(cognito_sub)
    )

    items = response.get("Items", [])

    if len(items) != 1:
        return None

    return items[0]