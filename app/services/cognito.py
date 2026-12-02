
from app.database.dynamodb import cognito_client
from app.config import COGNITO_USER_POOL_ID


def create_cognito_user(email: str):
    response = cognito_client.admin_create_user(
        UserPoolId=COGNITO_USER_POOL_ID,
        Username=email,
        UserAttributes=[
            {
                "Name": "email",
                "Value": email
            },
            {
                "Name": "email_verified",
                "Value": "true"
            }
        ],
        DesiredDeliveryMediums=["EMAIL"]
    )

    user = response["User"]

    cognito_sub = next(
        attr["Value"]
        for attr in user["Attributes"]
        if attr["Name"] == "sub"
    )

    return {
        "username": user["Username"],
        "cognito_sub": cognito_sub
    }

def delete_cognito_user(email: str):
    cognito_client.admin_delete_user(
        UserPoolId=COGNITO_USER_POOL_ID,
        Username=email
    )
