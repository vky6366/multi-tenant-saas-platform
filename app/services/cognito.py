
import base64
import hashlib
import hmac

from botocore.exceptions import ClientError

from app.database.dynamodb import cognito_client
from app.config import (
    COGNITO_USER_POOL_ID,
    COGNITO_CLIENT_ID,
    COGNITO_CLIENT_SECRET
)


def get_secret_hash(username: str) -> str:
    message = username + COGNITO_CLIENT_ID

    digest = hmac.new(
        COGNITO_CLIENT_SECRET.encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha256
    ).digest()

    return base64.b64encode(digest).decode("utf-8")


def create_cognito_user(email: str):
    response = cognito_client.admin_create_user(
        UserPoolId=COGNITO_USER_POOL_ID,
        Username=email,
        UserAttributes=[
            {"Name": "email", "Value": email}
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


def initiate_password_auth(username: str, temporary_password: str):
    return cognito_client.initiate_auth(
        ClientId=COGNITO_CLIENT_ID,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={
            "USERNAME": username,
            "PASSWORD": temporary_password,
            "SECRET_HASH": get_secret_hash(username)
        }
    )


def respond_to_new_password_challenge(
    username: str,
    session: str,
    new_password: str
):
    return cognito_client.respond_to_auth_challenge(
        ClientId=COGNITO_CLIENT_ID,
        ChallengeName="NEW_PASSWORD_REQUIRED",
        Session=session,
        ChallengeResponses={
            "USERNAME": username,
            "NEW_PASSWORD": new_password,
            "SECRET_HASH": get_secret_hash(username)
        }
    )


def respond_to_mfa_challenge(
    username: str,
    session: str,
    mfa_code: str
):
    return cognito_client.respond_to_auth_challenge(
        ClientId=COGNITO_CLIENT_ID,
        ChallengeName="SOFTWARE_TOKEN_MFA",
        Session=session,
        ChallengeResponses={
            "USERNAME": username,
            "SOFTWARE_TOKEN_MFA_CODE": mfa_code,
            "SECRET_HASH": get_secret_hash(username)
        }
    )


def delete_cognito_user(username: str):
    cognito_client.admin_delete_user(
        UserPoolId=COGNITO_USER_POOL_ID,
        Username=username
    )

def refresh_access_token(username: str, refresh_token: str):
    return cognito_client.initiate_auth(
        ClientId=COGNITO_CLIENT_ID,
        AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={
            "REFRESH_TOKEN": refresh_token,
            "SECRET_HASH": get_secret_hash(username)
        }
    )


def revoke_cognito_token(refresh_token: str) -> None:
    cognito_client.revoke_token(
        Token=refresh_token,
        ClientId=COGNITO_CLIENT_ID,
        ClientSecret=COGNITO_CLIENT_SECRET
    )


def get_cognito_user_mfa_status(access_token: str) -> bool | None:
    """Return True/False when Cognito reports MFA preferences, or None if unavailable."""
    try:
        user_info = cognito_client.get_user(AccessToken=access_token)
    except ClientError:
        return None

    mfa_settings = user_info.get("UserMFASettingList") or []
    preferred = user_info.get("PreferredMfaSetting")
    return bool(mfa_settings or preferred)