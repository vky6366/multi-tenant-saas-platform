
from app.database.dynamodb import cognito_client
from app.config import COGNITO_USER_POOL_ID


def associate_software_token(access_token: str):
    return cognito_client.associate_software_token(
        AccessToken=access_token
    )


def verify_software_token(
    access_token: str,
    user_code: str
):
    return cognito_client.verify_software_token(
        AccessToken=access_token,
        UserCode=user_code,
        FriendlyDeviceName="Authenticator App"
    )


def enable_totp(access_token: str):
    return cognito_client.set_user_mfa_preference(
        AccessToken=access_token,
        SoftwareTokenMfaSettings={
            "Enabled": True,
            "PreferredMfa": True
        }
    )
