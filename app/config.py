import os
from dotenv import load_dotenv

load_dotenv()

AWS_REGION = os.getenv("AWS_REGION")

COGNITO_USER_POOL_ID = os.getenv("COGNITO_USER_POOL_ID")
COGNITO_CLIENT_ID = os.getenv("COGNITO_CLIENT_ID")
COGNITO_CLIENT_SECRET = os.getenv("COGNITO_CLIENT_SECRET")

COGNITO_DOMAIN = os.getenv("COGNITO_DOMAIN")
COGNITO_CALLBACK_URL = os.getenv("COGNITO_CALLBACK_URL")
COGNITO_LOGOUT_URI = os.getenv("COGNITO_LOGOUT_URI")

APP_ENV = (os.getenv("APP_ENV") or "production").strip().lower() or "production"
APP_SESSION_SECRET = os.getenv("APP_SESSION_SECRET")

if not APP_SESSION_SECRET:
    raise RuntimeError("APP_SESSION_SECRET is not configured")


def get_dev_refresh_interval_seconds() -> int | None:
    """Return dev-only frontend refresh interval; always disabled outside dev."""
    current_env = (os.getenv("APP_ENV") or APP_ENV).strip().lower() or APP_ENV
    if APP_ENV != "dev" or current_env != "dev":
        return None

    raw_value = os.getenv("DEV_REFRESH_INTERVAL_SECONDS")
    if not raw_value:
        return None

    try:
        seconds = int(raw_value.strip())
    except ValueError:
        return None

    if seconds <= 0:
        return None

    return max(5, seconds)