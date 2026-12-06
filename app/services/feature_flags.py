
import hashlib
from datetime import datetime, timezone

import app.config as app_config
from app.database.dynamodb import feature_flags_table


def get_user_rollout_bucket(
    flag_key: str,
    tenant_id: str,
    user_id: str
) -> int:
    """
    Assign a stable bucket from 0 to 99.

    The same user receives the same bucket
    for the same feature flag and tenant.
    """

    identifier = f"{tenant_id}:{flag_key}:{user_id}"

    digest = hashlib.sha256(
        identifier.encode("utf-8")
    ).hexdigest()

    return int(digest[:8], 16) % 100


def evaluate_feature_flag(
    flag_key: str,
    tenant_id: str | None = None,
    user_id: str | None = None,
    environment: str | None = None
) -> bool:
    """
    Evaluate a feature flag.

    Priority:
    1. Tenant
    2. Environment
    3. Global

    Missing, invalid or unavailable flags fail closed.
    """

    if not flag_key:
        return False

    resolved_environment = (
        app_config.APP_ENV if environment is None else environment
    )

    scopes = []

    if tenant_id:
        scopes.append(f"TENANT#{tenant_id}")

    if resolved_environment:
        scopes.append(f"ENV#{resolved_environment}")

    scopes.append("GLOBAL")

    try:
        for scope_key in scopes:

            response = feature_flags_table.get_item(
                Key={
                    "flag_key": flag_key,
                    "scope_key": scope_key
                }
            )

            item = response.get("Item")

            if item is None:
                continue

            # Validate enabled.
            if type(item.get("enabled")) is not bool:
                return False

            # Only ACTIVE flags can enable functionality.
            if item.get("status", "ACTIVE") != "ACTIVE":
                return False

            # Check expiry.
            expires_at = item.get("expires_at")

            if expires_at:
                expiry = datetime.fromisoformat(
                    expires_at.replace("Z", "+00:00")
                )

                if expiry.tzinfo is None:
                    return False

                if datetime.now(timezone.utc) >= expiry:
                    return False

            # Flag is globally disabled at this scope.
            if not item["enabled"]:
                return False

            # Validate rollout percentage.
            rollout = item.get("rollout_percentage", 100)

            if type(rollout) is not int or not 0 <= rollout <= 100:
                return False

            if rollout == 0:
                return False

            if rollout == 100:
                return True

            # Partial rollout requires a user identity.
            if not tenant_id or not user_id:
                return False

            bucket = get_user_rollout_bucket(
                flag_key=flag_key,
                tenant_id=tenant_id,
                user_id=user_id
            )

            return bucket < rollout

        return False

    except Exception:
        # Fail closed on evaluation errors.
        return False
