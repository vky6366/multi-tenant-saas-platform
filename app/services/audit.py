
import logging
from datetime import datetime, timezone
from uuid import uuid4

from boto3.dynamodb.types import TypeSerializer
from botocore.exceptions import ClientError

from app.database.dynamodb import audit_logs_table, dynamodb_client

logger = logging.getLogger(__name__)

serializer = TypeSerializer()
def serialize_item(item: dict) -> dict:
    return {
        key: serializer.serialize(value)
        for key, value in item.items()
    }

def log_audit_event(
    tenant_id: str,
    actor: dict,
    action: str,
    resource_type: str,
    resource_id: str,
    result: str = "SUCCESS",
    details: dict | None = None
):
    timestamp = datetime.now(timezone.utc).isoformat()

    event_id = f"{timestamp}#{uuid4()}"

    item = {
        "tenant_id": tenant_id,
        "event_id": event_id,
        "actor_user_id": actor["user_id"],
        "actor_email": actor["email"],
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "result": result,
        "timestamp": timestamp
    }

    if details is not None:
        item["details"] = details

    audit_logs_table.put_item(
        Item=item,
        ConditionExpression="attribute_not_exists(tenant_id)"
    )

    return item




def save_feature_flag_with_audit(
    flag_item: dict,
    actor: dict,
    previous: dict | None
):
    timestamp = datetime.now(timezone.utc).isoformat()
    event_id = f"{timestamp}#{uuid4()}"

    fields_to_track = [
        "enabled",
        "description",
        "owner",
        "expires_at",
        "status",
        "rollout_percentage"
    ]

    changes = {}

    for field in fields_to_track:
        old_value = previous.get(field) if previous else None
        new_value = flag_item.get(field)

        if old_value != new_value:
            changes[field] = {
                "old": old_value,
                "new": new_value
            }

    audit_item = {
        "tenant_id": "PLATFORM",
        "event_id": event_id,
        "actor_user_id": actor["user_id"],
        "actor_email": actor["email"],
        "action": "FEATURE_FLAG_UPDATED",
        "resource_type": "FEATURE_FLAG",
        "resource_id": (
            f"{flag_item['flag_key']}:{flag_item['scope_key']}"
        ),
        "result": "SUCCESS",
        "timestamp": timestamp,
        "details": {
            "scope_key": flag_item["scope_key"],
            "changes": changes
        }
    }

    dynamodb_client.transact_write_items(
        TransactItems=[
            {
                "Put": {
                    "TableName": "FeatureFlags",
                    "Item": serialize_item(flag_item)
                }
            },
            {
                "Put": {
                    "TableName": "AuditLogs",
                    "Item": serialize_item(audit_item),
                    "ConditionExpression": (
                        "attribute_not_exists(#tenant_id) "
                        "AND attribute_not_exists(#event_id)"
                    ),
                    "ExpressionAttributeNames": {
                        "#tenant_id": "tenant_id",
                        "#event_id": "event_id"
                    }
                }
            }
        ]
    )

    return audit_item


def remove_feature_flag_with_audit(
    flag_item: dict,
    actor: dict
):
    timestamp = datetime.now(timezone.utc).isoformat()
    event_id = f"{timestamp}#{uuid4()}"

    audit_item = {
        "tenant_id": "PLATFORM",
        "event_id": event_id,
        "actor_user_id": actor["user_id"],
        "actor_email": actor["email"],
        "action": "FEATURE_FLAG_REMOVED",
        "resource_type": "FEATURE_FLAG",
        "resource_id": (
            f"{flag_item['flag_key']}:{flag_item['scope_key']}"
        ),
        "result": "SUCCESS",
        "timestamp": timestamp,
        "details": {
            "scope_key": flag_item["scope_key"],
            "changes": {
                "status": {
                    "old": "PENDING_REMOVAL",
                    "new": "REMOVED"
                }
            }
        }
    }

    try:
        dynamodb_client.transact_write_items(
            TransactItems=[
                {
                    "Put": {
                        "TableName": "FeatureFlags",
                        "Item": serialize_item(flag_item),
                        "ConditionExpression": (
                            "#status = :expected_status"
                        ),
                        "ExpressionAttributeNames": {
                            "#status": "status"
                        },
                        "ExpressionAttributeValues": {
                            ":expected_status": {"S": "PENDING_REMOVAL"}
                        }
                    }
                },
                {
                    "Put": {
                        "TableName": "AuditLogs",
                        "Item": serialize_item(audit_item),
                        "ConditionExpression": (
                            "attribute_not_exists(#tenant_id) "
                            "AND attribute_not_exists(#event_id)"
                        ),
                        "ExpressionAttributeNames": {
                            "#tenant_id": "tenant_id",
                            "#event_id": "event_id"
                        }
                    }
                }
            ]
        )

    except ClientError:
        logger.exception(
            "Feature flag removal transaction failed: flag_key=%s",
            flag_item["flag_key"]
        )
        raise

    return audit_item


def activate_invited_user_with_audit(
    user: dict,
    cognito_sub: str,
    activated_at: str
) -> dict:
    """Atomically activate a PENDING user and record USER_INVITATION_ACCEPTED."""
    event_id = f"{activated_at}#{uuid4()}"

    audit_item = {
        "tenant_id": user["tenant_id"],
        "event_id": event_id,
        "actor_user_id": user["user_id"],
        "actor_email": user["email"],
        "action": "USER_INVITATION_ACCEPTED",
        "resource_type": "USER",
        "resource_id": user["user_id"],
        "result": "SUCCESS",
        "timestamp": activated_at
    }

    dynamodb_client.transact_write_items(
        TransactItems=[
            {
                "Update": {
                    "TableName": "User",
                    "Key": serialize_item({"user_id": user["user_id"]}),
                    "UpdateExpression": (
                        "SET #status = :active, "
                        "activated_at = :activated_at, "
                        "invitation_accepted_at = :invitation_accepted_at"
                    ),
                    "ConditionExpression": (
                        "#status = :pending AND cognito_sub = :sub"
                    ),
                    "ExpressionAttributeNames": {
                        "#status": "status"
                    },
                    "ExpressionAttributeValues": serialize_item({
                        ":active": "ACTIVE",
                        ":pending": "PENDING",
                        ":sub": cognito_sub,
                        ":activated_at": activated_at,
                        ":invitation_accepted_at": activated_at
                    })
                }
            },
            {
                "Put": {
                    "TableName": "AuditLogs",
                    "Item": serialize_item(audit_item),
                    "ConditionExpression": (
                        "attribute_not_exists(#tenant_id) "
                        "AND attribute_not_exists(#event_id)"
                    ),
                    "ExpressionAttributeNames": {
                        "#tenant_id": "tenant_id",
                        "#event_id": "event_id"
                    }
                }
            }
        ]
    )

    return audit_item


def _update_user_status_with_audit(
    *,
    user_id: str,
    tenant_id: str,
    actor: dict,
    status: str,
    action: str
) -> dict:
    """Atomically update a tenant user's status in DynamoDB and write an audit event."""
    timestamp = datetime.now(timezone.utc).isoformat()
    event_id = f"{timestamp}#{uuid4()}"

    audit_item = {
        "tenant_id": tenant_id,
        "event_id": event_id,
        "actor_user_id": actor["user_id"],
        "actor_email": actor["email"],
        "action": action,
        "resource_type": "USER",
        "resource_id": user_id,
        "result": "SUCCESS",
        "timestamp": timestamp
    }

    dynamodb_client.transact_write_items(
        TransactItems=[
            {
                "Update": {
                    "TableName": "User",
                    "Key": serialize_item({"user_id": user_id}),
                    "UpdateExpression": "SET #status = :status",
                    "ConditionExpression": (
                        "attribute_exists(user_id) AND tenant_id = :tenant"
                    ),
                    "ExpressionAttributeNames": {
                        "#status": "status"
                    },
                    "ExpressionAttributeValues": serialize_item({
                        ":status": status,
                        ":tenant": tenant_id
                    })
                }
            },
            {
                "Put": {
                    "TableName": "AuditLogs",
                    "Item": serialize_item(audit_item),
                    "ConditionExpression": (
                        "attribute_not_exists(#tenant_id) "
                        "AND attribute_not_exists(#event_id)"
                    ),
                    "ExpressionAttributeNames": {
                        "#tenant_id": "tenant_id",
                        "#event_id": "event_id"
                    }
                }
            }
        ]
    )

    return audit_item


def activate_user_with_audit(
    user_id: str,
    tenant_id: str,
    actor: dict
) -> dict:
    """Atomically activate a tenant user and write USER_ACTIVATED audit event."""
    return _update_user_status_with_audit(
        user_id=user_id,
        tenant_id=tenant_id,
        actor=actor,
        status="ACTIVE",
        action="USER_ACTIVATED"
    )


def deactivate_user_with_audit(
    user_id: str,
    tenant_id: str,
    actor: dict
) -> dict:
    """Atomically set user status to INACTIVE in DynamoDB and record USER_DEACTIVATED."""
    return _update_user_status_with_audit(
        user_id=user_id,
        tenant_id=tenant_id,
        actor=actor,
        status="INACTIVE",
        action="USER_DEACTIVATED"
    )


def provision_sso_user_with_audit(user: dict) -> dict:
    """Atomically reserve cognito_sub uniqueness, create user, and log audit."""
    timestamp = user["created_at"]
    event_id = f"{timestamp}#{uuid4()}"

    sub_lock_item = {
        "user_id": f"SUB#{user['cognito_sub']}",
        "locked_user_id": user["user_id"],
        "item_type": "COGNITO_SUB_LOCK",
        "created_at": timestamp
    }

    audit_item = {
        "tenant_id": user["tenant_id"],
        "event_id": event_id,
        "actor_user_id": user["user_id"],
        "actor_email": user["email"],
        "action": "SSO_USER_AUTO_PROVISIONED",
        "resource_type": "USER",
        "resource_id": user["user_id"],
        "result": "SUCCESS",
        "timestamp": timestamp
    }

    dynamodb_client.transact_write_items(
        TransactItems=[
            {
                "Put": {
                    "TableName": "User",
                    "Item": serialize_item(sub_lock_item),
                    "ConditionExpression": "attribute_not_exists(user_id)"
                }
            },
            {
                "Put": {
                    "TableName": "User",
                    "Item": serialize_item(user),
                    "ConditionExpression": "attribute_not_exists(user_id)"
                }
            },
            {
                "Put": {
                    "TableName": "AuditLogs",
                    "Item": serialize_item(audit_item),
                    "ConditionExpression": (
                        "attribute_not_exists(#tenant_id) "
                        "AND attribute_not_exists(#event_id)"
                    ),
                    "ExpressionAttributeNames": {
                        "#tenant_id": "tenant_id",
                        "#event_id": "event_id"
                    }
                }
            }
        ]
    )

    return audit_item


