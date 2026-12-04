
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


