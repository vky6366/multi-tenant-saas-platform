
from datetime import datetime, timezone
from uuid import uuid4

from app.database.dynamodb import audit_logs_table


def log_audit_event(
    tenant_id: str,
    actor: dict,
    action: str,
    resource_type: str,
    resource_id: str,
    result: str = "SUCCESS"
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

    audit_logs_table.put_item(
        Item=item,
        ConditionExpression="attribute_not_exists(tenant_id)"
    )

    return item
