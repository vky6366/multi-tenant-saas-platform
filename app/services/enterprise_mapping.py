from app.database.dynamodb import enterprise_mappings_table


def get_enterprise_mapping(entra_tenant_id: str):
    response = enterprise_mappings_table.get_item(
        Key={"entra_tenant_id": entra_tenant_id}
    )

    return response.get("Item")


def create_enterprise_mapping(
    entra_tenant_id: str,
    tenant_id: str
):
    item = {
        "entra_tenant_id": entra_tenant_id,
        "tenant_id": tenant_id,
        "provider": "MicrosoftEntraID",
        "status": "ACTIVE",
        "auto_provision": True,
        "default_role": "BASIC"
    }

    enterprise_mappings_table.put_item(
        Item=item,
        ConditionExpression="attribute_not_exists(entra_tenant_id)"
    )

    return item