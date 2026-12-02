# Role-to-permission mapping

ROLE_PERMISSIONS = {
    "BASIC": [
        "profile:read",
        "profile:update"
    ],

    "PRO": [
        "profile:read",
        "profile:update",
        "reports:read",
        "features:basic"
    ],

    "ADVANCED": [
        "profile:read",
        "profile:update",
        "reports:read",
        "reports:export",
        "features:basic",
        "features:advanced"
    ],

    "ADMIN": [
        "profile:read",
        "profile:update",
        "reports:read",
        "reports:export",
        "features:basic",
        "features:advanced",
        "users:read",
        "users:create",
        "users:update",
        "users:delete",
        "roles:assign",
        "tenant:manage",
        "audit:read"
    ]
}


def get_permissions(role: str):
    return ROLE_PERMISSIONS.get(role, [])


def has_permission(role: str, permission: str):
    permissions = get_permissions(role)
    return permission in permissions