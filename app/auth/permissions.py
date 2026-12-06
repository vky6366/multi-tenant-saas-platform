# Role-to-permission mapping

ROLE_PERMISSIONS = {
    "BASIC": frozenset({
        "profile:read",
        "profile:update",
    }),
    "PRO": frozenset({
        "profile:read",
        "profile:update",
        "reports:read",
        "features:basic",
    }),
    "ADVANCED": frozenset({
        "profile:read",
        "profile:update",
        "reports:read",
        "reports:export",
        "features:basic",
        "features:advanced",
    }),
    "ADMIN": frozenset({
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
        "audit:read",
    }),
}


def get_permissions(role: str):
    return ROLE_PERMISSIONS.get(role, [])


def has_permission(role: str, permission: str):
    permissions = get_permissions(role)
    return permission in permissions