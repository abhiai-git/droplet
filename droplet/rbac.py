"""Granular RBAC: resource:action permissions, custom roles."""
PERMISSIONS = ["rules:read", "rules:write", "rules:delete", "rules:approve",
               "policies:read", "policies:write", "dmn:read", "dmn:write",
               "evaluate", "users:manage", "audit:read", "keys:manage",
               "webhooks:manage", "workspaces:manage", "export", "import"]
BUILTIN = {
    "viewer": ["rules:read", "policies:read", "dmn:read", "evaluate", "export"],
    "editor": ["rules:read", "rules:write", "rules:delete", "policies:read",
               "policies:write", "dmn:read", "dmn:write", "evaluate", "export", "import"],
    "admin": PERMISSIONS,
}
# map legacy endpoint role requirement -> permission
LEGACY = {"viewer": "evaluate", "editor": "rules:write", "admin": "users:manage"}

def permissions_for(role, custom=None):
    if custom and role in custom: return custom[role]
    return BUILTIN.get(role, [])

def can(role, permission, custom=None):
    perms = permissions_for(role, custom)
    return permission in perms or "*" in perms
