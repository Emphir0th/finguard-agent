"""Authentication and RBAC policy exports."""

from finguard.auth.policies import DEMO_TOKEN_ROLE_MAP, ROLE_POLICIES, RolePolicy, list_roles
from finguard.auth.rbac import (
    AuthenticationError,
    AuthorizationError,
    can_access_document,
    require_tool_access,
    resolve_security_context,
)

__all__ = [
    "AuthenticationError",
    "AuthorizationError",
    "DEMO_TOKEN_ROLE_MAP",
    "ROLE_POLICIES",
    "RolePolicy",
    "can_access_document",
    "list_roles",
    "require_tool_access",
    "resolve_security_context",
]
