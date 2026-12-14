"""SecurityContext resolution and RBAC enforcement helpers."""

import json
from typing import Literal

from finguard.auth.policies import DEMO_TOKEN_ROLE_MAP, ROLE_POLICIES, RolePolicy
from finguard.config import Settings, get_settings
from finguard.schemas import ClearanceLevel, SecurityContext


class AuthenticationError(Exception):
    """Raised when credentials are missing, malformed, or invalid (HTTP 401)."""


class AuthorizationError(PermissionError):
    """Raised when an authenticated or demo caller lacks permission (HTTP 403)."""


def _build_security_context(
    policy: RolePolicy,
    auth_method: Literal["bearer_token", "demo_header", "default_guest"],
) -> SecurityContext:
    return SecurityContext(
        user_id=policy.user_id,
        tenant_id=policy.tenant_id,
        department=policy.department,
        role=policy.role,
        clearance_level=policy.clearance_level,
        allowed_tools=policy.allowed_tools,
        auth_method=auth_method,
    )


def _load_configured_tokens(settings: Settings) -> dict[str, str]:
    raw = (settings.AUTH_TOKENS_JSON or "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AuthenticationError("Invalid AUTH_TOKENS_JSON configuration") from exc
    if not isinstance(parsed, dict):
        raise AuthenticationError("AUTH_TOKENS_JSON must map tokens to role names")
    return {str(k): str(v) for k, v in parsed.items()}


def resolve_security_context(
    authorization: str | None = None,
    demo_role: str | None = None,
    request_role: str | None = None,
    settings: Settings | None = None,
) -> SecurityContext:
    """Resolve an immutable SecurityContext using fail-closed RBAC rules."""
    cfg = settings or get_settings()

    if authorization is not None and authorization.strip():
        parts = authorization.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            raise AuthenticationError("Malformed Authorization header; expected 'Bearer <token>'")

        token = parts[1].strip()
        token_map = _load_configured_tokens(cfg)
        role_name = token_map.get(token)

        if role_name is None and cfg.ALLOW_DEMO_ROLE_HEADER:
            role_name = DEMO_TOKEN_ROLE_MAP.get(token)

        if role_name is None or role_name not in ROLE_POLICIES:
            raise AuthenticationError("Invalid or unrecognized Bearer token")

        return _build_security_context(ROLE_POLICIES[role_name], auth_method="bearer_token")

    if cfg.ALLOW_DEMO_ROLE_HEADER:
        selected_role = (demo_role or "").strip() or (request_role or "").strip()
        if selected_role:
            policy = ROLE_POLICIES.get(selected_role)
            if policy is None:
                raise AuthorizationError(f"Unknown role: '{selected_role}'")
            return _build_security_context(policy, auth_method="demo_header")

        return _build_security_context(ROLE_POLICIES["bank_guest"], auth_method="default_guest")

    raise AuthenticationError("Authentication required: Bearer token missing")


def require_tool_access(ctx: SecurityContext, tool_name: str) -> None:
    """Enforce SecurityContext.allowed_tools before executing a tool."""
    if tool_name not in ctx.allowed_tools:
        raise PermissionError(
            f"Role '{ctx.role}' is not authorized to invoke tool '{tool_name}'"
        )


def can_access_document(
    ctx: SecurityContext,
    *,
    tenant_id: str,
    department: str,
    clearance_level: int | ClearanceLevel,
) -> bool:
    """Verify tenant, department, and clearance isolation for a document or chunk."""
    return (
        ctx.tenant_id == tenant_id
        and int(clearance_level) <= int(ctx.clearance_level)
        and department in ("ALL", ctx.department)
    )
