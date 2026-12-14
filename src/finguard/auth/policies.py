"""Built-in 4-role RBAC policy matrix and non-production demo token definitions."""

from dataclasses import dataclass
from typing import Any

from finguard.schemas import ClearanceLevel


@dataclass(frozen=True)
class RolePolicy:
    """Immutable RBAC policy definition for an enterprise role."""

    role: str
    user_id: str
    tenant_id: str
    department: str
    clearance_level: ClearanceLevel
    allowed_tools: tuple[str, ...]
    description_zh: str
    description_en: str


ROLE_POLICIES: dict[str, RolePolicy] = {
    "bank_guest": RolePolicy(
        role="bank_guest",
        user_id="u_bank_guest",
        tenant_id="xinghai_bank",
        department="PUBLIC",
        clearance_level=ClearanceLevel.PUBLIC,
        allowed_tools=(),
        description_zh="星海银行外部访客（L1 公开权限，不可调用合规工具）",
        description_en="Xinghai Bank external guest (L1 Public clearance, no compliance tools)",
    ),
    "bank_staff": RolePolicy(
        role="bank_staff",
        user_id="u_bank_staff",
        tenant_id="xinghai_bank",
        department="retail_compliance",
        clearance_level=ClearanceLevel.INTERNAL,
        allowed_tools=("compare_policy_clauses",),
        description_zh="星海银行零售合规专员（L2 内部权限，可使用条款比对工具）",
        description_en="Xinghai Bank retail compliance staff (L2 Internal clearance, policy comparison tool)",
    ),
    "bank_compliance_director": RolePolicy(
        role="bank_compliance_director",
        user_id="u_bank_compliance_director",
        tenant_id="xinghai_bank",
        department="risk_audit",
        clearance_level=ClearanceLevel.CONFIDENTIAL,
        allowed_tools=("compare_policy_clauses", "generate_risk_checklist"),
        description_zh="星海银行风控合规总监（L3 机密权限，可使用全部合规工具）",
        description_en="Xinghai Bank risk & compliance director (L3 Confidential clearance, all compliance tools)",
    ),
    "gov_auditor": RolePolicy(
        role="gov_auditor",
        user_id="u_gov_auditor",
        tenant_id="qiming_gov",
        department="emergency_ops",
        clearance_level=ClearanceLevel.SECRET,
        allowed_tools=("compare_policy_clauses", "generate_risk_checklist"),
        description_zh="启明市政务数据局高级审计员（L4 绝密权限，政务独立租户）",
        description_en="Qiming Gov Data Bureau senior auditor (L4 Secret clearance, isolated gov tenant)",
    ),
}

# Deterministic non-production demo tokens active only when ALLOW_DEMO_ROLE_HEADER=True
DEMO_TOKEN_ROLE_MAP: dict[str, str] = {
    f"demo-token-{role}": role for role in ROLE_POLICIES
}


def list_roles() -> list[dict[str, Any]]:
    """Return role metadata list for API and UI consumption."""
    return [
        {
            "role": policy.role,
            "tenant_id": policy.tenant_id,
            "department": policy.department,
            "clearance_level": int(policy.clearance_level),
            "allowed_tools": list(policy.allowed_tools),
            "description_zh": policy.description_zh,
            "description_en": policy.description_en,
        }
        for policy in ROLE_POLICIES.values()
    ]
