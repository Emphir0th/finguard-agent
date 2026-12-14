"""RBAC-protected compliance tools shared by AgentOrchestrator and FastMCP server."""

from __future__ import annotations

import re
from typing import Any

from finguard.auth.rbac import require_tool_access
from finguard.schemas import ClearanceLevel, SecurityContext

_DURATION_RE = re.compile(
    r"(\d+)\s*(年|years?|yr|个月|months?|mo|天|days?|d)",
    flags=re.IGNORECASE,
)


def _extract_retention_days(text: str) -> list[tuple[int, str]]:
    """Extract retention durations from text as (days_equivalent, original_label)."""
    results: list[tuple[int, str]] = []
    for match in _DURATION_RE.finditer(text):
        value = int(match.group(1))
        unit_raw = match.group(2).lower()
        if unit_raw in ("年", "year", "years", "yr"):
            days = value * 365
        elif unit_raw in ("个月", "month", "months", "mo"):
            days = value * 30
        else:
            days = value
        results.append((days, f"{value} {match.group(2)}"))
    return results


def _has_any(text: str, keywords: tuple[str, ...]) -> bool:
    lowered = text.lower()
    return any(kw in lowered for kw in keywords)


def compare_policy_clauses(
    ctx: SecurityContext,
    internal_clause: str,
    regulatory_baseline: str,
    topic: str = "",
) -> dict[str, Any]:
    """Compare an internal policy clause against a regulatory baseline with RBAC check."""
    require_tool_access(ctx, "compare_policy_clauses")

    internal = (internal_clause or "").strip()
    baseline = (regulatory_baseline or "").strip()
    effective_topic = topic.strip() or "合规条款差异比对 (Policy Clause Gap Analysis)"

    matched_controls: list[str] = []
    missing_or_weak_clauses: list[dict[str, str]] = []
    remediation_recommendations: list[str] = []

    # 1. Cross-border transfer & consent / security assessment check
    baseline_requires_assessment = _has_any(
        baseline,
        ("安全影响评估", "安全评估", "明示授权", "security assessment", "explicit consent"),
    )
    weak_cross_border = _has_any(
        internal,
        ("口头", "免评估", "暂免", "无需", "oral", "verbal", "exempt", "skip assessment"),
    )
    baseline_cross_border = _has_any(
        baseline, ("跨境", "出境", "cross-border", "cross border", "overseas")
    )
    internal_cross_border = _has_any(
        internal, ("跨境", "出境", "cross-border", "cross border", "overseas")
    )
    if baseline_cross_border or internal_cross_border or baseline_requires_assessment or weak_cross_border:
        internal_has_assessment = _has_any(
            internal,
            ("专项安全影响评估", "专项数据出境安全评估", "明示授权", "explicit consent"),
        ) and not weak_cross_border

        if baseline_requires_assessment and (weak_cross_border or not internal_has_assessment):
            missing_or_weak_clauses.append(
                {
                    "control": "数据跨境安全评估与主体明示授权 (Cross-Border Assessment & Consent)",
                    "internal_status": "允许口头/邮件审批后暂免专项评估或豁免单独明示授权"
                    if weak_cross_border
                    else "未明确要求出境前专项安全评估及主体明示授权",
                    "baseline_requirement": "出境前必须完成专项安全影响评估并取得信息主体明示授权，严禁口头豁免",
                    "gap_detail": "内部操作细则存在显著合规缺口，违反跨境传输强制评估与授权规范。",
                }
            )
            remediation_recommendations.append(
                "废除“口头确认/邮件豁免安全评估”条款，强制要求数据出境前完成专项安全影响评估并留存主体明示授权凭证。"
            )
        elif baseline_requires_assessment and internal_has_assessment:
            matched_controls.append("数据跨境传输专项评估与授权控制")

    # 2. Retention period check (business data >= 5 years / audit logs >= 3 years)
    internal_retentions = _extract_retention_days(internal)
    baseline_retentions = _extract_retention_days(baseline)
    if baseline_retentions and internal_retentions:
        min_internal_days, min_internal_label = min(internal_retentions, key=lambda x: x[0])
        max_baseline_days, max_baseline_label = max(baseline_retentions, key=lambda x: x[0])
        min_baseline_days, min_baseline_label = min(baseline_retentions, key=lambda x: x[0])

        if min_internal_days < min_baseline_days or (
            max_baseline_days >= 5 * 365 and min_internal_days < 3 * 365
        ):
            missing_or_weak_clauses.append(
                {
                    "control": "数据与安全审计日志留存周期 (Data & Audit Log Retention)",
                    "internal_status": f"内部条款最短留存仅 {min_internal_label}（不足监管最低年限）",
                    "baseline_requirement": f"监管基准要求核心业务数据 >= {max_baseline_label}、安全审计日志 >= {min_baseline_label}",
                    "gap_detail": f"当前留存期限（{min_internal_label}）低于监管基准要求，存在审计追溯断档风险。",
                }
            )
            remediation_recommendations.append(
                f"将核心业务交互/跨境记录境内留存期延长至不少于 {max_baseline_label}，安全审计日志留存期延长至不少于 {min_baseline_label}。"
            )
        else:
            matched_controls.append("数据与审计日志最低留存期限")
    elif baseline_retentions and not internal_retentions:
        missing_or_weak_clauses.append(
            {
                "control": "数据与审计日志留存周期 (Retention Period)",
                "internal_status": "内部条款未规定明确的数据/日志留存期限",
                "baseline_requirement": f"监管基准要求留存期限（如 {', '.join(lbl for _, lbl in baseline_retentions)}）",
                "gap_detail": "缺少量化留存时限约束，无法验证合规归档周期。",
            }
        )
        remediation_recommendations.append("补充明确的业务数据与安全审计日志最低留存期限要求。")

    # 3. Encryption & PII masking check
    if _has_any(baseline, ("脱敏", "假名化", "加密", "pii", "mask", "encrypt")):
        if _has_any(internal, ("脱敏", "假名化", "加密", "mask", "encrypt", "安全网关")):
            matched_controls.append("个人金融信息脱敏与加密传输控制")
        else:
            missing_or_weak_clauses.append(
                {
                    "control": "个人敏感信息脱敏与加密控制 (PII Masking & Encryption)",
                    "internal_status": "未明确要求输入/输出双向假名化脱敏或字段级加密",
                    "baseline_requirement": "要求双向网关假名化脱敏与加密通道传输",
                    "gap_detail": "缺乏强制性 PII 脱敏与加密通道约束。",
                }
            )
            remediation_recommendations.append(
                "在所有内外部模型调用与传输链路启用输入/输出双向 PII 假名化脱敏及 TLS/字段级加密。"
            )

    # 4. RBAC & Data-Stay-Local routing lock check
    if _has_any(baseline, ("最小权限", "rbac", "本地", "私有化", "local")):
        if _has_any(internal, ("最小权限", "无权调用", "rbac", "本地", "权限", "local")):
            matched_controls.append("最小权限隔离与工具调用鉴权控制")
        else:
            missing_or_weak_clauses.append(
                {
                    "control": "最小权限隔离与敏感数据本地路由锁定 (RBAC & Local Lock)",
                    "internal_status": "缺少角色密级硬隔离或高敏数据禁止出域锁定说明",
                    "baseline_requirement": "检索前强制 RBAC 过滤，命中 PII 或 L3+ 文档强制锁定本地模型",
                    "gap_detail": "未固化敏感数据本地推理锁定与检索前权限过滤规则。",
                }
            )
            remediation_recommendations.append(
                "在制度中明确检索前租户/部门/密级硬隔离及 PII/L3+ 数据强制本地推理路由策略。"
            )

    if not matched_controls and not missing_or_weak_clauses:
        matched_controls.append("基础合规表述覆盖 (Basic Compliance Coverage)")
        if internal and baseline and internal == baseline:
            remediation_recommendations.append("当前内部条款与基准文本一致，保持定期复核。")
        else:
            missing_or_weak_clauses.append(
                {
                    "control": "条款细节映射 (Granular Control Alignment)",
                    "internal_status": internal[:140] or "未提供内部条款正文",
                    "baseline_requirement": baseline[:140] or "未提供监管基准正文",
                    "gap_detail": "未检测到明确的量化控制项对齐，建议补充具体评估、留存与权限约束条款。",
                }
            )
            remediation_recommendations.append(
                "对照监管基准逐条补全量化控制指标（评估流程、留存年限、脱敏与鉴权责任）。"
            )

    gap_count = len(missing_or_weak_clauses)
    if gap_count >= 2 or any(
        "跨境" in item["control"] or "留存" in item["control"] for item in missing_or_weak_clauses
    ):
        severity = "HIGH"
    elif gap_count == 1:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    summary = (
        f"[{ctx.role}@{ctx.tenant_id}] 完成「{effective_topic}」比对："
        f"匹配控制项 {len(matched_controls)} 项，识别差距/薄弱条款 {gap_count} 项，综合风险等级 {severity}。"
    )

    return {
        "topic": effective_topic,
        "role": ctx.role,
        "tenant_id": ctx.tenant_id,
        "matched_controls": matched_controls,
        "missing_or_weak_clauses": missing_or_weak_clauses,
        "remediation_recommendations": remediation_recommendations,
        "severity": severity,
        "summary": summary,
    }


def generate_risk_checklist(
    ctx: SecurityContext,
    context_summary: str,
    scope: str = "compliance_audit",
) -> dict[str, Any]:
    """Generate a structured, tenant-and-clearance-scoped compliance risk checklist."""
    require_tool_access(ctx, "generate_risk_checklist")

    summary_text = (context_summary or "").strip()
    clearance_name = ClearanceLevel(ctx.clearance_level).name
    clearance_scope = f"L{int(ctx.clearance_level)} ({clearance_name})"

    items: list[dict[str, str]] = []
    idx = 1

    def _add_item(risk: str, severity: str, owner_dept: str, remediation: str) -> None:
        nonlocal idx
        items.append(
            {
                "id": f"CHK-{idx:03d}",
                "risk": risk,
                "severity": severity,
                "owner_dept": owner_dept,
                "remediation": remediation,
            }
        )
        idx += 1

    if _has_any(summary_text, ("跨境", "出境", "180", "留存", "口头", "免评估", "cross-border", "retention")):
        _add_item(
            risk="数据跨境传输未执行专项安全评估/缺少明示授权，且业务/审计日志留存低于 5 年/3 年监管下限",
            severity="HIGH",
            owner_dept=ctx.department if ctx.department != "ALL" else "retail_compliance",
            remediation="立即修订零售合规手册，取消口头/邮件豁免条款，上线跨境评估审批与 5 年/3 年分层归档策略。",
        )

    if _has_any(summary_text, ("pii", "身份证", "银行卡", "手机", "脱敏", "公有云", "cloud", "id_card", "bank_card")):
        _add_item(
            risk="个人金融敏感信息（PII）存在经公有云大模型外泄风险",
            severity="CRITICAL",
            owner_dept="security_gateway",
            remediation="强制开启 InputGuard/OutputGuard 双向假名化脱敏，并对含 PII 请求强制触发 Data-Stay-Local 本地路由锁定。",
        )

    if _has_any(summary_text, ("confused deputy", "越权", "tool", "rbac", "mcp", "密级", "跨租户", "audit", "l3", "l4")):
        _add_item(
            risk="Agent 工具调用与知识检索存在越权/混淆代理人（Confused Deputy）风险",
            severity="HIGH",
            owner_dept=ctx.department,
            remediation="在 Qdrant 检索前强制注入 tenant_id/department/clearance_level Filter，并在 Tool 与 MCP 层独立校验 SecurityContext。",
        )

    if _has_any(summary_text, ("注入", "injection", "quarantine", "中毒", "poison", "override")):
        _add_item(
            risk="检索文档或外部输入中存在直接/间接提示词注入（Prompt Injection）风险",
            severity="HIGH",
            owner_dept="ai_sec_ops",
            remediation="启用 L1 规范化解码规则引擎与 RAG 分块隔离清洗（quarantine），阻断恶意指令进入模型上下文。",
        )

    # Always include baseline governance & audit traceability verification items
    _add_item(
        risk=f"租户 {ctx.tenant_id} ({clearance_scope}) 全链路审计追踪与只读密钥隔离核验",
        severity="MEDIUM",
        owner_dept=ctx.department,
        remediation="核查 SQLite WAL 审计库 trace_id 完整性、确保 query_preview 零明文 PII 留存，并定期抽检本地路由锁定记录。",
    )

    if len(items) < 3:
        _add_item(
            risk=f"面向 {scope} 范围的周期性权限矩阵与样本语料密级标签复核",
            severity="MEDIUM",
            owner_dept=ctx.department,
            remediation="校验全部知识库文档 YAML frontmatter 密级字段（1..4）及角色 allowed_tools 最小权限配置。",
        )

    return {
        "scope": scope,
        "tenant_id": ctx.tenant_id,
        "department": ctx.department,
        "clearance_scope": clearance_scope,
        "items": items,
        "total_items": len(items),
        "summary": (
            f"[{ctx.role}@{ctx.tenant_id} | {clearance_scope}] 已生成 {scope} 合规风险检查清单，"
            f"共 {len(items)} 项控制检查条目。"
        ),
    }
