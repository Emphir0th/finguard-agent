"""FastMCP server exposing RBAC-enforced FinGov-Agent Guard compliance tools."""

from __future__ import annotations

from typing import Any

try:
    from mcp.server.mcpserver import MCPServer as FastMCP
except ImportError:  # pragma: no cover - compatibility fallback for mcp<2
    from mcp.server.fastmcp import FastMCP  # type: ignore[no-redef]

from finguard.agent import tools as compliance_tools
from finguard.auth.rbac import resolve_security_context
from finguard.config import Settings, get_settings


def create_mcp_server(settings: Settings | None = None) -> FastMCP:
    """Create a FastMCP server enforcing SecurityContext resolution and tool RBAC."""
    server = FastMCP("finguard-agent-mcp")

    @server.tool()
    def compare_policy_clauses(
        internal_clause: str,
        regulatory_baseline: str,
        topic: str = "",
        role: str | None = None,
        bearer_token: str | None = None,
    ) -> dict[str, Any]:
        """Compare internal policy clauses against a regulatory baseline with RBAC checks."""
        cfg = settings or get_settings()
        authorization = f"Bearer {bearer_token}" if bearer_token is not None else None
        ctx = resolve_security_context(
            authorization=authorization,
            demo_role=role,
            settings=cfg,
        )
        return compliance_tools.compare_policy_clauses(
            ctx,
            internal_clause=internal_clause,
            regulatory_baseline=regulatory_baseline,
            topic=topic,
        )

    @server.tool()
    def generate_risk_checklist(
        context_summary: str,
        scope: str = "compliance_audit",
        role: str | None = None,
        bearer_token: str | None = None,
    ) -> dict[str, Any]:
        """Generate a tenant- and clearance-scoped compliance risk checklist with RBAC checks."""
        cfg = settings or get_settings()
        authorization = f"Bearer {bearer_token}" if bearer_token is not None else None
        ctx = resolve_security_context(
            authorization=authorization,
            demo_role=role,
            settings=cfg,
        )
        return compliance_tools.generate_risk_checklist(
            ctx,
            context_summary=context_summary,
            scope=scope,
        )

    return server


mcp = create_mcp_server()

if __name__ == "__main__":
    mcp.run()
