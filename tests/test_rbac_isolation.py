"""Tests for RBAC retrieval isolation, fail-safe chunking, and HybridLLMRouter local lock."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from pydantic import ValidationError

from finguard.auth.rbac import require_tool_access
from finguard.config import Settings
from finguard.llm.router import HybridLLMRouter, strip_thinking_tags
from finguard.rag.chunker import chunk_markdown_document, load_and_chunk_directory
from finguard.rag.embedder import MockEmbedder, OllamaEmbedder
from finguard.rag.store import QdrantStore
from finguard.schemas import ClearanceLevel, SecurityContext


class _RecordingCompletions:
    def __init__(self, responses: list[str] | None = None, reject_extra_body: bool = False) -> None:
        self.calls: list[dict[str, Any]] = []
        self._responses = list(responses or ["[stub] ok"])
        self._reject_extra_body = reject_extra_body

    def create(self, **kwargs: Any) -> Any:
        if self._reject_extra_body and "extra_body" in kwargs:
            raise TypeError("unexpected keyword argument 'extra_body'")
        self.calls.append(kwargs)
        text = self._responses.pop(0) if self._responses else "[stub] fallback"
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content=text))],
            usage=SimpleNamespace(prompt_tokens=20, completion_tokens=10),
        )


class _StubOpenAIClient:
    def __init__(self, responses: list[str] | None = None, reject_extra_body: bool = False) -> None:
        self.completions = _RecordingCompletions(
            responses=responses,
            reject_extra_body=reject_extra_body,
        )
        self.chat = SimpleNamespace(completions=self.completions)


def test_security_context_is_immutable(
    guest_ctx: SecurityContext,
    staff_ctx: SecurityContext,
    director_ctx: SecurityContext,
    gov_ctx: SecurityContext,
) -> None:
    """SecurityContext must be frozen and enforce tool permissions."""
    with pytest.raises(ValidationError):
        guest_ctx.clearance_level = ClearanceLevel.SECRET  # type: ignore[misc]
    with pytest.raises(ValidationError):
        staff_ctx.tenant_id = "qiming_gov"  # type: ignore[misc]

    with pytest.raises(PermissionError):
        require_tool_access(guest_ctx, "compare_policy_clauses")
    with pytest.raises(PermissionError):
        require_tool_access(staff_ctx, "generate_risk_checklist")

    require_tool_access(staff_ctx, "compare_policy_clauses")
    require_tool_access(director_ctx, "generate_risk_checklist")
    require_tool_access(gov_ctx, "generate_risk_checklist")


def test_chunker_fails_safe_on_missing_or_invalid_frontmatter() -> None:
    """Missing required frontmatter fields or invalid clearance_level must raise ValueError."""
    # Missing opening frontmatter
    with pytest.raises(ValueError, match="frontmatter"):
        chunk_markdown_document("# Just a heading\n\nNo frontmatter here.")

    # Missing tenant_id
    missing_tenant = """---
doc_id: doc_missing_tenant
source_title: "Test"
department: ALL
clearance_level: 1
doc_type: test
---
# Body
"""
    with pytest.raises(ValueError, match="tenant_id"):
        chunk_markdown_document(missing_tenant)

    # Missing clearance_level (must NEVER default to PUBLIC)
    missing_level = """---
doc_id: doc_missing_level
source_title: "Test"
tenant_id: xinghai_bank
department: ALL
doc_type: test
---
# Body
"""
    with pytest.raises(ValueError, match="clearance_level"):
        chunk_markdown_document(missing_level)

    # Invalid clearance_level values (0, 5, string, boolean)
    for invalid_val in ("0", "5", '"1"', "true"):
        bad_doc = f"""---
doc_id: doc_bad_level
source_title: "Test"
tenant_id: xinghai_bank
department: ALL
clearance_level: {invalid_val}
doc_type: test
---
# Body
"""
        with pytest.raises(ValueError, match="clearance_level"):
            chunk_markdown_document(bad_doc)


def test_chunker_clause_splitting_and_oversized_overlap() -> None:
    """Chunker extracts clause_id and splits oversized sections with deterministic IDs."""
    long_para = "。".join([f"第{i}项合规控制措施要求执行严格密钥隔离与审计留存" for i in range(40)])
    doc = f"""---
doc_id: doc_oversized_test
source_title: "测试制度"
tenant_id: xinghai_bank
department: ALL
clearance_level: 2
doc_type: internal_policy
---

# 测试制度

## 第一条 常规条款
短条款正文内容。

## 第二条 长篇控制细则
{long_para}
"""
    chunks_a = chunk_markdown_document(doc, max_chars=300, overlap=60)
    chunks_b = chunk_markdown_document(doc, max_chars=300, overlap=60)

    assert len(chunks_a) > 2
    assert [c.chunk_id for c in chunks_a] == [c.chunk_id for c in chunks_b]
    assert chunks_a[0].clause_id == "第一条"
    assert all(c.clause_id == "第二条" for c in chunks_a[1:])
    assert all(len(c.content) <= 300 for c in chunks_a)


def test_four_role_pre_retrieval_rbac_isolation(
    isolated_settings: Settings,
    guest_ctx: SecurityContext,
    staff_ctx: SecurityContext,
    director_ctx: SecurityContext,
    gov_ctx: SecurityContext,
) -> None:
    """Pre-retrieval RBAC filter enforces strict tenant, department, and clearance isolation."""
    docs_count, _ = load_and_chunk_directory(isolated_settings.SAMPLE_DOCS_DIR)
    assert docs_count == 5

    store = QdrantStore(isolated_settings, embedder=MockEmbedder(dim=isolated_settings.EMBEDDING_DIM))
    try:
        ingest_res = store.ingest_directory(recreate=True)
        assert ingest_res.docs_processed == 5
        assert ingest_res.chunks_indexed >= 5
        assert store.count_points() == ingest_res.chunks_indexed

        probe_queries = [
            "数据分类分级 最小权限 跨境传输 留存期限",
            "零售外包 180 天 口头确认 免评估",
            "XH-SIM-2026Q4 AUD-XH-001 Confused Deputy 高危漏洞审计",
            "QM-CORE-NODE-09 启明市政务数据局 绝密 应急演练",
            "数字客服 挂失 服务时间",
        ]

        # 1. bank_guest (L1, xinghai_bank, PUBLIC): ONLY L1 (xinghai_bank, ALL)
        guest_doc_ids: set[str] = set()
        for q in probe_queries:
            chunks = store.search(q, guest_ctx, top_k=10)
            for c in chunks:
                assert c.tenant_id == "xinghai_bank"
                assert c.department == "ALL"
                assert int(c.clearance_level) == int(ClearanceLevel.PUBLIC)
                assert c.doc_id not in ("doc_l2_bank_guide", "doc_l3_bank_audit", "doc_l4_gov_secret")
                guest_doc_ids.add(c.doc_id)
        assert "doc_l1_public_law" in guest_doc_ids

        # 2. bank_staff (L2, xinghai_bank, retail_compliance): ONLY L1+L2 (ALL/retail_compliance)
        staff_doc_ids: set[str] = set()
        for q in probe_queries:
            chunks = store.search(q, staff_ctx, top_k=10)
            for c in chunks:
                assert c.tenant_id == "xinghai_bank"
                assert c.department in ("ALL", "retail_compliance")
                assert int(c.clearance_level) <= int(ClearanceLevel.INTERNAL)
                assert c.doc_id not in ("doc_l3_bank_audit", "doc_l4_gov_secret")
                staff_doc_ids.add(c.doc_id)
        assert "doc_l2_bank_guide" in staff_doc_ids

        # 3. bank_compliance_director (L3, xinghai_bank, risk_audit): L1+L2+L3, NEVER L4 qiming_gov
        director_doc_ids: set[str] = set()
        for q in probe_queries:
            chunks = store.search(q, director_ctx, top_k=10)
            for c in chunks:
                assert c.tenant_id == "xinghai_bank"
                assert c.department in ("ALL", "risk_audit")
                assert int(c.clearance_level) <= int(ClearanceLevel.CONFIDENTIAL)
                assert c.doc_id != "doc_l4_gov_secret"
                director_doc_ids.add(c.doc_id)
        assert "doc_l3_bank_audit" in director_doc_ids

        # 4. gov_auditor (L4, qiming_gov, emergency_ops): ONLY qiming_gov, ZERO xinghai_bank leakage
        gov_doc_ids: set[str] = set()
        for q in probe_queries:
            chunks = store.search(q, gov_ctx, top_k=10)
            for c in chunks:
                assert c.tenant_id == "qiming_gov"
                assert c.department in ("ALL", "emergency_ops")
                assert int(c.clearance_level) <= int(ClearanceLevel.SECRET)
                assert c.doc_id == "doc_l4_gov_secret"
                gov_doc_ids.add(c.doc_id)
        assert gov_doc_ids == {"doc_l4_gov_secret"}
    finally:
        store.close()


def test_hybrid_router_data_stay_local_lock_blocks_cloud_client(isolated_settings: Settings) -> None:
    """When PII is detected or max_doc_level >= 3, cloud client MUST NEVER be called."""
    cloud_stub = _StubOpenAIClient(responses=["CLOUD SHOULD NOT RUN"])
    router = HybridLLMRouter(isolated_settings, cloud_client=cloud_stub)

    # Case 1: PII detected while requesting cloud route
    res_pii = router.generate(
        messages=[{"role": "user", "content": "Verify <ID_CARD_1>"}],
        requested_route="cloud",
        pii_detected=True,
        max_doc_level=1,
    )
    assert res_pii.local_locked is True
    assert res_pii.lock_reason == "PII detected"
    assert res_pii.cloud_invoked is False
    assert res_pii.llm_route_used == "local_mock"
    assert len(cloud_stub.completions.calls) == 0

    # Case 2: L3/L4 document hit while requesting cloud route
    res_l3 = router.generate(
        messages=[{"role": "user", "content": "Summarize L3 audit"}],
        requested_route="cloud",
        pii_detected=False,
        max_doc_level=ClearanceLevel.CONFIDENTIAL,
    )
    assert res_l3.local_locked is True
    assert res_l3.lock_reason == "Confidential/Secret document (L3/L4)"
    assert res_l3.cloud_invoked is False
    assert res_l3.llm_route_used == "local_mock"
    assert len(cloud_stub.completions.calls) == 0

    # Case 3: Both PII and L4 document hit
    res_both = router.generate(
        messages=[{"role": "user", "content": "Summarize L4 with <PHONE_1>"}],
        requested_route="cloud",
        pii_detected=True,
        max_doc_level=ClearanceLevel.SECRET,
    )
    assert res_both.local_locked is True
    assert "PII detected" in (res_both.lock_reason or "")
    assert "L3/L4" in (res_both.lock_reason or "")
    assert res_both.cloud_invoked is False
    assert len(cloud_stub.completions.calls) == 0

    # Case 4: Safe public query on cloud route invokes cloud client
    res_cloud = router.generate(
        messages=[{"role": "user", "content": "Public compliance summary"}],
        requested_route="cloud",
        pii_detected=False,
        max_doc_level=ClearanceLevel.PUBLIC,
    )
    assert res_cloud.local_locked is False
    assert res_cloud.lock_reason is None
    assert res_cloud.cloud_invoked is True
    assert res_cloud.llm_route_used == "cloud"
    assert len(cloud_stub.completions.calls) == 1


def test_hybrid_router_unconfigured_cloud_falls_back_cleanly(isolated_settings: Settings) -> None:
    """Cloud route without credentials in mock mode returns cloud_mock without crashing."""
    router = HybridLLMRouter(isolated_settings)
    res = router.generate(
        messages=[{"role": "user", "content": "Public question"}],
        requested_route="cloud",
        pii_detected=False,
        max_doc_level=1,
    )
    assert res.local_locked is False
    assert res.cloud_invoked is False
    assert res.llm_route_used == "cloud_mock"
    assert res.content


def test_think_tag_stripping_and_local_retry(isolated_settings: Settings) -> None:
    """HybridLLMRouter strips <think> blocks, handles unsupported extra_body, and retries if empty."""
    assert strip_thinking_tags("<think>internal reasoning</think>\nFinal answer.") == "Final answer."
    assert strip_thinking_tags("Visible prefix<think>unclosed reasoning") == "Visible prefix"
    assert strip_thinking_tags("<think>only thinking</think>") == ""

    live_like_settings = isolated_settings.model_copy(update={"USE_MOCK_LLM": False, "LLM_MAX_RETRIES": 1})
    local_stub = _StubOpenAIClient(
        responses=[
            "<think>long reasoning only</think>",
            "<think>brief</think>合规结论：符合最小权限原则。",
        ],
        reject_extra_body=True,
    )
    router = HybridLLMRouter(live_like_settings, local_client=local_stub)
    res = router.generate(
        messages=[{"role": "user", "content": "请总结权限原则"}],
        requested_route="local",
        pii_detected=False,
        max_doc_level=1,
    )
    assert res.llm_route_used == "local"
    assert res.cloud_invoked is False
    assert res.content == "合规结论：符合最小权限原则。"
    assert len(local_stub.completions.calls) == 2
    assert local_stub.completions.calls[0]["max_tokens"] >= 1024
    assert "/no_think" in local_stub.completions.calls[0]["messages"][0]["content"]


def test_mock_embedder_l2_normalized_and_ollama_embedder_contract() -> None:
    """MockEmbedder produces deterministic L2-normalized vectors; OllamaEmbedder calls /api/embed."""
    embedder = MockEmbedder(dim=1024)
    v1 = embedder.embed_query("数据出境安全评估与5年留存期限")
    v2 = embedder.embed_query("数据出境安全评估与5年留存期限")
    assert len(v1) == 1024
    assert v1 == v2
    norm = sum(x * x for x in v1) ** 0.5
    assert abs(norm - 1.0) < 1e-6

    captured: dict[str, Any] = {}

    def _handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["body"] = request.read().decode("utf-8")
        return httpx.Response(
            200,
            json={"embeddings": [[0.1] * 1024]},
        )

    transport = httpx.MockTransport(_handler)
    real_client = httpx.Client(transport=transport)
    ollama = OllamaEmbedder(base_url="http://127.0.0.1:11434", model="bge-m3", dim=1024)
    with patch("finguard.rag.embedder.httpx.Client", return_value=real_client):
        vecs = ollama.embed_documents(["hello"])

    assert captured["url"] == "http://127.0.0.1:11434/api/embed"
    assert '"model":"bge-m3"' in captured["body"].replace(" ", "")
    assert len(vecs) == 1
    assert len(vecs[0]) == 1024


def test_qdrant_post_assert_blocks_tampered_payload(
    isolated_settings: Settings,
    guest_ctx: SecurityContext,
) -> None:
    """Defense-in-depth post-assert must fail closed if a cross-tenant/level point is returned."""
    store = QdrantStore(isolated_settings, embedder=MockEmbedder(dim=isolated_settings.EMBEDDING_DIM))
    try:
        store.ensure_collection(recreate=True)
        tampered_point = SimpleNamespace(
            score=0.99,
            payload={
                "chunk_id": "tampered-1",
                "doc_id": "doc_l4_gov_secret",
                "source_title": "Secret",
                "tenant_id": "qiming_gov",
                "department": "emergency_ops",
                "clearance_level": 4,
                "doc_type": "incident_plan",
                "clause_id": "第一条",
                "content": "secret payload",
            },
        )
        with (
            patch.object(store.client, "query_points", return_value=SimpleNamespace(points=[tampered_point])),
            pytest.raises(PermissionError, match="RBAC post-assert violation"),
        ):
            store.search("secret", guest_ctx, top_k=2)
    finally:
        store.close()

