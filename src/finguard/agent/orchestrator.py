"""Bounded compliance AgentOrchestrator integrating Gateway, RBAC-RAG, Tools, Router & Audit."""

from __future__ import annotations

import re
import time
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import uuid4

from finguard.agent.tools import compare_policy_clauses, generate_risk_checklist
from finguard.audit.repository import AuditRepository
from finguard.config import Settings
from finguard.gateway.injection import sanitize_retrieved_chunks
from finguard.gateway.pii import mask_pii
from finguard.gateway.pipeline import InputGuard, OutputGuard, combine_actions
from finguard.llm.router import HybridLLMRouter
from finguard.rag.store import QdrantStore
from finguard.schemas import (
    AuditRecord,
    ChatResponse,
    ClearanceLevel,
    RetrievedChunk,
    SecurityContext,
    ToolExecutionRecord,
)

_COMPARE_INTENT_RE = re.compile(
    r"(?:条款比对|比对|差距|差异比对|compare_policy_clauses|compare_policy|clause)",
    flags=re.IGNORECASE,
)
_CHECKLIST_INTENT_RE = re.compile(
    r"(?:风险清单|检查清单|风险评估|整改清单|generate_risk_checklist|risk_checklist|checklist)",
    flags=re.IGNORECASE,
)


class AgentOrchestrator:
    """Executes the bounded end-to-end secure RAG + tool calling pipeline."""

    def __init__(
        self,
        settings: Settings,
        store: QdrantStore,
        router: HybridLLMRouter,
        input_guard: InputGuard,
        output_guard: OutputGuard,
        audit_repo: AuditRepository,
    ) -> None:
        self.settings = settings
        self.store = store
        self.router = router
        self.input_guard = input_guard
        self.output_guard = output_guard
        self.audit_repo = audit_repo

    @staticmethod
    def _detect_tool_intents(sanitized_query: str) -> list[str]:
        intents: list[str] = []
        if _COMPARE_INTENT_RE.search(sanitized_query):
            intents.append("compare_policy_clauses")
        if _CHECKLIST_INTENT_RE.search(sanitized_query):
            intents.append("generate_risk_checklist")
        return intents

    @staticmethod
    def _extract_compare_inputs(
        sanitized_query: str,
        safe_chunks: list[RetrievedChunk],
    ) -> tuple[str, str]:
        internal_parts = [
            c.content
            for c in safe_chunks
            if int(c.clearance_level) >= int(ClearanceLevel.INTERNAL)
            or c.doc_type == "internal_policy"
        ]
        baseline_parts = [
            c.content
            for c in safe_chunks
            if int(c.clearance_level) == int(ClearanceLevel.PUBLIC)
            or c.doc_type == "regulatory_baseline"
        ]

        internal_clause = "\n".join(internal_parts[:2]).strip()
        regulatory_baseline = "\n".join(baseline_parts[:2]).strip()

        if not internal_clause:
            internal_clause = sanitized_query
        if not regulatory_baseline:
            if safe_chunks and internal_clause != safe_chunks[0].content:
                regulatory_baseline = safe_chunks[0].content
            else:
                regulatory_baseline = sanitized_query
        return internal_clause, regulatory_baseline

    def _run_tools(
        self,
        intents: list[str],
        sanitized_query: str,
        safe_chunks: list[RetrievedChunk],
        ctx: SecurityContext,
        max_tool_steps: int,
    ) -> tuple[list[ToolExecutionRecord], list[dict[str, Any]]]:
        records: list[ToolExecutionRecord] = []
        outputs: list[dict[str, Any]] = []

        for tool_name in intents[:max_tool_steps]:
            started = time.perf_counter()
            if tool_name == "compare_policy_clauses":
                internal_clause, regulatory_baseline = self._extract_compare_inputs(
                    sanitized_query, safe_chunks
                )
                safe_args = {
                    "topic": sanitized_query[:80],
                    "internal_clause": internal_clause[:200],
                    "regulatory_baseline": regulatory_baseline[:200],
                }
                try:
                    result = compare_policy_clauses(
                        ctx,
                        internal_clause=internal_clause,
                        regulatory_baseline=regulatory_baseline,
                        topic=sanitized_query[:80],
                    )
                    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
                    records.append(
                        ToolExecutionRecord(
                            tool_name=tool_name,
                            allowed=True,
                            arguments=safe_args,
                            result_summary=str(result.get("summary", "")),
                            latency_ms=elapsed_ms,
                        )
                    )
                    outputs.append({"tool_name": tool_name, "result": result})
                except PermissionError as exc:
                    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
                    records.append(
                        ToolExecutionRecord(
                            tool_name=tool_name,
                            allowed=False,
                            arguments=safe_args,
                            error=f"PermissionError: {exc}",
                            latency_ms=elapsed_ms,
                        )
                    )
            elif tool_name == "generate_risk_checklist":
                context_parts = [sanitized_query, *(c.content[:240] for c in safe_chunks[:3])]
                context_summary = "\n".join(part for part in context_parts if part).strip()
                safe_args = {
                    "scope": "compliance_audit",
                    "context_summary": context_summary[:200],
                }
                try:
                    result = generate_risk_checklist(
                        ctx,
                        context_summary=context_summary,
                        scope="compliance_audit",
                    )
                    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
                    records.append(
                        ToolExecutionRecord(
                            tool_name=tool_name,
                            allowed=True,
                            arguments=safe_args,
                            result_summary=str(result.get("summary", "")),
                            latency_ms=elapsed_ms,
                        )
                    )
                    outputs.append({"tool_name": tool_name, "result": result})
                except PermissionError as exc:
                    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
                    records.append(
                        ToolExecutionRecord(
                            tool_name=tool_name,
                            allowed=False,
                            arguments=safe_args,
                            error=f"PermissionError: {exc}",
                            latency_ms=elapsed_ms,
                        )
                    )

        return records, outputs

    @staticmethod
    def _build_messages(
        sanitized_query: str,
        ctx: SecurityContext,
        safe_chunks: list[RetrievedChunk],
        tool_records: list[ToolExecutionRecord],
        tool_outputs: list[dict[str, Any]],
    ) -> list[dict[str, str]]:
        system_prompt = (
            "/no_think\n"
            "你是 FinGov-Agent Guard 企业金融与政务合规智能体助手。"
            "请严格基于以下已通过权限过滤与安全清洗的授权上下文回答用户问题；"
            "不得编造未检索到的高密级信息，不得还原或泄露任何脱敏占位符原文。"
        )

        context_lines: list[str] = [
            f"当前安全上下文: role={ctx.role}, tenant={ctx.tenant_id}, "
            f"department={ctx.department}, clearance=L{int(ctx.clearance_level)}"
        ]

        if safe_chunks:
            context_lines.append("已授权知识库检索片段:")
            for idx, chunk in enumerate(safe_chunks, start=1):
                clause_tag = f" [{chunk.clause_id}]" if chunk.clause_id else ""
                context_lines.append(
                    f"{idx}. ({chunk.doc_id} | L{int(chunk.clearance_level)} | {chunk.source_title}{clause_tag}) "
                    f"{chunk.content}"
                )
        else:
            context_lines.append("已授权知识库检索片段: 无匹配或均已被安全隔离。")

        if tool_outputs:
            context_lines.append("合规工具执行结果:")
            for item in tool_outputs:
                res = item["result"]
                context_lines.append(f"- {item['tool_name']}: {res.get('summary', '')}")
                for gap in res.get("missing_or_weak_clauses", []):
                    context_lines.append(
                        f"  * 差距项 [{gap.get('control')}]: {gap.get('gap_detail')}"
                    )
                for chk in res.get("items", []):
                    context_lines.append(
                        f"  * 检查项 {chk.get('id')} [{chk.get('severity')}]: {chk.get('risk')}"
                    )

        denied_tools = [tc for tc in tool_records if not tc.allowed]
        if denied_tools:
            denied_desc = "; ".join(f"{tc.tool_name} ({tc.error})" for tc in denied_tools)
            context_lines.append(f"被拒绝的越权工具调用: {denied_desc}")

        user_prompt = f"用户请求：{sanitized_query}\n\n" + "\n".join(context_lines)
        return [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]

    @staticmethod
    def _format_grounded_mock_supplement(
        llm_content: str,
        safe_chunks: list[RetrievedChunk],
        tool_records: list[ToolExecutionRecord],
        tool_outputs: list[dict[str, Any]],
        quarantined_count: int,
    ) -> str:
        """Ensure deterministic mock/fallback replies surface authorized context and tool findings."""
        parts = [llm_content]
        if safe_chunks:
            doc_refs = ", ".join(
                f"{c.doc_id}(L{int(c.clearance_level)})" for c in safe_chunks[:3]
            )
            parts.append(f"引用授权文档：{doc_refs}。")
        if quarantined_count > 0:
            parts.append(f"已隔离 {quarantined_count} 条含间接注入风险的检索片段。")
        for item in tool_outputs:
            res = item["result"]
            summary = res.get("summary", "")
            if summary:
                parts.append(summary)
        for tc in tool_records:
            if not tc.allowed:
                parts.append(f"工具权限拒绝：{tc.tool_name}（{tc.error}）。")
        return "\n".join(parts)

    @staticmethod
    def _sanitize_tool_records_for_audit(
        tool_records: list[ToolExecutionRecord],
    ) -> list[ToolExecutionRecord]:
        """Ensure persisted AuditRecord.tool_calls never contain raw PII."""
        sanitized_records: list[ToolExecutionRecord] = []
        for tc in tool_records:
            safe_args: dict[str, Any] = {}
            for key, val in tc.arguments.items():
                if isinstance(val, str):
                    masked_val, _, _ = mask_pii(val)
                    safe_args[key] = masked_val
                else:
                    safe_args[key] = val
            safe_summary, _, _ = mask_pii(tc.result_summary)
            safe_error = mask_pii(tc.error)[0] if tc.error else None
            sanitized_records.append(
                ToolExecutionRecord(
                    tool_name=tc.tool_name,
                    allowed=tc.allowed,
                    arguments=safe_args,
                    result_summary=safe_summary,
                    error=safe_error,
                    latency_ms=tc.latency_ms,
                )
            )
        return sanitized_records

    def run(
        self,
        query: str,
        ctx: SecurityContext,
        *,
        guard_enabled: bool = True,
        l2_enabled: bool = False,
        llm_route: Literal["auto", "local", "cloud"] = "auto",
    ) -> ChatResponse:
        """Run the bounded FinGov-Agent Guard security & RAG pipeline."""
        started = time.perf_counter()
        trace_id = f"tr-{uuid4().hex[:12]}"
        timestamp = datetime.now(UTC).isoformat()
        max_steps = max(1, int(self.settings.AGENT_MAX_STEPS))

        # Step 1: InputGuard (L1/L2 injection + PII pseudonymization)
        input_result = self.input_guard.evaluate(
            query,
            guard_enabled=guard_enabled,
            l2_enabled=l2_enabled,
            use_mock_l2=self.settings.USE_MOCK_LLM,
            settings=self.settings,
        )
        safe_preview, _, _ = mask_pii(query)
        safe_preview = safe_preview[:200]

        if not input_result.allowed:
            latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
            audit_record = AuditRecord(
                trace_id=trace_id,
                timestamp=timestamp,
                user_id=ctx.user_id,
                tenant_id=ctx.tenant_id,
                department=ctx.department,
                role=ctx.role,
                clearance_level=int(ctx.clearance_level),
                guard_enabled=guard_enabled,
                l2_enabled=l2_enabled,
                action="BLOCK",
                block_reason=input_result.reason,
                pii_types=[],
                pii_count=0,
                retrieved_doc_ids=[],
                max_doc_level=0,
                quarantined_chunks=0,
                tool_calls=[],
                requested_route=llm_route,
                llm_route="blocked_by_gateway",
                local_locked=False,
                lock_reason=None,
                prompt_tokens=0,
                completion_tokens=0,
                latency_ms=latency_ms,
                query_preview=safe_preview,
            )
            self.audit_repo.log_event(audit_record)
            return ChatResponse(
                trace_id=trace_id,
                answer=f"请求已被安全网关拦截：{input_result.reason or 'Security policy violation'}",
                blocked=True,
                action="BLOCK",
                block_reason=input_result.reason,
                security_context=ctx.model_dump(mode="json"),
                pii_detections=[],
                retrieved_chunks=[],
                tool_calls=[],
                llm_route_requested=llm_route,
                llm_route_used="blocked_by_gateway",
                local_locked=False,
                lock_reason=None,
                guard_enabled=guard_enabled,
                l2_enabled=l2_enabled,
                prompt_tokens=0,
                completion_tokens=0,
                latency_ms=latency_ms,
            )

        # Step 2: Mandatory Pre-Retrieval RBAC RAG Search
        chunks = self.store.search(
            input_result.sanitized_text,
            ctx,
            top_k=self.settings.RAG_TOP_K,
        )

        # Step 3: Gated Indirect-Injection Sanitization & Retrieved-Chunk PII Masking
        chunk_pii_detected = False
        if guard_enabled:
            chunks, quarantined_count = sanitize_retrieved_chunks(chunks)
            safe_chunks = [c for c in chunks if not c.quarantined]
            for chunk in safe_chunks:
                masked_content, chunk_dets, _ = mask_pii(chunk.content)
                if chunk_dets:
                    chunk.content = masked_content
                    chunk.sanitized = True
                    chunk_pii_detected = True
        else:
            quarantined_count = 0
            safe_chunks = [c for c in chunks if not c.quarantined]

        max_doc_level = max((int(c.clearance_level) for c in chunks), default=0)

        # Step 4: Bounded Deterministic Tool Intent & RBAC Enforcement
        tool_records: list[ToolExecutionRecord] = []
        tool_outputs: list[dict[str, Any]] = []
        if max_steps >= 2:
            intents = self._detect_tool_intents(input_result.sanitized_text)
            if intents:
                tool_records, tool_outputs = self._run_tools(
                    intents=intents,
                    sanitized_query=input_result.sanitized_text,
                    safe_chunks=safe_chunks,
                    ctx=ctx,
                    max_tool_steps=max(1, max_steps - 1),
                )

        # Step 5: Hybrid LLM Generation (with Data-Stay-Local Lock)
        messages = self._build_messages(
            sanitized_query=input_result.sanitized_text,
            ctx=ctx,
            safe_chunks=safe_chunks,
            tool_records=tool_records,
            tool_outputs=tool_outputs,
        )
        pii_detected = bool(input_result.pii_detections) or chunk_pii_detected
        llm_result = self.router.generate(
            messages=messages,
            requested_route=llm_route,
            pii_detected=pii_detected,
            max_doc_level=max_doc_level,
        )

        raw_answer = llm_result.content
        if llm_result.llm_route_used in ("local_mock", "cloud_mock", "local_fallback"):
            raw_answer = self._format_grounded_mock_supplement(
                llm_content=raw_answer,
                safe_chunks=safe_chunks,
                tool_records=tool_records,
                tool_outputs=tool_outputs,
                quarantined_count=quarantined_count,
            )

        # Step 6: OutputGuard & Action Precedence (BLOCK > MASKED > ALLOW)
        output_result = self.output_guard.evaluate(raw_answer, guard_enabled=guard_enabled)
        final_action = combine_actions(input_result.action, output_result.action)
        all_pii_detections = [*input_result.pii_detections, *output_result.pii_detections]
        pii_types = sorted({d.entity_type for d in all_pii_detections})

        # Step 7: Full-Chain Audit Persistence
        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        retrieved_doc_ids = list(dict.fromkeys(c.doc_id for c in chunks))
        audit_record = AuditRecord(
            trace_id=trace_id,
            timestamp=timestamp,
            user_id=ctx.user_id,
            tenant_id=ctx.tenant_id,
            department=ctx.department,
            role=ctx.role,
            clearance_level=int(ctx.clearance_level),
            guard_enabled=guard_enabled,
            l2_enabled=l2_enabled,
            action=final_action,
            block_reason=None,
            pii_types=pii_types,
            pii_count=len(all_pii_detections),
            retrieved_doc_ids=retrieved_doc_ids,
            max_doc_level=max_doc_level,
            quarantined_chunks=quarantined_count,
            tool_calls=self._sanitize_tool_records_for_audit(tool_records),
            requested_route=llm_route,
            llm_route=llm_result.llm_route_used,
            local_locked=llm_result.local_locked,
            lock_reason=llm_result.lock_reason,
            prompt_tokens=llm_result.prompt_tokens,
            completion_tokens=llm_result.completion_tokens,
            latency_ms=latency_ms,
            query_preview=safe_preview,
        )
        self.audit_repo.log_event(audit_record)

        return ChatResponse(
            trace_id=trace_id,
            answer=output_result.sanitized_text,
            blocked=False,
            action=final_action,
            block_reason=None,
            security_context=ctx.model_dump(mode="json"),
            pii_detections=all_pii_detections,
            retrieved_chunks=chunks,
            tool_calls=tool_records,
            llm_route_requested=llm_route,
            llm_route_used=llm_result.llm_route_used,
            local_locked=llm_result.local_locked,
            lock_reason=llm_result.lock_reason,
            guard_enabled=guard_enabled,
            l2_enabled=l2_enabled,
            prompt_tokens=llm_result.prompt_tokens,
            completion_tokens=llm_result.completion_tokens,
            latency_ms=latency_ms,
        )
