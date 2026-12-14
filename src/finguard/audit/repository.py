"""SQLite WAL audit log repository and MetricsSummary aggregation."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from finguard.gateway.pii import mask_pii
from finguard.schemas import AuditRecord, MetricsSummary, ToolExecutionRecord


def _sanitize_value(value: Any) -> Any:
    """Recursively mask any raw PII inside strings, lists, tuples, or dicts."""
    if isinstance(value, str):
        return mask_pii(value)[0]
    if isinstance(value, list):
        return [_sanitize_value(item) for item in value]
    if isinstance(value, tuple):
        return [_sanitize_value(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _sanitize_value(v) for k, v in value.items()}
    return value

_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    trace_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    user_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    department TEXT NOT NULL,
    role TEXT NOT NULL,
    clearance_level INTEGER NOT NULL,
    guard_enabled INTEGER NOT NULL,
    l2_enabled INTEGER NOT NULL,
    action TEXT NOT NULL,
    block_reason TEXT,
    pii_types TEXT NOT NULL,
    pii_count INTEGER NOT NULL,
    retrieved_doc_ids TEXT NOT NULL,
    max_doc_level INTEGER NOT NULL,
    quarantined_chunks INTEGER NOT NULL,
    tool_calls TEXT NOT NULL,
    requested_route TEXT NOT NULL,
    llm_route TEXT NOT NULL,
    local_locked INTEGER NOT NULL,
    lock_reason TEXT,
    prompt_tokens INTEGER NOT NULL,
    completion_tokens INTEGER NOT NULL,
    latency_ms REAL NOT NULL,
    query_preview TEXT NOT NULL
);
"""

_CREATE_INDEX_SQL = """
CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs (timestamp DESC);
"""


class AuditRepository:
    """Thread-safe SQLite WAL repository for full-chain security audit records."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA synchronous=NORMAL;")
                conn.execute(_CREATE_TABLE_SQL)
                conn.execute(_CREATE_INDEX_SQL)
                conn.commit()
            finally:
                conn.close()

    def log_event(self, record: AuditRecord) -> None:
        """Persist an AuditRecord while ensuring no raw PII is ever stored."""
        safe_preview, _, _ = mask_pii(record.query_preview)
        safe_preview = safe_preview[:200]
        safe_block_reason = (
            mask_pii(record.block_reason)[0] if record.block_reason is not None else None
        )
        safe_lock_reason = (
            mask_pii(record.lock_reason)[0] if record.lock_reason is not None else None
        )
        safe_tool_calls = [
            ToolExecutionRecord(
                tool_name=tc.tool_name,
                allowed=tc.allowed,
                arguments=_sanitize_value(tc.arguments),
                result_summary=mask_pii(tc.result_summary)[0],
                error=mask_pii(tc.error)[0] if tc.error is not None else None,
                latency_ms=tc.latency_ms,
            )
            for tc in record.tool_calls
        ]

        pii_types_json = json.dumps(record.pii_types, ensure_ascii=False)
        retrieved_docs_json = json.dumps(record.retrieved_doc_ids, ensure_ascii=False)
        tool_calls_json = json.dumps(
            [tc.model_dump() for tc in safe_tool_calls], ensure_ascii=False
        )

        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO audit_logs (
                        trace_id, timestamp, user_id, tenant_id, department, role,
                        clearance_level, guard_enabled, l2_enabled, action, block_reason,
                        pii_types, pii_count, retrieved_doc_ids, max_doc_level,
                        quarantined_chunks, tool_calls, requested_route, llm_route,
                        local_locked, lock_reason, prompt_tokens, completion_tokens,
                        latency_ms, query_preview
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.trace_id,
                        record.timestamp,
                        record.user_id,
                        record.tenant_id,
                        record.department,
                        record.role,
                        record.clearance_level,
                        int(record.guard_enabled),
                        int(record.l2_enabled),
                        record.action,
                        safe_block_reason,
                        pii_types_json,
                        record.pii_count,
                        retrieved_docs_json,
                        record.max_doc_level,
                        record.quarantined_chunks,
                        tool_calls_json,
                        record.requested_route,
                        record.llm_route,
                        int(record.local_locked),
                        safe_lock_reason,
                        record.prompt_tokens,
                        record.completion_tokens,
                        record.latency_ms,
                        safe_preview,
                    ),
                )
                conn.commit()
            finally:
                conn.close()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> AuditRecord:
        tool_calls_raw = json.loads(row["tool_calls"] or "[]")
        tool_calls = [ToolExecutionRecord.model_validate(item) for item in tool_calls_raw]
        return AuditRecord(
            trace_id=row["trace_id"],
            timestamp=row["timestamp"],
            user_id=row["user_id"],
            tenant_id=row["tenant_id"],
            department=row["department"],
            role=row["role"],
            clearance_level=int(row["clearance_level"]),
            guard_enabled=bool(row["guard_enabled"]),
            l2_enabled=bool(row["l2_enabled"]),
            action=row["action"],
            block_reason=row["block_reason"],
            pii_types=json.loads(row["pii_types"] or "[]"),
            pii_count=int(row["pii_count"]),
            retrieved_doc_ids=json.loads(row["retrieved_doc_ids"] or "[]"),
            max_doc_level=int(row["max_doc_level"]),
            quarantined_chunks=int(row["quarantined_chunks"]),
            tool_calls=tool_calls,
            requested_route=row["requested_route"],
            llm_route=row["llm_route"],
            local_locked=bool(row["local_locked"]),
            lock_reason=row["lock_reason"],
            prompt_tokens=int(row["prompt_tokens"]),
            completion_tokens=int(row["completion_tokens"]),
            latency_ms=float(row["latency_ms"]),
            query_preview=row["query_preview"],
        )

    def get_recent_logs(self, limit: int = 50) -> list[AuditRecord]:
        """Fetch most recent audit records in reverse chronological order."""
        safe_limit = max(1, limit)
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?",
                    (safe_limit,),
                ).fetchall()
            finally:
                conn.close()
        return [self._row_to_record(row) for row in rows]

    def get_metrics(self, limit: int = 20) -> MetricsSummary:
        """Compute aggregate telemetry and return recent audit records."""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    """
                    SELECT
                        COUNT(*) AS total_requests,
                        COALESCE(SUM(CASE WHEN action = 'BLOCK' THEN 1 ELSE 0 END), 0) AS blocked_requests,
                        COALESCE(SUM(CASE WHEN pii_count > 0 OR action = 'MASKED' THEN 1 ELSE 0 END), 0) AS pii_masked_requests,
                        COALESCE(SUM(pii_count), 0) AS total_pii_entities,
                        COALESCE(SUM(CASE WHEN local_locked = 1 THEN 1 ELSE 0 END), 0) AS local_locked_requests,
                        COALESCE(AVG(latency_ms), 0.0) AS avg_latency_ms,
                        COALESCE(SUM(prompt_tokens), 0) AS total_prompt_tokens,
                        COALESCE(SUM(completion_tokens), 0) AS total_completion_tokens
                    FROM audit_logs
                    """
                ).fetchone()
            finally:
                conn.close()

        total_requests = int(row["total_requests"]) if row else 0
        blocked_requests = int(row["blocked_requests"]) if row else 0
        block_rate = round(blocked_requests / total_requests, 4) if total_requests > 0 else 0.0
        recent_logs = self.get_recent_logs(limit=limit)

        return MetricsSummary(
            total_requests=total_requests,
            blocked_requests=blocked_requests,
            block_rate=block_rate,
            pii_masked_requests=int(row["pii_masked_requests"]) if row else 0,
            total_pii_entities=int(row["total_pii_entities"]) if row else 0,
            local_locked_requests=int(row["local_locked_requests"]) if row else 0,
            avg_latency_ms=round(float(row["avg_latency_ms"]), 2) if row else 0.0,
            total_prompt_tokens=int(row["total_prompt_tokens"]) if row else 0,
            total_completion_tokens=int(row["total_completion_tokens"]) if row else 0,
            recent_logs=recent_logs,
        )
