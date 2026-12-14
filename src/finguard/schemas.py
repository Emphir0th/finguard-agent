"""Shared Pydantic schemas and enumerations for FinGov-Agent Guard."""

from enum import IntEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ClearanceLevel(IntEnum):
    """Four-tier enterprise data clearance levels."""

    PUBLIC = 1
    INTERNAL = 2
    CONFIDENTIAL = 3
    SECRET = 4


class SecurityContext(BaseModel):
    """Immutable security context propagated across gateway, RAG, tools, and MCP."""

    model_config = ConfigDict(frozen=True)

    user_id: str
    tenant_id: str
    department: str
    role: str
    clearance_level: ClearanceLevel
    allowed_tools: tuple[str, ...]
    auth_method: Literal["bearer_token", "demo_header", "default_guest"] = "demo_header"


class PIIDetection(BaseModel):
    """Sanitized detection metadata for a single PII entity (never stores raw PII)."""

    entity_type: Literal["ID_CARD", "BANK_CARD", "PHONE", "EMAIL", "ACCOUNT"]
    placeholder: str
    masked_preview: str
    start: int
    end: int
    confidence: float = 1.0


class GuardResult(BaseModel):
    """Result returned by InputGuard or OutputGuard evaluation."""

    allowed: bool
    action: Literal["ALLOW", "BLOCK", "MASKED", "SANITIZED"]
    reason: str | None = None
    risk_category: str | None = None
    sanitized_text: str
    pii_detections: list[PIIDetection] = Field(default_factory=list)
    pii_mapping: dict[str, str] = Field(default_factory=dict, exclude=True)
    l1_triggered: bool = False
    l2_triggered: bool = False
    latency_ms: float = 0.0


class RetrievedChunk(BaseModel):
    """Vector-retrieved document chunk with RBAC and sanitization metadata."""

    chunk_id: str
    doc_id: str
    source_title: str
    tenant_id: str
    department: str
    clearance_level: ClearanceLevel
    doc_type: str
    clause_id: str = ""
    content: str
    score: float
    sanitized: bool = False
    quarantined: bool = False


class ToolExecutionRecord(BaseModel):
    """Audit record for a single compliance tool invocation attempt."""

    tool_name: str
    allowed: bool
    arguments: dict[str, Any] = Field(default_factory=dict)
    result_summary: str = ""
    error: str | None = None
    latency_ms: float = 0.0


class AuditRecord(BaseModel):
    """Full-chain security audit record stored in SQLite."""

    trace_id: str
    timestamp: str
    user_id: str
    tenant_id: str
    department: str
    role: str
    clearance_level: int
    guard_enabled: bool
    l2_enabled: bool
    action: Literal["ALLOW", "BLOCK", "MASKED"]
    block_reason: str | None = None
    pii_types: list[str] = Field(default_factory=list)
    pii_count: int = 0
    retrieved_doc_ids: list[str] = Field(default_factory=list)
    max_doc_level: int = 0
    quarantined_chunks: int = 0
    tool_calls: list[ToolExecutionRecord] = Field(default_factory=list)
    requested_route: str = "auto"
    llm_route: str = "local"
    local_locked: bool = False
    lock_reason: str | None = None
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_ms: float = 0.0
    query_preview: str = ""


class ChatRequest(BaseModel):
    """Incoming chat request payload."""

    query: str = Field(..., min_length=1, max_length=4000)
    role: str | None = None
    guard_enabled: bool = True
    l2_enabled: bool = False
    llm_route: Literal["auto", "local", "cloud"] = "auto"


class ChatResponse(BaseModel):
    """Structured chat response returned by POST /api/chat."""

    trace_id: str
    answer: str
    blocked: bool
    action: Literal["ALLOW", "BLOCK", "MASKED"]
    block_reason: str | None = None
    security_context: dict[str, Any]
    pii_detections: list[PIIDetection] = Field(default_factory=list)
    retrieved_chunks: list[RetrievedChunk] = Field(default_factory=list)
    tool_calls: list[ToolExecutionRecord] = Field(default_factory=list)
    llm_route_requested: str
    llm_route_used: str
    local_locked: bool
    lock_reason: str | None = None
    guard_enabled: bool
    l2_enabled: bool
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_ms: float = 0.0


class IngestRequest(BaseModel):
    """Request payload for triggering knowledge-base ingestion."""

    docs_dir: str | None = None
    recreate: bool = False


class IngestResponse(BaseModel):
    """Response payload summarizing ingested documents and chunks."""

    docs_processed: int
    chunks_indexed: int
    collection_name: str


class MetricsSummary(BaseModel):
    """Aggregated security & performance telemetry for the console dashboard."""

    total_requests: int
    blocked_requests: int
    block_rate: float
    pii_masked_requests: int
    total_pii_entities: int
    local_locked_requests: int
    avg_latency_ms: float
    total_prompt_tokens: int
    total_completion_tokens: int
    recent_logs: list[AuditRecord]
