"""FastAPI entrypoint, lifespan initialization, and REST/UI routes for FinGov-Agent Guard."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

from fastapi import Body, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse

from finguard.agent.orchestrator import AgentOrchestrator
from finguard.audit.repository import AuditRepository
from finguard.auth.policies import list_roles
from finguard.auth.rbac import AuthenticationError, AuthorizationError, resolve_security_context
from finguard.config import Settings, get_settings
from finguard.gateway.pipeline import InputGuard, OutputGuard
from finguard.llm.router import HybridLLMRouter
from finguard.rag.store import QdrantStore
from finguard.schemas import (
    AuditRecord,
    ChatRequest,
    ChatResponse,
    IngestRequest,
    IngestResponse,
    MetricsSummary,
)

_WEB_INDEX_PATH = Path(__file__).resolve().parent / "web" / "index.html"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build and configure the FinGov-Agent Guard FastAPI application."""

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        cfg = settings or get_settings()
        store = QdrantStore(cfg)
        audit_repo = AuditRepository(cfg.AUDIT_DB_PATH)
        router = HybridLLMRouter(cfg)
        input_guard = InputGuard(cfg)
        output_guard = OutputGuard()
        orchestrator = AgentOrchestrator(
            settings=cfg,
            store=store,
            router=router,
            input_guard=input_guard,
            output_guard=output_guard,
            audit_repo=audit_repo,
        )

        if (
            cfg.AUTO_INGEST_ON_STARTUP
            and store.count_points() == 0
            and cfg.SAMPLE_DOCS_DIR.exists()
        ):
            store.ingest_directory(cfg.SAMPLE_DOCS_DIR)

        app_instance.state.settings = cfg
        app_instance.state.store = store
        app_instance.state.audit_repo = audit_repo
        app_instance.state.router = router
        app_instance.state.input_guard = input_guard
        app_instance.state.output_guard = output_guard
        app_instance.state.orchestrator = orchestrator
        try:
            yield
        finally:
            store.close()

    application = FastAPI(
        title="FinGov-Agent Guard",
        version="0.1.0",
        description="Financial & Government Enterprise AI Agent Security and Compliance Gateway",
        lifespan=lifespan,
    )

    @application.get("/", response_class=HTMLResponse, include_in_schema=False)
    def serve_console() -> HTMLResponse:
        if not _WEB_INDEX_PATH.exists():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Console UI file not found",
            )
        html_content = _WEB_INDEX_PATH.read_text(encoding="utf-8")
        return HTMLResponse(content=html_content)

    @application.get("/health")
    def health_check(request: Request) -> dict[str, Any]:
        cfg: Settings = request.app.state.settings
        store: QdrantStore = request.app.state.store
        try:
            points = store.count_points()
            qdrant_ready = True
        except Exception:
            points = 0
            qdrant_ready = False
        return {
            "status": "ok",
            "qdrant_ready": qdrant_ready,
            "collection_points": points,
            "mock_mode": cfg.USE_MOCK_LLM,
        }

    @application.get("/api/roles")
    def get_roles() -> list[dict[str, Any]]:
        return list_roles()

    @application.post("/api/chat", response_model=ChatResponse)
    def chat(
        request: Request,
        payload: ChatRequest,
        authorization: str | None = Header(default=None),
        x_demo_role: str | None = Header(default=None, alias="X-Demo-Role"),
    ) -> ChatResponse:
        cfg: Settings = request.app.state.settings
        orchestrator: AgentOrchestrator = request.app.state.orchestrator

        try:
            ctx = resolve_security_context(
                authorization=authorization,
                demo_role=x_demo_role,
                request_role=payload.role,
                settings=cfg,
            )
        except AuthenticationError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
            ) from exc
        except AuthorizationError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=str(exc),
            ) from exc

        return orchestrator.run(
            payload.query,
            ctx,
            guard_enabled=payload.guard_enabled,
            l2_enabled=payload.l2_enabled,
            llm_route=payload.llm_route,
        )

    @application.post("/api/ingest", response_model=IngestResponse)
    def ingest_docs(
        request: Request,
        payload: Annotated[IngestRequest | None, Body()] = None,
    ) -> IngestResponse:
        cfg: Settings = request.app.state.settings
        store: QdrantStore = request.app.state.store
        req = payload or IngestRequest()
        target_dir = Path(req.docs_dir) if req.docs_dir else cfg.SAMPLE_DOCS_DIR
        if not target_dir.exists() or not target_dir.is_dir():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Documents directory not found: {target_dir}",
            )
        return store.ingest_directory(docs_dir=target_dir, recreate=req.recreate)

    @application.get("/api/audit", response_model=list[AuditRecord])
    def get_audit_logs(
        request: Request,
        limit: int = Query(default=50, ge=1, le=500),
    ) -> list[AuditRecord]:
        audit_repo: AuditRepository = request.app.state.audit_repo
        return audit_repo.get_recent_logs(limit=limit)

    @application.get("/api/metrics", response_model=MetricsSummary)
    def get_metrics(
        request: Request,
        limit: int = Query(default=20, ge=1, le=200),
    ) -> MetricsSummary:
        audit_repo: AuditRepository = request.app.state.audit_repo
        return audit_repo.get_metrics(limit=limit)

    return application


app = create_app()
