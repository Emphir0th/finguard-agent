"""Qdrant vector store with mandatory Pre-Retrieval RBAC filtering."""

from __future__ import annotations

from pathlib import Path

from qdrant_client import QdrantClient
from qdrant_client.models import (
    Distance,
    FieldCondition,
    Filter,
    MatchValue,
    PointStruct,
    Range,
    VectorParams,
)

from finguard.auth.rbac import can_access_document
from finguard.config import Settings
from finguard.rag.chunker import load_and_chunk_directory
from finguard.rag.embedder import Embedder, get_embedder
from finguard.schemas import ClearanceLevel, IngestResponse, RetrievedChunk, SecurityContext


class QdrantStore:
    """Persistent Qdrant vector store enforcing tenant, department, and clearance isolation."""

    def __init__(self, settings: Settings, embedder: Embedder | None = None) -> None:
        self.settings = settings
        self.collection_name = settings.QDRANT_COLLECTION
        self.embedder: Embedder = embedder or get_embedder(settings)

        if settings.QDRANT_URL:
            self.client = QdrantClient(url=settings.QDRANT_URL)
        else:
            settings.QDRANT_PATH.parent.mkdir(parents=True, exist_ok=True)
            settings.QDRANT_PATH.mkdir(parents=True, exist_ok=True)
            self.client = QdrantClient(path=str(settings.QDRANT_PATH))

    def ensure_collection(self, recreate: bool = False) -> None:
        """Create Qdrant collection with configured vector size and COSINE metric."""
        exists = self.client.collection_exists(self.collection_name)
        if recreate and exists:
            self.client.delete_collection(self.collection_name)
            exists = False

        if not exists:
            self.client.create_collection(
                collection_name=self.collection_name,
                vectors_config=VectorParams(
                    size=self.settings.EMBEDDING_DIM,
                    distance=Distance.COSINE,
                ),
            )

    def ingest_directory(
        self,
        docs_dir: Path | None = None,
        recreate: bool = False,
    ) -> IngestResponse:
        """Chunk, embed, and upsert all markdown documents from docs_dir into Qdrant."""
        target_dir = docs_dir or self.settings.SAMPLE_DOCS_DIR
        self.ensure_collection(recreate=recreate)
        docs_processed, chunks = load_and_chunk_directory(target_dir)

        if chunks:
            vectors = self.embedder.embed_documents([chunk.content for chunk in chunks])
            points = [
                PointStruct(
                    id=chunk.chunk_id,
                    vector=vector,
                    payload=chunk.to_payload(),
                )
                for chunk, vector in zip(chunks, vectors, strict=True)
            ]
            self.client.upsert(collection_name=self.collection_name, points=points)

        return IngestResponse(
            docs_processed=docs_processed,
            chunks_indexed=len(chunks),
            collection_name=self.collection_name,
        )

    def count_points(self) -> int:
        """Return total indexed point count in the collection."""
        if not self.client.collection_exists(self.collection_name):
            return 0
        return int(self.client.count(collection_name=self.collection_name, exact=True).count)

    def close(self) -> None:
        """Close underlying Qdrant client cleanly."""
        self.client.close()

    @staticmethod
    def build_rbac_filter(ctx: SecurityContext) -> Filter:
        """Build mandatory Pre-Retrieval RBAC Filter for Qdrant query_points."""
        return Filter(
            must=[
                FieldCondition(
                    key="tenant_id",
                    match=MatchValue(value=ctx.tenant_id),
                ),
                FieldCondition(
                    key="clearance_level",
                    range=Range(lte=int(ctx.clearance_level)),
                ),
                Filter(
                    should=[
                        FieldCondition(key="department", match=MatchValue(value="ALL")),
                        FieldCondition(key="department", match=MatchValue(value=ctx.department)),
                    ]
                ),
            ]
        )

    def search(
        self,
        query: str,
        ctx: SecurityContext,
        top_k: int | None = None,
    ) -> list[RetrievedChunk]:
        """Execute RBAC-filtered similarity search via query_points with post-assert."""
        if ctx is None:
            raise ValueError("SecurityContext is mandatory for QdrantStore.search")
        if not query or not query.strip():
            return []
        if not self.client.collection_exists(self.collection_name):
            return []

        limit = top_k if top_k is not None else self.settings.RAG_TOP_K
        if limit <= 0:
            return []

        query_vector = self.embedder.embed_query(query)
        rbac_filter = self.build_rbac_filter(ctx)

        response = self.client.query_points(
            collection_name=self.collection_name,
            query=query_vector,
            query_filter=rbac_filter,
            limit=limit,
            with_payload=True,
        )

        results: list[RetrievedChunk] = []
        for point in response.points:
            payload = point.payload or {}
            chunk = RetrievedChunk(
                chunk_id=str(payload["chunk_id"]),
                doc_id=str(payload["doc_id"]),
                source_title=str(payload["source_title"]),
                tenant_id=str(payload["tenant_id"]),
                department=str(payload["department"]),
                clearance_level=ClearanceLevel(int(payload["clearance_level"])),
                doc_type=str(payload["doc_type"]),
                clause_id=str(payload.get("clause_id", "")),
                content=str(payload["content"]),
                score=float(point.score),
            )
            # Defense-in-depth post-retrieval verification
            if not can_access_document(
                ctx,
                tenant_id=chunk.tenant_id,
                department=chunk.department,
                clearance_level=chunk.clearance_level,
            ):
                raise PermissionError(
                    f"RBAC post-assert violation: role '{ctx.role}' cannot access "
                    f"doc '{chunk.doc_id}' ({chunk.tenant_id}/{chunk.department}/L{int(chunk.clearance_level)})"
                )
            results.append(chunk)

        return results
