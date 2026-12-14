"""YAML frontmatter parser and clause-aware Markdown chunker with fail-safe RBAC metadata."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_URL, uuid5

import yaml

from finguard.schemas import ClearanceLevel

REQUIRED_FRONTMATTER_FIELDS: tuple[str, ...] = (
    "doc_id",
    "source_title",
    "tenant_id",
    "department",
    "clearance_level",
    "doc_type",
)

_HEADING_RE = re.compile(r"^(#{1,3})\s+(.+?)\s*$")
_CLAUSE_RE = re.compile(
    r"^(?:#{1,3}\s+)?(第[一二三四五六七八九十百零0-9]+条|Article\s+\d+)\b(.*)$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class DocumentChunk:
    """Structured document chunk carrying immutable RBAC metadata."""

    chunk_id: str
    doc_id: str
    source_title: str
    tenant_id: str
    department: str
    clearance_level: ClearanceLevel
    doc_type: str
    clause_id: str
    content: str

    def to_payload(self) -> dict[str, Any]:
        """Serialize chunk into Qdrant point payload."""
        return {
            "chunk_id": self.chunk_id,
            "doc_id": self.doc_id,
            "source_title": self.source_title,
            "tenant_id": self.tenant_id,
            "department": self.department,
            "clearance_level": int(self.clearance_level),
            "doc_type": self.doc_type,
            "clause_id": self.clause_id,
            "content": self.content,
        }


def parse_frontmatter(raw_text: str) -> tuple[dict[str, Any], str]:
    """Parse and strictly validate YAML frontmatter.

    Fail-safe: raises ValueError on missing delimiter, invalid YAML, missing required
    fields, or invalid clearance_level (never defaults to PUBLIC).
    """
    normalized = raw_text.lstrip("\ufeff")
    lines = normalized.splitlines(keepends=True)
    if not lines or lines[0].strip() != "---":
        raise ValueError("Missing YAML frontmatter opening delimiter '---'")

    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break

    if end_idx is None:
        raise ValueError("Missing YAML frontmatter closing delimiter '---'")

    yaml_text = "".join(lines[1:end_idx])
    body = "".join(lines[end_idx + 1 :]).strip()

    try:
        metadata = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML frontmatter: {exc}") from exc

    if not isinstance(metadata, dict):
        raise ValueError("YAML frontmatter must be a key-value mapping")

    for field in REQUIRED_FRONTMATTER_FIELDS:
        if field not in metadata or metadata[field] is None:
            raise ValueError(f"Missing required frontmatter field: '{field}'")
        if field != "clearance_level" and not str(metadata[field]).strip():
            raise ValueError(f"Frontmatter field '{field}' must not be empty")

    raw_level = metadata["clearance_level"]
    if isinstance(raw_level, bool) or not isinstance(raw_level, int):
        raise ValueError(
            f"Invalid clearance_level {raw_level!r}: must be integer 1..4"
        )
    if raw_level < int(ClearanceLevel.PUBLIC) or raw_level > int(ClearanceLevel.SECRET):
        raise ValueError(
            f"Invalid clearance_level {raw_level}: must be between 1 and 4"
        )

    validated = {
        "doc_id": str(metadata["doc_id"]).strip(),
        "source_title": str(metadata["source_title"]).strip(),
        "tenant_id": str(metadata["tenant_id"]).strip(),
        "department": str(metadata["department"]).strip(),
        "clearance_level": ClearanceLevel(raw_level),
        "doc_type": str(metadata["doc_type"]).strip(),
    }
    return validated, body


def _extract_clause_id(line: str, fallback: str) -> str:
    stripped = line.strip()
    clause_match = _CLAUSE_RE.match(stripped)
    if clause_match:
        return clause_match.group(1).strip()
    heading_match = _HEADING_RE.match(stripped)
    if heading_match:
        return heading_match.group(2).strip()[:64]
    return fallback


def _split_sections(body: str) -> list[tuple[str, str]]:
    """Split Markdown body into (clause_id, section_text) pairs."""
    if not body.strip():
        return []

    sections: list[tuple[str, str]] = []
    current_clause = "overview"
    buffer: list[str] = []

    for line in body.splitlines():
        stripped = line.strip()
        is_heading = bool(_HEADING_RE.match(stripped))
        is_clause = bool(_CLAUSE_RE.match(stripped))

        if is_heading or is_clause:
            if buffer:
                text = "\n".join(buffer).strip()
                if text:
                    sections.append((current_clause, text))
                buffer = []
            current_clause = _extract_clause_id(stripped, current_clause)
            buffer.append(line)
        else:
            buffer.append(line)

    if buffer:
        text = "\n".join(buffer).strip()
        if text:
            sections.append((current_clause, text))

    return sections


def _split_oversized_text(text: str, max_chars: int, overlap: int) -> list[str]:
    """Split text exceeding max_chars cleanly with overlap along sentence/line boundaries."""
    cleaned = text.strip()
    if len(cleaned) <= max_chars:
        return [cleaned] if cleaned else []

    if max_chars <= 0:
        raise ValueError("max_chars must be positive")
    effective_overlap = max(0, min(overlap, max_chars // 2))

    chunks: list[str] = []
    start = 0
    total_len = len(cleaned)
    boundary_chars = ("\n", "。", "！", "？", ".", "!", "?", "；", ";")

    while start < total_len:
        end = min(start + max_chars, total_len)
        if end < total_len:
            search_floor = start + max(max_chars // 2, 1)
            best_split = -1
            for sep in boundary_chars:
                pos = cleaned.rfind(sep, search_floor, end)
                if pos > best_split:
                    best_split = pos + 1
            if best_split > start:
                end = best_split

        segment = cleaned[start:end].strip()
        if segment:
            chunks.append(segment)

        if end >= total_len:
            break

        next_start = max(end - effective_overlap, start + 1)
        start = next_start

    return chunks


def _deterministic_chunk_id(doc_id: str, chunk_index: int, clause_id: str) -> str:
    return str(uuid5(NAMESPACE_URL, f"finguard:{doc_id}:{chunk_index}:{clause_id}"))


def chunk_markdown_document(
    raw_text: str,
    *,
    max_chars: int = 500,
    overlap: int = 80,
) -> list[DocumentChunk]:
    """Parse frontmatter and split a Markdown document into RBAC-tagged chunks."""
    meta, body = parse_frontmatter(raw_text)
    sections = _split_sections(body)

    # Merge tiny header-only H1 section with following intro/blockquote if needed,
    # while avoiding empty heading-only chunks when followed immediately by a clause.
    merged_sections: list[tuple[str, str]] = []
    idx = 0
    while idx < len(sections):
        clause_id, sec_text = sections[idx]
        lines = [ln for ln in sec_text.splitlines() if ln.strip()]
        if len(lines) == 1 and _HEADING_RE.match(lines[0].strip()) and idx + 1 < len(sections):
            next_clause, next_text = sections[idx + 1]
            merged_sections.append((next_clause, f"{sec_text}\n\n{next_text}"))
            idx += 2
        else:
            merged_sections.append((clause_id, sec_text))
            idx += 1

    chunks: list[DocumentChunk] = []
    chunk_index = 0
    for clause_id, sec_text in merged_sections:
        for piece in _split_oversized_text(sec_text, max_chars=max_chars, overlap=overlap):
            chunks.append(
                DocumentChunk(
                    chunk_id=_deterministic_chunk_id(meta["doc_id"], chunk_index, clause_id),
                    doc_id=meta["doc_id"],
                    source_title=meta["source_title"],
                    tenant_id=meta["tenant_id"],
                    department=meta["department"],
                    clearance_level=meta["clearance_level"],
                    doc_type=meta["doc_type"],
                    clause_id=clause_id,
                    content=piece,
                )
            )
            chunk_index += 1

    return chunks


def load_and_chunk_file(
    file_path: Path,
    *,
    max_chars: int = 500,
    overlap: int = 80,
) -> list[DocumentChunk]:
    """Read a single Markdown file and return its DocumentChunks."""
    raw_text = file_path.read_text(encoding="utf-8")
    return chunk_markdown_document(raw_text, max_chars=max_chars, overlap=overlap)


def load_and_chunk_directory(
    docs_dir: Path,
    *,
    max_chars: int = 500,
    overlap: int = 80,
) -> tuple[int, list[DocumentChunk]]:
    """Load and chunk all Markdown files in docs_dir, returning (docs_processed, chunks)."""
    if not docs_dir.exists() or not docs_dir.is_dir():
        raise FileNotFoundError(f"Documents directory does not exist: {docs_dir}")

    md_files = sorted(docs_dir.glob("*.md"))
    all_chunks: list[DocumentChunk] = []
    for md_file in md_files:
        all_chunks.extend(load_and_chunk_file(md_file, max_chars=max_chars, overlap=overlap))

    return len(md_files), all_chunks
