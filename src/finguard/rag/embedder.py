"""Embedding providers: Ollama bge-m3 native /api/embed and deterministic MockEmbedder."""

from __future__ import annotations

import hashlib
import math
import re
import unicodedata
from typing import Protocol, runtime_checkable
from urllib.parse import urlparse

import httpx

from finguard.config import Settings

_ASCII_WORD_RE = re.compile(r"[a-z0-9_]+")
_CJK_SPAN_RE = re.compile(r"[\u4e00-\u9fff]+")


@runtime_checkable
class Embedder(Protocol):
    """Protocol implemented by all vector embedding providers."""

    dim: int

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        """Embed a batch of document texts into dense vectors."""
        ...

    def embed_query(self, text: str) -> list[float]:
        """Embed a single query string into a dense vector."""
        ...


class OllamaEmbedder:
    """Ollama native /api/embed client (e.g., bge-m3 with dim=1024)."""

    def __init__(
        self,
        base_url: str,
        model: str = "bge-m3",
        dim: int = 1024,
        timeout: float = 30.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.dim = dim
        self.timeout = timeout

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []

        endpoint = f"{self.base_url}/api/embed"
        payload = {"model": self.model, "input": texts}
        host = (urlparse(self.base_url).hostname or "").lower()
        trust_env = host not in {"localhost", "127.0.0.1", "::1"}
        try:
            with httpx.Client(timeout=self.timeout, trust_env=trust_env) as client:
                response = client.post(endpoint, json=payload)
                response.raise_for_status()
        except httpx.TimeoutException as exc:
            raise RuntimeError(
                f"Ollama embed request timed out after {self.timeout}s at {endpoint}"
            ) from exc
        except httpx.HTTPStatusError as exc:
            raise RuntimeError(
                f"Ollama embed returned HTTP {exc.response.status_code} at {endpoint}: "
                f"{exc.response.text[:300]}"
            ) from exc
        except httpx.HTTPError as exc:
            raise RuntimeError(
                f"Failed to connect to Ollama embed endpoint {endpoint}: {exc}"
            ) from exc

        data = response.json()
        embeddings = data.get("embeddings")
        if not isinstance(embeddings, list) or len(embeddings) != len(texts):
            raise RuntimeError(
                f"Unexpected Ollama embed response from {endpoint}: "
                f"expected {len(texts)} embeddings, got {type(embeddings).__name__}"
            )

        normalized: list[list[float]] = []
        for idx, vec in enumerate(embeddings):
            if not isinstance(vec, list) or len(vec) != self.dim:
                actual_dim = len(vec) if isinstance(vec, list) else -1
                raise RuntimeError(
                    f"Embedding dimension mismatch at index {idx}: expected {self.dim}, got {actual_dim}"
                )
            normalized.append([float(x) for x in vec])
        return normalized

    def embed_query(self, text: str) -> list[float]:
        return self.embed_documents([text])[0]


class MockEmbedder:
    """Deterministic L2-normalized feature-hashing embedder over CJK n-grams and word tokens.

    Zero network/GPU dependencies while preserving lexical & subword similarity across
    Chinese and English compliance documents and queries.
    """

    def __init__(self, dim: int = 1024) -> None:
        if dim <= 0:
            raise ValueError("Embedding dimension must be positive")
        self.dim = dim

    @staticmethod
    def _extract_weighted_features(text: str) -> list[tuple[str, float]]:
        normalized = unicodedata.normalize("NFKC", text).lower()
        features: list[tuple[str, float]] = []

        for word in _ASCII_WORD_RE.findall(normalized):
            features.append((f"w:{word}", 2.0))
            if len(word) >= 4:
                for i in range(len(word) - 2):
                    features.append((f"a3:{word[i : i + 3]}", 0.7))

        for span in _CJK_SPAN_RE.findall(normalized):
            length = len(span)
            for i in range(length):
                features.append((f"c1:{span[i]}", 0.5))
                if i + 2 <= length:
                    features.append((f"c2:{span[i : i + 2]}", 2.0))
                if i + 3 <= length:
                    features.append((f"c3:{span[i : i + 3]}", 1.5))

        return features

    def _hash_vector(self, text: str) -> list[float]:
        vec = [0.0] * self.dim
        features = self._extract_weighted_features(text)
        if not features:
            vec[0] = 1.0
            return vec

        for feat, weight in features:
            digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
            raw_int = int.from_bytes(digest, "little", signed=False)
            bucket = (raw_int >> 1) % self.dim
            sign = 1.0 if (raw_int & 1) == 0 else -1.0
            vec[bucket] += sign * weight

        norm = math.sqrt(sum(v * v for v in vec))
        if norm <= 1e-12:
            vec[0] = 1.0
            return vec
        inv_norm = 1.0 / norm
        return [v * inv_norm for v in vec]

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._hash_vector(text) for text in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._hash_vector(text)


def get_embedder(settings: Settings) -> Embedder:
    """Instantiate configured Embedder based on Settings."""
    if settings.USE_MOCK_EMBEDDER:
        return MockEmbedder(dim=settings.EMBEDDING_DIM)
    return OllamaEmbedder(
        base_url=settings.OLLAMA_NATIVE_URL,
        model=settings.EMBEDDING_MODEL,
        dim=settings.EMBEDDING_DIM,
    )
