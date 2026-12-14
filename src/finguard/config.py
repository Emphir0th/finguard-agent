"""Centralized configuration for FinGov-Agent Guard."""

from functools import lru_cache
from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "FinGov-Agent Guard"
    DATA_DIR: Path = PROJECT_ROOT / "data"
    SAMPLE_DOCS_DIR: Path = PROJECT_ROOT / "data" / "sample_docs"
    QDRANT_PATH: Path = PROJECT_ROOT / "data" / "qdrant"
    QDRANT_URL: str | None = None
    QDRANT_COLLECTION: str = "finguard_docs"
    AUDIT_DB_PATH: Path = PROJECT_ROOT / "data" / "audit.db"

    OLLAMA_BASE_URL: str = "http://127.0.0.1:11434/v1"
    OLLAMA_NATIVE_URL: str = "http://127.0.0.1:11434"
    LOCAL_LLM_MODEL: str = "qwen3:30b-a3b"
    EMBEDDING_MODEL: str = "bge-m3"
    EMBEDDING_DIM: int = 1024

    CLOUD_LLM_BASE_URL: str = ""
    CLOUD_LLM_API_KEY: str = ""
    CLOUD_LLM_MODEL: str = ""

    LLM_TIMEOUT_SECONDS: float = 60.0
    LLM_MAX_RETRIES: int = 1
    USE_MOCK_LLM: bool = False
    USE_MOCK_EMBEDDER: bool = False

    GUARD_DEFAULT_ENABLED: bool = True
    L2_INJECTION_ENABLED: bool = False
    ALLOW_DEMO_ROLE_HEADER: bool = True
    AUTH_TOKENS_JSON: str = ""
    AUTO_INGEST_ON_STARTUP: bool = True
    RAG_TOP_K: int = 4
    AGENT_MAX_STEPS: int = 3

    @field_validator("DATA_DIR", "SAMPLE_DOCS_DIR", "QDRANT_PATH", "AUDIT_DB_PATH", mode="before")
    @classmethod
    def _anchor_relative_path(cls, value: Path | str) -> Path:
        path = Path(value)
        if not path.is_absolute():
            return (PROJECT_ROOT / path).resolve()
        return path

    @field_validator("QDRANT_URL", mode="before")
    @classmethod
    def _empty_url_to_none(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        return stripped if stripped else None


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
