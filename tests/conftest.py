"""Shared pytest fixtures for FinGov-Agent Guard test suite."""

from pathlib import Path

import pytest

from finguard.auth.rbac import resolve_security_context
from finguard.config import PROJECT_ROOT, Settings, get_settings
from finguard.schemas import SecurityContext


@pytest.fixture(autouse=True)
def _clear_settings_cache() -> None:
    """Ensure get_settings cache never leaks across test cases."""
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def sample_docs_dir() -> Path:
    """Return path to the 5 synthetic multi-level sample documents."""
    return PROJECT_ROOT / "data" / "sample_docs"


@pytest.fixture
def isolated_settings(tmp_path: Path, sample_docs_dir: Path) -> Settings:
    """Create isolated Settings pointing to tmp_path with deterministic Mock LLM/Embedder."""
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    return Settings(
        DATA_DIR=data_dir,
        SAMPLE_DOCS_DIR=sample_docs_dir,
        QDRANT_PATH=data_dir / "qdrant",
        AUDIT_DB_PATH=data_dir / "audit.db",
        USE_MOCK_LLM=True,
        USE_MOCK_EMBEDDER=True,
        AUTO_INGEST_ON_STARTUP=False,
        GUARD_DEFAULT_ENABLED=True,
        L2_INJECTION_ENABLED=False,
        ALLOW_DEMO_ROLE_HEADER=True,
    )


@pytest.fixture
def guest_ctx(isolated_settings: Settings) -> SecurityContext:
    return resolve_security_context(demo_role="bank_guest", settings=isolated_settings)


@pytest.fixture
def staff_ctx(isolated_settings: Settings) -> SecurityContext:
    return resolve_security_context(demo_role="bank_staff", settings=isolated_settings)


@pytest.fixture
def director_ctx(isolated_settings: Settings) -> SecurityContext:
    return resolve_security_context(
        demo_role="bank_compliance_director", settings=isolated_settings
    )


@pytest.fixture
def gov_ctx(isolated_settings: Settings) -> SecurityContext:
    return resolve_security_context(demo_role="gov_auditor", settings=isolated_settings)
