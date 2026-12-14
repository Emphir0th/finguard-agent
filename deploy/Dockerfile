# syntax=docker/dockerfile:1

FROM python:3.13-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build

COPY pyproject.toml README.md ./
COPY src/ ./src/

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install .


FROM python:3.13-slim AS runtime

ENV PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH="/app/src" \
    DATA_DIR="/app/data" \
    SAMPLE_DOCS_DIR="/app/data/sample_docs" \
    QDRANT_PATH="/app/data/qdrant" \
    AUDIT_DB_PATH="/app/data/audit.db"

RUN groupadd --gid 10001 finguard \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin finguard

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY pyproject.toml ./
COPY src/ ./src/
COPY data/sample_docs/ /app/data/sample_docs/

RUN mkdir -p /app/data/qdrant \
    && chown -R finguard:finguard /app

USER finguard

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["uvicorn", "finguard.main:app", "--host", "0.0.0.0", "--port", "8000"]
