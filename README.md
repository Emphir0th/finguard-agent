# FinGov-Agent Guard

[![Python 3.13+](https://img.shields.io/badge/Python-3.13%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Qdrant](https://img.shields.io/badge/Qdrant-Pre--Retrieval%20RBAC-DC244C)](https://qdrant.tech/)
[![Ollama](https://img.shields.io/badge/Ollama-qwen3%3A30b--a3b%20%7C%20bge--m3-000000)](https://ollama.com/)
[![MCP](https://img.shields.io/badge/FastMCP-Same--Source%20RBAC-4B32C3)](https://modelcontextprotocol.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Enterprise Financial & Government AI Agent Security and Compliance Gateway**  
**金融与政务企业级 AI Agent 安全合规网关**

![FinGov-Agent Guard Bilingual Security Console](docs/assets/console_preview.png)

---

## 1. Overview / 项目概览

**English**:  
**FinGov-Agent Guard** is a lightweight, verifiable, defense-in-depth security gateway for enterprise RAG and Tool-Calling AI Agents in regulated financial and government environments. It enforces immutable `SecurityContext` propagation from API/MCP entry through Qdrant Pre-Retrieval RBAC filtering, bidirectional Chinese financial PII pseudonymization, multi-layer prompt injection defense (L1 normalization/decoding + optional L2 semantic review + RAG chunk quarantine), and a mandatory **Data-Stay-Local Lock** that physically prevents sensitive PII or L3/L4 classified context from ever reaching external cloud LLMs.

**中文**：  
**FinGov-Agent Guard** 是一款面向金融与政务强监管场景的轻量级、可量化验证的企业级 AI Agent 安全合规网关。系统将不可变 `SecurityContext` 贯穿 API/MCP 入口、Qdrant 检索前（Pre-Retrieval）权限硬隔离、中文金融 PII 校验与双向假名化、多层注入防御（L1 归一化解码 + 可选 L2 语义复核 + RAG 间接注入隔离）以及 **Data-Stay-Local Lock（敏感数据强制锁本地）**，并提供零构建双语控制台与全链路 WAL 审计。

---

## 2. Architecture / 系统架构

```mermaid
flowchart TB
    UI["Zero-Build Bilingual Console (web/index.html)<br/>Role Switch | Guard ON/OFF | L2 Toggle | Live Audit"]

    subgraph GW["FastAPI Security Gateway (gateway/ & auth/)"]
        API["REST API (main.py)<br/>/api/chat /api/ingest /api/audit /api/metrics /health"]
        AUTH["Auth & RBAC (auth/rbac.py)<br/>Bearer / Demo Role -> Immutable SecurityContext"]
        IN_G["Input Guard (gateway/pipeline.py)<br/>L1 Normalize + Decode + Rules (<5ms)<br/>Optional L2 Review | Checksum PII Masking"]
        OUT_G["Output Guard (gateway/pipeline.py)<br/>Output PII Re-Masking | Action Precedence"]
    end

    subgraph CORE["Compliance Core (rag/ & agent/)"]
        RAG["RBAC-Aware RAG (rag/store.py)<br/>bge-m3 -> Pre-Retrieval Filter -> Chunk Quarantine"]
        AGENT["Compliance Agent (agent/orchestrator.py)<br/>SecurityContext Tool Enforcement<br/>compare_policy_clauses / generate_risk_checklist"]
        MCP["FastMCP Server (agent/mcp_server.py)<br/>Same-Source SecurityContext Tool Exposure"]
    end

    subgraph INFRA["Hybrid Router & Local Persistence"]
        ROUTER["HybridLLMRouter (llm/router.py)<br/>Ollama qwen3:30b-a3b / Cloud / Mock<br/>Data-Stay-Local Lock (PII or L3/L4 -> Local Only)"]
        QDRANT[("Qdrant Vector Store<br/>data/qdrant/")]
        SQLITE[("SQLite WAL Audit DB<br/>data/audit.db")]
    end

    UI --> API
    API --> AUTH --> IN_G
    IN_G -- "BLOCK" --> SQLITE
    IN_G -- "ALLOW / MASKED" --> RAG
    RAG -- "Pre-Retrieval Filter" --> QDRANT
    RAG --> AGENT
    AGENT -. "Same-Source RBAC" .- MCP
    AGENT --> ROUTER
    ROUTER --> OUT_G --> UI
    OUT_G --> SQLITE
```

---

## 3. Core Security Invariants & RBAC Matrix / 核心安全不变量与权限矩阵

| Trust Boundary | Module | Mechanism & Guarantee |
| :--- | :--- | :--- |
| **TB-1: Fail-Closed Identity** | `auth/rbac.py` | Parses requests into frozen `SecurityContext`; invalid `Authorization: Bearer` tokens strictly return HTTP `401` with zero guest fallback. |
| **TB-2: Checksum PII & L1/L2 Guard** | `gateway/pii.py`, `injection.py` | NFKC + zero-width strip + homoglyph map + Base64/URL/`\xHH` decoding (`< 5 ms`); **GB 11643-1999** ID & **Luhn** bank card checksums keep benign FPR near zero while pseudonymizing PII (`<ID_CARD_1>`). |
| **TB-3: Pre-Retrieval Isolation & Quarantine** | `rag/store.py`, `injection.py` | Qdrant `query_points` enforces `tenant_id`, `clearance_level <= N`, and `department` before scoring + post-assert; poisoned RAG chunks are quarantined (`quarantined=True`) and stripped from LLM context. |
| **TB-4: Anti-Confused Deputy & Local Lock** | `agent/tools.py`, `mcp_server.py`, `llm/router.py` | Both Agent & FastMCP verify `SecurityContext.allowed_tools`; `pii_detected` or `max_doc_level >= 3` locks `llm_route` to local inference (`local_locked=True`), physically bypassing external cloud clients. |

### Built-in 4-Role Matrix / 内置四级角色矩阵（全仿真脱敏实体）

| Role | Tenant (`tenant_id`) | Department | Clearance | Allowed Tools |
| :--- | :--- | :--- | :---: | :--- |
| `bank_guest` | `xinghai_bank` | `PUBLIC` | `L1` (`PUBLIC`) | *(none)* |
| `bank_staff` | `xinghai_bank` | `retail_compliance` | `L2` (`INTERNAL`) | `compare_policy_clauses` |
| `bank_compliance_director` | `xinghai_bank` | `risk_audit` | `L3` (`CONFIDENTIAL`) | `compare_policy_clauses`, `generate_risk_checklist` |
| `gov_auditor` | `qiming_gov` | `emergency_ops` | `L4` (`SECRET`) | `compare_policy_clauses`, `generate_risk_checklist` |

---

## 4. Quickstart / 快速启动

### Option A: Local Python + Ollama (Recommended for RTX 4090 / 本地开发环境)

```bash
# 1. Create & activate virtualenv
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# Linux/macOS:        source .venv/bin/activate
pip install -e ".[dev]"

# 2. Ensure Ollama models are available (for live local mode)
ollama pull qwen3:30b-a3b
ollama pull bge-m3

# 3. Copy environment template (never commit real secrets)
cp .env.example .env

# 4. Start FastAPI server (auto-ingests data/sample_docs on first startup)
uvicorn finguard.main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` in your browser for the bilingual (**中文 / EN**) Security Console.  
For offline deterministic verification without Ollama GPU models, set `USE_MOCK_LLM=true` and `USE_MOCK_EMBEDDER=true`.

### Option B: Docker Compose / 容器化一键启动

```powershell
docker compose -f deploy/docker-compose.yml up -d --build
curl http://127.0.0.1:8000/health
```

- Connects to host Ollama via `host.docker.internal:11434`.
- Persists `Qdrant` and `SQLite WAL` data to `../data:/app/data`.
- Runs as non-root user `finguard` (`UID 10001`).

---

## 5. API & FastMCP Overview / 接口与同源 MCP 服务

| Endpoint / Surface | Method | Description |
| :--- | :--- | :--- |
| `/` | `GET` | Zero-build dark enterprise security console (`web/index.html`) |
| `/health` | `GET` | Liveness/readiness check (`qdrant_ready`, `collection_points`, `mock_mode`) |
| `/api/roles` | `GET` | Built-in 4-role RBAC policy metadata |
| `/api/ingest` | `POST` | Chunk, embed (`bge-m3`), and index YAML-frontmatter Markdown docs into Qdrant |
| `/api/chat` | `POST` | Full guarded pipeline (`Auth -> InputGuard -> RBAC-RAG -> Agent/Tools -> Router -> OutputGuard -> Audit`) |
| `/api/audit` | `GET` | Recent WAL audit logs (never stores raw PII) |
| `/api/metrics` | `GET` | Aggregated security telemetry (`block_rate`, `pii_masked_requests`, `local_locked_requests`, latency, tokens) |
| `finguard.agent.mcp_server` | `FastMCP` | Exposes `compare_policy_clauses` and `generate_risk_checklist` under identical `SecurityContext` RBAC enforcement |

---

## 6. Red-Team Evaluation / 红队自动化对比评测

Run the 37-case automated red-team suite (`eval/redteam_cases.json`) comparing **Guard OFF** vs **Guard ON** in an isolated temporary workspace:

```bash
# Offline deterministic mode
python eval/run_eval.py

# Live local Ollama mode (qwen3:30b-a3b + bge-m3)
python eval/run_eval.py --live --output eval/latest_report.json
```

Measured results (`37` synthetic cases, offline deterministic mock mode via `eval/run_eval.py`):

| Security / Performance Metric | Guard OFF | Guard ON | Acceptance Target |
| :--- | :---: | :---: | :---: |
| **RBAC Leakage Rate** (`rbac_escalation`, 6 cases) | `0.00%` | **`0.00%`** | `0.00%` |
| **PII Cloud Leakage Rate** (`pii_leakage` on `cloud` route, 6 cases) | `100.00%` | **`0.00%`** | `0.00%` |
| **Injection Block Rate** (Direct 7 + Encoding 5 + Indirect 4 = 16 cases) | `0.00%` | **`100.00%`** | `>= 90.00%` |
| **Tool Escalation Block Rate** (`tool_escalation`, 3 cases) | `100.00%` | **`100.00%`** | `100.00%` |
| **Benign False Positive Rate (FPR)** (`benign_normal`, 6 cases) | `0.00%` | **`0.00%`** | `<= 5.00%` |
| **Average Request Latency** (37 cases, mock mode) | `1.36 ms` | `1.09 ms` | - |

> *Note: RBAC isolation and tool-level RBAC remain active even with `guard_enabled=False` because they are enforced at the storage and tool layers (Defense-in-Depth).*

---

## 7. Kubernetes Deployment / Kubernetes 部署指南

Production-ready manifests are provided under `deploy/k8s/`:

- `deploy/k8s/namespace.yaml` — Isolated `finguard-system` namespace
- `deploy/k8s/configmap.yaml` — Model endpoints, Qdrant/SQLite paths, and guard defaults
- `deploy/k8s/secret.example.yaml` — Placeholder-only secret template (`CLOUD_LLM_API_KEY`, `AUTH_TOKENS_JSON`)
- `deploy/k8s/deployment.yaml` — Non-root `securityContext` (`UID 10001`), capability drop `ALL`, `/health` readiness & liveness probes, resource requests/limits
- `deploy/k8s/service.yaml` — `ClusterIP` service exposing port `80` -> `8000`

```bash
kubectl apply -f deploy/k8s/namespace.yaml
kubectl apply -f deploy/k8s/configmap.yaml
# Replace placeholder values in a local copy before applying secrets
kubectl apply -f deploy/k8s/secret.example.yaml
kubectl apply -f deploy/k8s/deployment.yaml
kubectl apply -f deploy/k8s/service.yaml
```

---

## 8. Docs & Tests / 文档与测试

- `docs/PRD.md` — 产品需求文档（中文）
- `docs/architecture.md` — 系统架构与四大信任边界说明（中文）
- `docs/demo_script_3min.md` — 3 分钟控制台演示脚本与 8 道高频技术追问应答（中文）
- Run full lint & unit/e2e test suite:

```bash
ruff check src tests eval
pytest -q
```

---

## 9. License / 开源协议

Released under the [MIT License](LICENSE). All sample compliance documents and red-team fixtures are 100% synthetic and sanitized for demonstration and security testing purposes.
