# FinGov-Agent Guard 系统架构与安全边界说明

## 1. 总体分层架构

系统采用 **网关先行、身份锚定、检索前隔离、路由兜底、全链路审计** 五层纵深防御设计，所有代码、向量索引与审计数据库均落盘本地大容量存储（或容器挂载卷），零外部 CDN 与零重型基础设施依赖。

```mermaid
flowchart TB
    UI["零构建双语安全控制台 (web/index.html)<br/>角色切换 | Guard ON/OFF 对照 | L2 开关 | 实时审计"]

    subgraph GW["FastAPI 安全合规网关 (gateway/ & auth/)"]
        API["REST API 入口 (main.py)<br/>/api/chat /api/ingest /api/audit /api/metrics /health"]
        AUTH["Auth & RBAC (auth/rbac.py)<br/>解析 Bearer / Demo Role -> 不可变 SecurityContext"]
        IN_G["Input Guard (gateway/pipeline.py)<br/>L1 归一化+编码解码+规则 (<5ms)<br/>可选 L2 语义复核 | 中文 PII 校验与假名化"]
        OUT_G["Output Guard (gateway/pipeline.py)<br/>输出二次 PII 兜底脱敏 | 动作优先级收敛"]
    end

    subgraph CORE["合规业务核心层 (rag/ & agent/)"]
        RAG["RBAC-Aware RAG (rag/store.py)<br/>bge-m3 向量化 -> Pre-Retrieval 硬过滤<br/>-> 检索片段间接注入消毒 (quarantine)"]
        AGENT["Compliance Agent (agent/orchestrator.py)<br/>透传 SecurityContext 校验 allowed_tools<br/>compare_policy_clauses / generate_risk_checklist"]
        MCP["FastMCP Server (agent/mcp_server.py)<br/>同源 SecurityContext 鉴权暴露合规工具"]
    end

    subgraph INFRA["混合模型路由与本地持久化"]
        ROUTER["HybridLLMRouter (llm/router.py)<br/>Ollama qwen3:30b-a3b / Cloud / Mock<br/>Data-Stay-Local Lock (PII 或 L3/L4 强制本地)"]
        QDRANT[("Qdrant 本地持久化向量库<br/>data/qdrant/")]
        SQLITE[("SQLite WAL 审计与指标库<br/>data/audit.db")]
    end

    UI --> API
    API --> AUTH --> IN_G
    IN_G -- "BLOCK (L1/L2 命中)" --> SQLITE
    IN_G -- "ALLOW / MASKED" --> RAG
    RAG -- "Pre-Retrieval Filter" --> QDRANT
    RAG --> AGENT
    AGENT -. "同源工具定义" .- MCP
    AGENT --> ROUTER
    ROUTER --> OUT_G --> UI
    OUT_G --> SQLITE
```

---

## 2. 四大核心安全边界（Trust Boundaries）

| 边界编号 | 防御位置 | 核心机制 | 解决的风险类型 |
| :--- | :--- | :--- | :--- |
| **TB-1** | `auth/rbac.py` | 入口请求解析为 `frozen=True` 的 `SecurityContext`；无效 Bearer Token 直接 401 拒绝，不回退访客 | 身份伪造、默认高权限回退 |
| **TB-2** | `gateway/injection.py` & `pii.py` | 输入 NFKC/零宽/Base64/URL 解码 + L1/L2 拦截；GB 11643-1999 & Luhn 校验后假名化替换 | 直接越狱、编码绕过、PII 外泄、高误报 |
| **TB-3** | `rag/store.py` & `injection.py` | Qdrant 检索前强制挂载 `tenant_id + clearance_level + department` Filter + 后置断言 + 间接注入隔离 | 跨租户越权召回、知识库投毒（Indirect Injection） |
| **TB-4** | `agent/tools.py` & `llm/router.py` | 工具执行前硬校验 `allowed_tools`；PII 或 L3/L4 命中时触发 `local_locked=True`，物理屏蔽 Cloud Client | 混淆代理人（Confused Deputy）、敏感数据出域 |

---

## 3. 关键工程权衡（Architecture Decision Records）

1. **向量数据库选型：`qdrant-client` 本地文件模式 vs Chroma**
   - 在 Windows + Python 3.13 环境下，`qdrant-client` 为纯 Python 协议栈，零 C++ 编译依赖；原生支持强类型 Payload 范围过滤（`clearance_level <= N`），且只需配置 `QDRANT_URL` 即可平滑升级为独立 K8s Qdrant 集群。
2. **PII 脱敏策略：可逆假名化占位符 vs 不可逆星号打码**
   - 使用 `<ID_CARD_1>`、`<BANK_CARD_1>` 等语义占位符，使合规问答与条款比对在不暴露明文的前提下保持指代关系；并且 Output Guard 在 `guard_enabled=True` 时对模型输出再次执行扫描，确保任何幻觉或上下文残留明文 PII 均不会返还客户端或写入审计表。
3. **L1 + 可选 L2 注入检测分层**
   - L1 归一化与规则引擎耗时 `< 5 ms`，作为默认硬防线；L2 语义分类器通过配置/前端开关按需启用，并采用非思考指令（`/no_think` / `think: false`）控制本地推理延迟。
4. **Qwen3 `<think>` 标签裁剪与稳健回退**
   - 路由层统一剥离 `<think>...</think>` 推理块及未闭合前缀，设置充裕 `max_tokens` 并保留空输出自动兜底重试，保证网关 JSON/文本输出洁净稳定。
5. **零构建前端控制台**
   - 单页 `web/index.html` 内联 CSS/JS，无 Node.js 与外网 CDN 依赖，在离线内网或私有化演示环境中开箱即用。
