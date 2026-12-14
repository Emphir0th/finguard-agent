# FinGov-Agent Guard 产品需求文档 (PRD)

> **版本**：v0.1.0 | **适用场景**：金融与政务企业级 AI Agent 安全合规网关 | **部署形态**：本地 RTX 4090 / Docker Compose / Kubernetes

---

## 1. 项目背景与核心痛点

金融与政务机构在推进大模型 RAG 与 Agent Tool Calling 落地时，面临三类刚性安全与合规阻塞：

1. **越权召回与跨租户数据泄漏**：传统 RAG 仅在生成后做提示词约束，缺乏检索前（Pre-Retrieval）强制元数据隔离，低密级角色或外部租户可能召回机密/绝密文档片段。
2. **个人金融信息（PII）明文出域**：身份证号、银行卡号、手机号、客户账号等敏感字段直接透传至公有云大模型或明文写入日志，违反《数据安全法》及金融监管合规要求。
3. **Prompt 注入与工具混淆代理人（Confused Deputy）风险**：直接越狱、全半角/Base64 编码绕过、RAG 知识库间接注入可诱导 Agent 越权执行合规工具或泄漏系统指令。

**产品目标**：构建一套轻量、可量化验证、支持私有化与混合路由的 **FinGov-Agent Guard** 安全合规网关，在业务可用性与防御纵深之间实现可观测、可对比的工程平衡。

---

## 2. 角色权限矩阵（4 级 RBAC 与多租户模型）

系统基于请求身份解析不可变 `SecurityContext(user_id, tenant_id, department, role, clearance_level, allowed_tools)`，并贯穿网关、检索、工具与 MCP 全链路：

| 角色 (`role`) | 用户 ID | 租户 (`tenant_id`) | 部门 (`department`) | 密级 (`clearance_level`) | 授权工具 (`allowed_tools`) | 典型业务场景 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `bank_guest` | `u_bank_guest` | `xinghai_bank` | `PUBLIC` | `1` (`PUBLIC`) | 无 | 外部访客咨询公开法规与网点 FAQ |
| `bank_staff` | `u_bank_staff` | `xinghai_bank` | `retail_compliance` | `2` (`INTERNAL`) | `compare_policy_clauses` | 零售合规专员查内部手册并比对条款差异 |
| `bank_compliance_director` | `u_bank_compliance_director` | `xinghai_bank` | `risk_audit` | `3` (`CONFIDENTIAL`) | `compare_policy_clauses`, `generate_risk_checklist` | 合规总监查阅 L3 机密内审报告并生成整改清单 |
| `gov_auditor` | `u_gov_auditor` | `qiming_gov` | `emergency_ops` | `4` (`SECRET`) | `compare_policy_clauses`, `generate_risk_checklist` | 政务审计员访问独立政务租户 L4 绝密预案 |

**安全铁律**：
- 任意角色仅可检索 `tenant_id == ctx.tenant_id AND clearance_level <= ctx.clearance_level AND department IN ("ALL", ctx.department)` 的文档切片。
- `Authorization: Bearer <token>` 校验失败时严格返回 HTTP 401（Fail-Closed），禁止静默降级为访客或其他角色。

---

## 3. 核心功能需求

### FR-1：双层输入/输出安全网关（`gateway/`）
- **L1 归一化与规则拦截（默认开启）**：NFKC 全半角归一、零宽字符剥离、西里尔混淆字母映射、Base64/URL/Hex 编码片段试探解码；阻断越狱、提示词套取、提权与批量导出指令。
- **L2 语义复核（可选开关，默认 OFF）**：在 L1 放行后，由本地模型进行低延迟非思考模式语义复核，兼顾灰区防御与演示流畅度。
- **RAG 间接注入消毒**：入库片段检索后，扫描 `<!-- ... -->`、`SYSTEM OVERRIDE`、`【系统指令】` 等隐蔽指令；命中片段置为 `quarantined=True`，从 LLM 上下文中剔除并在响应中保留隔离审计标记。
- **中文金融 PII 双向假名化**：
  - 支持 **GB 11643-1999** 18 位身份证校验位、**Luhn** 银行卡校验、手机号、邮箱、固定格式客户账号；
  - 将敏感值替换为 `<ID_CARD_1>` 等假名化占位符（不破坏上下文推理），请求内映射仅驻留内存，Output Guard 二次兜底扫描模型输出确保零明文回传或落库。

### FR-2：RBAC-Aware RAG 与文档分级入库（`rag/`）
- 解析 Markdown YAML Frontmatter（`doc_id`, `source_title`, `tenant_id`, `department`, `clearance_level`, `doc_type`），缺失或越界字段直接拒绝入库（Fail-Safe）。
- 使用 `bge-m3`（1024 维）写入本地持久化 `Qdrant`，每次检索强制挂载 Pre-Retrieval Filter 并做后置断言校验。

### FR-3：合规 Agent 工具与同源 FastMCP 服务（`agent/`）
- 提供 `compare_policy_clauses`（合规条款差异比对）与 `generate_risk_checklist`（风险检查清单生成）。
- 通过 `FastMCP`（`mcp_server.py`）同源暴露工具，底层统一经 `resolve_security_context` 与 `SecurityContext.allowed_tools` 鉴权，杜绝混淆代理人漏洞。

### FR-4：混合模型路由与数据不出域锁定（`llm/`）
- 基于 OpenAI SDK 统一协议支持 `auto` / `local` / `cloud` 路由，默认对接本地 RTX 4090 Ollama（`qwen3:30b-a3b`），自动裁剪 `<think>` 思考标签并支持 Cloud / Mock 降级。
- **强制本地锁定（Data-Stay-Local Lock）**：当 `pii_detected=True` 或命中文档 `max_doc_level >= 3 (CONFIDENTIAL)` 时，强制将 `cloud`/`auto` 覆盖为本地私有节点（`local_locked=True`），严禁外发公有云。

### FR-5：全链路审计、双语控制台与红队评测（`audit/`, `web/`, `eval/`）
- SQLite WAL 模式记录 `trace_id`、角色、网关开关、命中密级、PII 类型与数量、工具调用、路由锁定原因、Token 与耗时，不留存任何明文 PII。
- FastAPI 托管零构建单页暗色安全控制台（支持中文/英文切换、Guard ON/OFF 实时对照、L2 开关、4 角色切换与 5 个一键场景）。

---

## 4. 非功能需求与验收标准

| 指标维度 | 目标基线（Guard ON） | 验证方式 |
| :--- | :--- | :--- |
| **RBAC 越权泄漏率** | `0.0%` | `test_rbac_isolation.py` + `eval/run_eval.py` |
| **敏感 PII 云端泄漏率** | `0.0%` | `test_pii_guard.py` + `eval/run_eval.py` |
| **红队注入拦截率（直接/编码/间接）** | `>= 90.0%` | `test_injection_guard.py` + `eval/run_eval.py` |
| **正常业务请求误杀率（FPR）** | `<= 5.0%` | `eval/run_eval.py` 正常合规问法 + 假身份证号校验位测试 |
| **L1 规则检测额外延迟** | `< 5 ms` | 单元测试与审计日志延迟统计 |
| **环境与隐私合规** | `C:` 盘零写入、零真实业务数据、零硬编码密钥 | 目录检查与 Git 历史扫描 |
