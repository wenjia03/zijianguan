# 自监管 · 未知资产行为刻画 Harness MVP

依据《1124-自监管未知资源识别.xlsx》的 **一、资产属性判定（1.1–1.4）** 与 **二、通联关系刻画（2.1–2.7）** 实现。

```bash
./run.sh            # 首次自动建 venv、装依赖、生成合成数据
open http://127.0.0.1:8765
```

## 架构

```
原始数据（异构格式）        csv / jsonl / 嵌套json / xml / sqlite / syslog文本 / kv
   │  解析原语  sniff_source → parse(format) → flatten → rename → cast
   │  register_view：把解析链注册成规范 kind（session/fingerprint/dhcp/dns/arp/ledger…）
   ▼
检索/统计原语  load · filter · derive · group_agg · top_n · join · anti_join · concat · stats
               interval_stats(周期/CV) · time_profile(7×24) 
图原语         build_graph · graph_metrics · graph_community(剔除枢纽后的最大团) · graph_ego
   │  配方 recipe = 原语组合（内置 1.1–2.7 + 未知资产发现；Agent 可 save_recipe 沉淀新配方）
   ▼
LLM（System 2）规划、组合原语、汇总证据  ←→  Jev（System 1）离散定性判定，返回校准概率
   ▼
submit_profile → 后端校验（证据编号存在 / 每条结论有证据 / metrics 数值与证据一致 / 2.1–2.7 齐全）
               → RBA 风险评分（后端计算，不交给 LLM）
```

- **不为日志源写适配**：DHCP（XML）与 DNS（syslog）两个源刻意没有预置视图，Agent 用 `sniff_source → parse → rename → cast → register_view` 自己组装（GUI「数据源 & Tools」页会标为"Agent 自组装"，可一键重置再演示）。
- **每次原语调用 = 一条证据 [Dn]**，画像里的结论和数值都必须引用证据编号，点击可下钻查看算子原始输出。
- **Jev 后端**（`zjg/jev.py`）：`heuristic` 离线启发式（基线）/ `systemone` 标准接口（本地开源决策模型或 TypeSafe）/ `llm` LLM-as-Jev。
- **规划模型**（`config/llm.yaml` 或 GUI 设置）：`offline` 离线脚本 Agent / `deepseek` / `anthropic`（Claude，默认 `claude-opus-5-5`）/ `openai`（其他 OpenAI 兼容接口）。API Key 只存内存或读环境变量。

## 部署要点（内网）

**规划模型：DeepSeek V3/V4**（设置 → DeepSeek）
- vLLM 部署时需开启工具调用解析，如 `vllm serve <DeepSeek 权重> --enable-auto-tool-choice --tool-call-parser <与版本对应的 deepseek parser>`；SGLang 同理。
- 默认使用**混合模式**：确定性配方先跑完并生成草稿，LLM 只做复核与补充取证（实测 DeepSeek-v4.1-flash 约 13 步、累计输入约 24 万 token / 次；治理器会在复核完成后约束继续探索），对长链工具调用的稳定性要求低。想让模型自由组合原语时切到"自主"模式。
- 若开启思考模式后工具调用报 `reasoning_content` 相关错误，勾选"回传 reasoning_content"。

**Jev：本地开源决策模型**（设置 → System One 接口）
- 客户端走标准 `POST {base_url}/v1/systemone`（`state` + `questions{type: choice|noul|score, instructions, criteria}`），Ollama / llama.cpp server / Laya 等实现了同一契约，填 base_url 与模型名即可；TypeSafe 云端同样适用。
- 后端不可用时自动回退启发式，并在证据中注明。"保存并测试 Jev"可一键验证连通性与延迟。

**数据源：连接器 + 格式原语**（数据源 & Tools → 接入新数据源）
- 连接器只管"在哪、怎么连"：`file`（目录/NAS）、`sql`（SQLAlchemy URL：MySQL/PostgreSQL/ClickHouse/达梦等需装对应驱动）、`elasticsearch`、`http`、`kafka`（需 `pip install kafka-python`）。
- 格式交给 `parse`：csv / jsonl / json / xml / sql / es / regex / kv。sql 与 es 可以把过滤条件下推到引擎。
- 流程：测试连接 → 浏览对象 → 登记为数据源 → Agent（或人工）用 `sniff_source → parse → rename → cast → register_view` 组装成规范视图。

**人工研判**：画像页底部提交研判（修正类型/层级/OS/新旧、处置结论、备注），记录持久化在 `data/app.db`；`/api/labels.jsonl` 导出"特征 + 模型结论 + 人工结论"，用于本地 Jev 微调和阈值标定。

**设计文档**：[`docs/design.md`](docs/design.md) / `docs/未知资产行为刻画算法设计文档.docx`（由 `docs/build_design_doc.py` 从代码与配置生成，系统修改后重跑即可同步）

**规范与定义**：[`docs/data_sources.md`](docs/data_sources.md)（数据源需求与接入）· [`docs/ledger_integration.md`](docs/ledger_integration.md)（资产台账接入）· [`docs/unit_map_spec.md`](docs/unit_map_spec.md)（单位-网段映射表）· [`docs/novelty_definition.md`](docs/novelty_definition.md)（新增/存量/替换/复活）· `config/policy.yaml`（阈值与风险权重）

## Agent 进度治理（代替固定步数上限）

参考 Claude Code 等 Harness：不按轮数硬截断，而是判断 Agent 在**推进 / 发散 / 循环**，逐级干预，且**总能产出结果**（`zjg/governor.py`，参数在 `config/policy.yaml → agent`）。

| 层次 | 判断 | 干预 |
|---|---|---|
| 循环 | 同一调用（忽略结果命名）重复 ≥3 次；A/B 振荡；同一工具连续报错 ≥3 次 | system-reminder 指出重复，要求换方法 |
| 不收敛 | 任务清单（1.1–2.7 + Jev）完成后又探索 >6 步；或清单未完成却连续 8 步无新覆盖 | 提醒 → 收窄工具集 → 强制收尾（只开放 profile_update / submit_profile） |
| 预算 | 累计 token / 时长兜底（安全阀 150 步仅防极端情况） | 强制收尾 |
| 上下文 | 单次请求上下文超过阈值 | 较早的工具结果压缩为"证据编号 + 关键数值"摘要（Claude 走服务端 context_management） |
| LLM 故障 | 5xx/429/超时 → 退避重试；模型生成的工具调用不合法 → 附提醒重新生成；流式接收避免网关空闲超时 | 仍失败 → 用已收集证据 + 规则草稿兜底，并在画像上标注原因 |
| 输出 | 长画像易写坏 JSON | `profile_update` 分步写入，再 `submit_profile` 提交 |

后端校验同时约束：属性必须取规范枚举值；与 Jev 高置信（≥80%）结论不一致须填写 `override_reason` 并引用证据。风险评分中可确定性计算的因子（网段、Jev 威胁判定）不依赖 LLM 措辞。

## 测试

```bash
.venv/bin/python tests/test_connectors_jev.py     # ES/HTTP/SQL 连接器 + System One Jev（Mock 服务端）
.venv/bin/python tests/test_agent_hybrid.py       # 混合模式：配方 → 草稿 → LLM 补充取证 → 提交
.venv/bin/python tests/test_agent_autonomous.py   # 自主模式：自组装视图、save_recipe、校验器打回编造数值
.venv/bin/python tests/test_governor.py           # 治理器：死循环 / 发散不收敛 / 只说不做 → 逐级干预并产出画像
.venv/bin/python tests/test_stream_retry.py       # 流式拼装、临时错误重试、模型输出错误重试、服务不可用兜底、分步写画像
```

## 目录

| 路径 | 说明 |
|---|---|
| `zjg/connectors.py` | 连接器：file / sql / elasticsearch / http / kafka |
| `zjg/ops.py` | 原语算子、工作区句柄、证据链、组合执行器 |
| `zjg/store.py` | 任务/证据/研判持久化（SQLite）与标注导出 |
| `zjg/recipes.py` · `recipes/builtin.yaml` | 配方（原语组合），`recipes/custom/` 存 Agent 沉淀的新配方 |
| `zjg/jev.py` | Jev 决策层与预置问题（7+1 类型、层级、OS、新旧、C2、横向、伪造、P2P、影子中心） |
| `zjg/profile.py` | 画像 schema、后端校验、RBA 评分 |
| `zjg/agent.py` | 自主模式 LLM 循环 / 混合模式 / 离线脚本 Agent |
| `zjg/llm.py` | Claude / OpenAI 兼容 Provider |
| `zjg/datagen.py` | 合成数据（按 `config/topology.yaml`：国家局 + 3 个下属单位，28 天，埋入 10 个场景；`_ground_truth.json` 仅供评估页） |
| `config/catalog.base.yaml` | 数据源与预置视图；运行时副本 `config/catalog.yaml` 会记录 Agent 新注册的视图 |
| `web/` | 单页 GUI（ECharts 已本地化，内网可用） |

## 已知限制

- 合成数据规模小（28 天约 4 万会话），检索层直接用 pandas；接入真实数据时，`load/filter/group_agg` 应下推到 ClickHouse / ES / Doris 等引擎，原语接口保持不变。
- 视图目前是"全量读入再过滤"；真实规模下应把 `load` 的 where 条件下推到 sql/es 连接器（接口已预留：parse 的 sql/es 查询可直接写过滤）。
- 7+1 分类里"+1"按"其他/未知"处理，"7"取 用户终端/运维终端/服务器/应用系统/安全保密产品/互联边界/网络设备，需要确认。
- 离线启发式的阈值是演示用值，需要用真实数据标定。
