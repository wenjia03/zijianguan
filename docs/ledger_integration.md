# 资产台账接入指南

台账是"未知资产"的判定基准：**不在台账的活跃 IP = 未知资产**。台账漏登、写错、状态没更新，都会直接变成误报或漏报。所以台账接入的重点不在"连上"，而在**合并、清洗、状态和回写**。

## 1. 规范字段（`ledger` kind）

| 字段 | 必需 | 说明 |
|---|---|---|
| `ip` | ✓ | 一行一个 IP；原表一格多个 IP 用 `explode` 拆开 |
| `mac` | 建议 | 统一为 `aa:bb:cc:dd:ee:ff`（`norm_mac` 自动处理 `00-1A-…`、`001a.2b3c.4d5e` 等写法）；换机/替换判定依赖它 |
| `unit` | ✓ | 必须与单位-网段映射表的单位名一致（不一致用 `map` 映射，如 `C单位 → 单位C`） |
| `asset_type` | 建议 | 取 7+1 分类：用户终端/运维终端/服务器/应用系统/安全保密产品/互联边界/网络设备（`map` 映射，如 `PC → 用户终端`） |
| `status` | **强烈建议** | 在用 / 报废 / 下线 / 注销 / 待登记。没有状态就分不出"已报废却仍在线" |
| `registered_at` / `updated_at` | 建议 | 登记时间、最后更新时间（判断台账是否陈旧） |
| `asset_id`、`name`、`os`、`source` | 可选 | `source` 在多台账合并时标明来源，便于追溯 |

## 2. 三种常见形态的接入方式

所有形态都是 **连接器 + 原语解析链 → `ledger` 视图**，多个视图会自动合并，不需要写代码。

### A. CMDB / 资产管理系统的数据库（首选）

```yaml
connectors:
  cmdb_db: {type: sql, url: "mysql+pymysql://readonly:***@cmdb-host/cmdb"}   # 只读账号
views:
  ledger:
  - source: cmdb
    steps:
    - op: parse
      args: {source: cmdb, format: sql, options: {query: "SELECT asset_id, ip, mac, name, dept AS unit, category AS asset_type,
              os, reg_date AS registered_at, status, updated_at, 'CMDB' AS source FROM t_asset"}}
      as: raw
    - {op: derive, args: {input: $raw, column: mac_n, fn: norm_mac, args: {col: mac}}, as: m}
    - {op: rename, args: {input: $m, mapping: {..., mac_n: mac, ...}}, as: r}
    - {op: cast, args: {input: $r, columns: {registered_at: datetime, updated_at: datetime}}, as: out}
```
字段改名、过滤都尽量写在 SQL 里（下推到数据库）。

### B. 各单位自管的 Excel（最常见、最脏）

真实例子见 `data/raw/单位C_资产登记表.xlsx`：第一行是标题、MAC 大写横线、一格两个 IP、单位写成"C单位"、类型写成"PC"、日期是 Excel 日期。解析链：

```
parse(xlsx, sheet=资产登记, header_row=1)   # 跳过标题行
→ explode(IP地址)                            # 一格多 IP 拆成多行
→ derive norm_mac(MAC地址)                    # 统一 MAC 写法
→ derive map(所属单位, {C单位: 单位C})         # 单位名对齐网段表
→ derive map(设备类型, {PC: 用户终端, 运维机: 运维终端})
→ derive const(source = 单位C自管Excel)
→ rename → cast
```
Excel 放到共享目录（`file` 连接器）即可；更新时直接覆盖文件，视图下次加载自动生效。也可以在 GUI「数据源 & Tools」里登记后，让 Agent 用 `sniff_source` 看表头、自己组装这条链。

### C. 资产系统只提供 Web API

`http` 连接器 + `parse(json, records_path=data.items)` → 同样的清洗链。分页接口需要在连接器配置里给出参数（或先由对方导出到文件/数据库）。

## 3. 接入后先体检

运行配方 `ledger_quality`（或访问 `/api/ledger/quality`），检查：

- 台账概况、各来源/状态的条数
- **IP 重复登记**（同一 IP 在多份台账里，或对应多个 MAC）
- **MAC 缺失或格式非法**
- **状态缺失**
- **登记单位与 IP 所属网段不一致**（台账写的单位和网段表对不上，通常是 IP 变更后台账没更新）

体检问题清单交给台账管理员修正后再上线，否则未知资产列表会被大量误报淹没。

## 4. 台账状态与判定

| 情况 | 系统判定 | 风险权重 |
|---|---|---|
| 活跃 IP 不在任何台账 | 新增未知资产 / 存量未登记（按首见时间，见 `novelty_definition.md`） | 15 / 10 |
| 在台账，但状态为报废/下线/注销，仍在产生流量 | **台账已注销仍活跃**：报废流程没执行到位，或被他人冒用 | 30 |
| 在台账，但 MAC 与台账不一致（已按规范化后的 MAC 比对，写法差异不会误报） | 存量-疑似替换 | 20 |

## 5. 回写闭环（本系统对台账只读）

- 人工研判选择"纳入台账"并确认 → `/api/ledger/pending.csv` 导出**待登记清单**：IP、最近观测到的 MAC、建议类型/OS、归属单位与网段、首见时间、研判人、备注。
- 由台账管理员导入 CMDB；下次同步后，该资产自动不再出现在未知列表。
- 不直接写 CMDB 的原因：避免分析系统成为台账的第二个写入口，造成口径混乱和越权。

## 6. 同步频率与历史

- 台账视图每次分析时按需加载；建议台账源**每天至少同步一次**（与 `policy.yaml` 中 `ledger_sync_days` 一致）。
- 如条件允许，保留**台账每日快照或变更日志**：才能回答"某时刻这个 IP 是否已登记"，避免台账补登后历史判定口径变化。
