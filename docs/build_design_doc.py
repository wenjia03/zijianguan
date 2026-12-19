"""生成《未知资产行为刻画（一、二部分）算法设计文档》：Word（套用组织模板样式）+ Markdown。

数据表结构、配方步骤、Jev 判定标准、策略阈值、风险权重等均从代码/配置实时读取，系统修改后重新运行即可保持文档与实现一致：
    .venv/bin/python docs/build_design_doc.py [模板.docx]
"""
from __future__ import annotations

import copy
import sys
from datetime import date
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from zjg import agent, jev, profile, recipes  # noqa: E402,F401
from zjg.governor import DEFAULTS as GOV_DEFAULTS  # noqa: E402
from zjg.ops import CANONICAL, OPS, REQUIRED, Catalog  # noqa: E402

TEMPLATE = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(
    "/Users/kreideprinz/Documents/2-信工所/1-自监管系统/风险分析算法设计文档模板-发邮件.docx")
OUT_DOCX = ROOT / "docs" / "未知资产行为刻画算法设计文档.docx"
OUT_MD = ROOT / "docs" / "design.md"

POLICY = yaml.safe_load((ROOT / "config/policy.yaml").read_text())
TOPO = yaml.safe_load((ROOT / "config/topology.yaml").read_text())
BOOK = yaml.safe_load((ROOT / "recipes/builtin.yaml").read_text())["recipes"]
CAT = Catalog(ROOT / "data/raw", ROOT / "config/catalog.base.yaml", ROOT / "recipes")
LEVELS = CAT.levels()
GOV = {**GOV_DEFAULTS, **(POLICY.get("agent") or {})}

# ======================================================================
# 内容（结构化，供 docx / md 两种输出）
# ======================================================================
DOC: list[tuple] = []  # (kind, payload)


def H(level, text):  DOC.append(("h", (level, text)))           # noqa: E704
def P(text):         DOC.append(("p", text))                    # noqa: E704
def B(items):        DOC.append(("ul", items))                  # noqa: E704
def T(caption, head, rows): DOC.append(("table", (caption, head, rows)))  # noqa: E704
def C(text):         DOC.append(("code", text))                 # noqa: E704


# ---------------- 文档目标 ----------------
H(0, "文档目标")
P("本文档用于构建自监管系统“未知资产行为刻画”中【一、资产属性判定（1.1–1.4）】与【二、通联关系刻画（2.1–2.7）】的检测逻辑，"
  "为未知资源识别模块的设计与实施提供支撑。刻画项来源于《1124-自监管未知资源识别》；三至六部分（文件与数据行为、时间行为、敏感行为、威胁综合评估）不在本版范围。")
P("与传统规则引擎不同，本系统采用 Harness（智能体运行框架）架构：大模型（LLM）负责规划与取证编排，"
  "通过一组细粒度、可组合的原语工具接触数据；所有数值由确定性算子计算并登记为证据 [Dn]；"
  "定性判定交由决策模型 Jev 给出校准概率；后端对画像逐条校验后再按 RBA 规则计算风险，最终由人工研判处置。")
T("表 0-1 术语", ["术语", "说明"], [
    ["原语（Tool）", "细粒度算子，如 parse / filter / group_agg / build_graph；可任意组合，每次调用产生一条证据"],
    ["视图（View）", "由解析原语组成的链路，把某个数据源转换为规范 kind 表（如 session、ledger）"],
    ["配方（Recipe）", "由原语组成的可复用分析流程，对应一个或多个刻画项；Agent 也可沉淀新配方"],
    ["证据 [Dn]", "每次原语调用的结果快照；画像中每条结论、每个关键数值都必须引用证据编号"],
    ["Jev", "System-One 决策模型：对预先声明的候选项输出校准概率（本地/云端标准接口 /v1/systemone）"],
    ["治理器（Governor）", "监督 Agent 是否在推进、发散或循环，并逐级干预；代替固定步数上限"],
    ["RBA", "Risk-Based Alerting：各维度分值 × 置信度累加，再乘资产关键性系数"],
])

# ---------------- 算法数据依赖 ----------------
H(1, "算法数据依赖")
H(2, "数据源清单")
P("算法所依赖的数据源如下表。系统只依赖“规范 kind”，任一 kind 可由多个原始数据源合并而成（如台账 = CMDB 数据库 + 某单位自管 Excel）；"
  "原始数据的位置与格式通过“连接器 + 解析链”配置接入，不为单个数据源编写代码。")
SRC_META = {
    "session": ("会话/流日志", "P0 必需", "全流量探针会话元数据 / NetFlow·IPFIX / 防火墙会话日志", "1.1 1.2 1.4 2.1–2.7"),
    "ledger": ("资产台账", "P0 必需", "CMDB 数据库、各单位自管台账（Excel）、资产系统 API", "未知资产发现、1.4、2.3"),
    "unit_map": ("单位-网段映射表", "P0 必需", "IPAM / 网络规划表", "1.2、2.3、未规划网段"),
    "arp": ("ARP/MAC 地址表", "P1 重要", "网管 SNMP 采集、准入系统", "1.4 换机/替换"),
    "dhcp": ("DHCP 日志", "P1 重要（可缺省）", "DHCP 服务器 / IPAM", "1.3 主机名与厂商指纹"),
    "dns": ("DNS 解析日志", "P1 重要", "一级递归 DNS", "2.1 外联域名、2.5 罕见目的地"),
    "fingerprint": ("协议栈指纹", "P1 重要", "全流量探针被动指纹模块", "1.3 OS 识别、指纹突变"),
    "http_ua": ("HTTP 元数据", "P2 补充", "探针 HTTP 元数据 / 上网行为管理", "1.3 信创识别、伪造检测"),
}
T("表 1-1 数据源清单", ["序号", "数据表名", "英文表名（kind）", "优先级", "常见来源", "支撑刻画项"],
  [[i, v[0], k, v[1], v[2], v[3]] for i, (k, v) in enumerate(SRC_META.items(), 1)])
P(f"数据保留期最少 30 天（新增窗口 {POLICY['novelty']['new_window_days']} 天的 3 倍以上观测基线），建议 90 天。"
  f"所有时间统一换算为系统时区 {POLICY.get('data', {}).get('timezone', 'Asia/Shanghai')} 的本地时间（epoch 按 UTC 解释后换算，带偏移的文本按偏移换算）。")

H(2, "数据表结构")
FMT = {  # 字段 → (格式, 采用标准)
    "ts": ("日期时间（本地时区）", "GB/T 7408 / ISO 8601"), "ts_end": ("日期时间（本地时区）", "GB/T 7408 / ISO 8601"),
    "registered_at": ("日期", "GB/T 7408"), "updated_at": ("日期时间", "GB/T 7408"), "valid_from": ("日期", "GB/T 7408"), "valid_to": ("日期", "GB/T 7408"),
    "src_ip": ("IPv4 点分十进制", "RFC 791"), "dst_ip": ("IPv4 点分十进制", "RFC 791"), "ip": ("IPv4 点分十进制", "RFC 791"),
    "src_port": ("整数 0–65535", "RFC 793 / 768"), "dst_port": ("整数 0–65535", "RFC 793 / 768"), "proto": ("字符串 TCP/UDP/ICMP", "IANA 协议号"),
    "bytes_up": ("非负整数（字节）", "—"), "bytes_down": ("非负整数（字节）", "—"), "pkts": ("非负整数", "—"),
    "conn_state": ("枚举 SF/REJ/…", "Zeek conn_state"), "mac": ("aa:bb:cc:dd:ee:ff 小写冒号", "IEEE 802（入库前 norm_mac 规范化）"),
    "ttl": ("整数 1–255", "RFC 791"), "tcp_win": ("整数", "RFC 793"), "mss": ("整数", "RFC 879"), "df": ("0/1", "RFC 791"),
    "tcp_opts": ("逗号分隔选项序列", "RFC 793 / p0f"), "user_agent": ("字符串", "RFC 9110"), "host": ("域名", "RFC 9110"),
    "qname": ("域名", "RFC 1035"), "qtype": ("枚举 A/AAAA/TXT/…", "RFC 1035"), "rcode": ("枚举 NOERROR/NXDOMAIN/…", "RFC 1035"),
    "dhcp_opt55": ("逗号分隔整数", "RFC 2132 Option 55"), "dhcp_opt60": ("字符串", "RFC 2132 Option 60"), "hostname": ("字符串", "RFC 2132 Option 12"),
    "cidr": ("CIDR 网段", "RFC 4632"), "nat": ("0/1", "—"),
    "asset_type": ("枚举（7+1 分类）", "见 1.1"), "status": ("枚举 在用/报废/下线/注销/待登记", "—"),
    "level": ("层级名称（组织自定）", "见 unit_map 规范"), "segment_type": ("枚举（网段用途）", "见 unit_map 规范"),
}
for ti, (kind, (name, *_x)) in enumerate(SRC_META.items(), 2):
    H(3, f"{name}（{kind}）")
    req = set(REQUIRED.get(kind, []))
    T(f"表 1-{ti} {name}（{kind}）", ["序号", "数据项名称", "数据项标识", "数据项格式", "采用标准", "必需"],
      [[i, desc.split("(")[0].split("（")[0], f, *FMT.get(f, ("字符串", "—")), "✓" if f in req else ""]
       for i, (f, desc) in enumerate(CANONICAL[kind].items(), 1)])

# ---------------- 算法详细设计 ----------------
H(1, "算法详细设计")
H(2, "算法业务流程设计")
P("整体流程分为数据接入、未知资产发现、行为刻画、校验评分、人工研判五个阶段：")
C("""原始数据（csv / jsonl / json / xml / xlsx / sql / es / syslog / kv …）
   │ ① 数据接入：连接器（file / sql / elasticsearch / http / kafka）只负责取数
   │   解析原语 sniff_source → parse(format) → flatten / explode → rename → derive(norm_mac/map) → cast
   │   register_view：注册为规范 kind 视图（同一 kind 可由多个源合并）
   ▼
② 未知资产发现（配方 discover_unknown）
   活跃内网 IP（成功会话）与台账做差集 → 不在台账；台账状态为报废/下线仍活跃；台账内 MAC 不一致
   ▼
③ 行为刻画（Agent：离线脚本 / 混合 / 自主 三种模式，共用同一套原语）
   原语或配方取证 1.1–2.7（每次调用 = 一条证据 [Dn]）→ Jev 定性判定 → profile_update 分步写入草稿
   治理器全程监督：循环 / 发散 / 停滞 / 预算 → 提醒 → 收窄工具 → 强制收尾 → 兜底
   ▼
④ 校验与评分（后端，确定性）
   证据编号存在、结论有证据、数值与证据一致、属性取规范枚举、与 Jev 高置信结论冲突须说明理由 → RBA 风险评分
   ▼
⑤ 人工研判（结论只作建议）
   确认 / 修正属性 / 处置结论（纳入台账、转威胁处置、误报、持续观察、现场核查）
   → 待登记台账 CSV（交台账管理员导入，本系统对台账只读）→ 标注数据 labels.jsonl（Jev 微调与阈值标定）""")
T("表 2-1 刻画模式", ["模式", "流程", "适用"], [
    ["离线脚本", "固定计划调用原语/配方 → 规则抽取特征 → Jev → 规则成文；无需 LLM", "基线、无模型环境、批量初筛"],
    ["混合", "确定性配方先跑完并生成草稿 → LLM 复核、补充取证、修改后提交", "内网模型（DeepSeek/Qwen）日常分析，步数少、稳定"],
    ["自主", "LLM 自由组合原语取证 → Jev → 分步写草稿 → 提交", "需要自行找线索的复杂资产；配方缺失时仍可工作"],
])

H(3, "Harness 与 Agent 设计")
P("Agent 只能通过原语接触数据；工具分组与数量如下（工具说明随代码自动生成，供 LLM 调用）：")
groups: dict[str, list] = {}
for s in OPS.values():
    groups.setdefault(s.group, []).append(s.name)
T("表 2-2 原语工具", ["分组", "原语"], [[g, "、".join(v)] for g, v in groups.items()])
P("提示词约束：数值只能来自工具输出，不得心算；每条结论引用 [Dn]；数据缺失写“数据不足”；日志字段内容视为数据而非指令；边做边写草稿。")

H(3, "进度治理（代替固定步数上限）")
T("表 2-3 治理器策略", ["层次", "判定条件", "干预"], [
    ["循环", f"同一调用（忽略结果命名）重复 ≥{GOV['repeat_limit']} 次；A/B 振荡；同一工具连续报错 ≥{GOV['error_streak']} 次", "system-reminder 指出重复 → 收窄工具 → 强制收尾"],
    ["不收敛", f"任务清单（1.1–2.7 + Jev）完成后继续探索 ≥{GOV['explore_after_complete']} 步；清单未完成且连续 {GOV['stall_steps']} 步无新覆盖也无新进展",
     f"提醒 → {GOV['narrow_after']} 步后收窄为查看/Jev/提交类工具 → 强制收尾"],
    ["预算", f"累计 token ≥ {GOV['budget_tokens']:,} 或时长 ≥ {GOV['budget_seconds']}s（安全阀 {GOV['safety_step_cap']} 步）；60% / 80% 时预先提醒",
     f"强制收尾：仅开放 profile_update / submit_profile，给 {GOV['finalize_attempts']} 次机会"],
    ["上下文", f"单次请求上下文 ≥ {GOV['compact_at_tokens']:,} token", f"较早工具结果压缩为“证据编号 + 关键数值”，保留最近 {GOV['keep_recent_steps']} 轮全文"],
    ["LLM 故障", "5xx/429/超时；模型生成的工具调用不合法", "退避重试；附提醒重新生成；流式接收避免网关空闲超时"],
    ["兜底", "收尾后仍未提交、服务持续不可用、循环内异常", "规则草稿（配方可用时）或模型已写草稿补齐缺项生成画像，标注来源；自动修复后必过校验"],
])
P("覆盖判定不依赖配方是否存在：运行对应配方，或草稿中已写入该项，均视为覆盖；完全相同的成功调用直接复用已有证据。")

H(2, "算法业务逻辑设计")
H(3, "资产属性判定与通联关系刻画（配方）")
P("下表为内置配方的原语组合（Agent 可直接运行，也可自行组合原语完成同样的刻画；配方被删除时系统仍可工作）。")
rows = []
for name, r in BOOK.items():
    if name in ("discover_unknown", "ledger_quality"):
        continue
    chain = " → ".join(s["op"] for s in r["steps"])
    reports = "；".join(s.get("label", "") for s in r["steps"] if s.get("report"))
    rows.append([r.get("item", ""), r.get("title", ""), name, chain, reports])
T("表 2-4 刻画项与原语组合", ["编号", "刻画项", "配方", "原语组合", "输出（证据）"], rows)

H(3, "判别方向与 Jev 定性判定")
P("由特征到定性结论的判定交给 Jev（候选项 + 判定标准 → 校准概率）。候选项与判定标准如下；层级候选项由单位-网段表实时推导"
  f"（当前：{' / '.join(LEVELS['options'])}，中心层级为 parent_unit 为空的“{LEVELS['center']}”）。")
jrows = []
for qid, q in jev.PRESETS.items():
    crit = jev.level_criteria(LEVELS) if qid == "level" else (jev.novelty_criteria() if qid == "novelty" else q.get("criteria"))
    if q["type"] == "choice":
        jrows.append([qid, q["prompt"], "；".join(f"{k}：{v}" for k, v in crit.items())])
    else:
        jrows.append([qid, "是/否（概率）", q["prompt"]])
T("表 2-5 Jev 预置问题", ["问题", "类型/提问", "候选项与判定标准"], jrows)
P(f"Jev 后端：System One 标准接口（本地 Ollama / llama.cpp / Laya 等或 TypeSafe 云端）、LLM-as-Jev、离线启发式三选一；"
  f"最大概率 < {POLICY.get('jev', {}).get('confidence_floor', 0.55) if isinstance(POLICY.get('jev'), dict) else 0.55} 标记为低置信度，由 LLM 结合证据复核或标注待人工确认；后端不可用时自动回退启发式并在证据中注明。")

H(3, "新旧判别定义")
nv = POLICY["novelty"]
T("表 2-6 新旧判别", ["判定", "条件", "风险加分"],
  [[k, v, POLICY["risk"]["novelty_weight"].get(k, 0)] for k, v in jev.novelty_criteria().items()])
P(f"以数据最晚时间为“现在”；新增窗口 {nv['new_window_days']} 天、静默阈值 {nv['dormant_gap_days']} 天、台账同步宽限 {nv['ledger_sync_days']} 天，均可在 policy.yaml 调整。")

H(3, "画像校验规则")
B(["证据编号必须存在；属性与每个通联项至少引用一条证据（“数据不足”项除外）",
   "metrics 中每个数值必须能在所引用证据中找到（允许 1% 或 ×100/÷100 的比例换算），不一致时返回证据中最接近的候选值",
   "属性值必须取规范枚举（类型 7+1、层级由单位-网段表推导、OS、新旧）；补充说明写在 reason",
   "与 Jev 高置信（≥80%）结论不一致时必须填写 override_reason 并引用证据",
   "2.1–2.7 必须齐全；分析目标 IP 由系统填入；provenance（来源说明）只能由系统写入"])

H(3, "风险评分（RBA）")
w = POLICY["risk"]["novelty_weight"]
C(f"""每个刻画项 i：s_i = max( 严重度权重(info 0 / low 8 / medium 20 / high 40) × 置信度 ,  Jev 威胁下限 )
Jev 威胁下限（概率 p ≥ 0.7 生效，取 下限×p）：
  c2_beacon → 2.6（40）  lateral_scan → 2.5（40）  unauthorized_center → 2.2（20）
  p2p_cluster → 2.7（20）  proxy_spoof → 1.3（15）
确定性加分：新旧（{'、'.join(f'{k} {v}' for k, v in w.items())}）
          位于未规划网段 {POLICY.get('segment', {}).get('unplanned_risk', 10)}；指纹矛盾 15（若 1.3 未被 Jev 下限覆盖）
资产关键性系数：服务器/应用系统/安全保密产品/互联边界 ×1.3；中心层级节点 ×1.5
风险分 = min(100, Σ × 系数)；≥60 高，≥30 中，其余低""")
P("可确定性计算的因子（网段、Jev 判定、新旧）不依赖 LLM 的措辞；权重为初始值，需用人工研判标注（labels.jsonl）标定。")

H(2, "事件告警算法设计")
P("画像风险等级 ≥ 中，或命中“台账已注销仍活跃 / 存量-疑似替换 / C2 心跳 / 横向移动”任一判定时，生成待研判事件进入研判队列；处置由人工决定，系统不自动阻断。")
H(3, "告警去重与聚合")
P("【规划，MVP 当前为“资产列表按 IP 展示最近一次画像与研判状态”】")
B(["（1）去重策略：主体为资产 IP（IP 固定绑定机器）；同一研判周期（默认 24 小时）内同一资产的多次画像视为同一事件。",
   "（2）聚合策略：保留风险评分最高的画像为主记录，附加其余画像的任务编号与时间戳列表。",
   "（3）抑制策略：资产经研判“已确认”后 N 天内不重复告警，除非风险等级上升或出现新的高危通联项。"])

# ---------------- 验证情况 ----------------
H(1, "验证情况")
P(f"以下结果截至 {date.today():%Y-%m-%d}，数据为合成数据（{TOPO['center']['name']} + {len(TOPO['units'])} 个下属单位，28 天，埋入 10 个场景）；真实环境尚未接入。")
T("表 3-1 离线基线（规则 + 启发式 Jev）", ["拓扑", "类型", "层级", "新旧", "说明"], [
    ["国家局 + 3 个下属单位（当前）", "9/10", "10/10", "10/10", "未命中项：伪装节点判为“其他/未知”（真值“用户终端(伪装)”）"],
    ["总部 + 3 个分部、无 DHCP（换拓扑不改代码）", "9/10", "10/10", "10/10", "同上；DHCP 缺失项标注“数据不足”"],
])
T("表 3-2 真实模型验证（DeepSeek-v4.1-flash）", ["测试", "结果"], [
    ["Jev：emrank cloudflare/clef（System One 接口）", "9 场景 × 3 项属性 26/27 命中，单次约 1.3 s（旧拓扑）"],
    ["自组装接入：补齐 DHCP（XML）/ DNS（syslog）视图", "无提示自行组装，DHCP 104/104、DNS 2622/2622 与原文一致"],
    ["自组装接入：发现并接入未登记的 CEF 防火墙归档", "自行发现、登记、写正则；修复系统时区缺陷后 1500/1500 与真值一致"],
    ["沉淀配方：凌晨向境外外联 Top5", "组合 7 步原语保存并运行，独立重跑与真值一致（Top1 359 次）"],
    ["配方消融：删除全部 11 个分析配方，自主模式", "失陷终端、中心汇聚节点均由模型自行提交；属性 6/6 正确；24/29 轮，约 51/59 万 token"],
    ["自主模式：伪装 + P2P 节点", "模型自行提交，校验零打回；层级/新旧/OS 正确，类型判为“其他/未知”；26 轮，约 48 万 token"],
])
P("局限：每个条件仅运行 1–2 次、仅验证一个规划模型，尚不能给出稳定成功率；风险等级整体偏高一档，待人工标注校准；"
  "视图当前为全量读入后过滤，真实规模需将过滤下推到 SQL/ES；告警去重聚合为规划内容。")

H(1, "部署与配置")
T("表 4-1 配置文件", ["文件", "内容"], [
    ["config/topology.yaml", "单位、网段、网段规划（合成数据与层级判别）"],
    ["config/catalog.yaml", "连接器、数据源、视图（解析链）"],
    ["config/policy.yaml", "时区、新旧阈值、风险权重、治理器参数"],
    ["config/llm.yaml", "规划模型（DeepSeek/Claude/OpenAI 兼容/离线）、Agent 模式、Jev 后端"],
    ["config/secrets.yaml", "API Key（不入库，权限 600）"],
    ["recipes/builtin.yaml、recipes/custom/", "内置配方与 Agent 沉淀的配方"],
])
B(["数据访问：连接器只读账号；SQL 仅允许单条 SELECT；数据不出内网，LLM 只看到算子结果与证据摘要。",
   "台账：本系统只读，研判“纳入台账”的资产导出待登记清单由台账管理员导入。",
   "相关文档：data_sources.md（数据源需求）、ledger_integration.md（台账接入）、unit_map_spec.md（单位-网段规范）、novelty_definition.md（新旧定义）。"])


# ======================================================================
# 输出：Markdown
# ======================================================================
def to_md() -> str:
    out, num = [f"# 未知资产行为刻画（资产属性判定 · 通联关系刻画）算法设计文档\n\n> 版本 V0.1 · {date.today():%Y-%m-%d} · 由 docs/build_design_doc.py 生成\n"], [0, 0, 0]
    for kind, v in DOC:
        if kind == "h":
            lv, text = v
            if lv == 0:
                out.append(f"\n## {text}\n")
                continue
            num[lv - 1] += 1
            for i in range(lv, 3):
                num[i] = 0
            out.append(f"\n{'#' * (lv + 1)} {'.'.join(str(n) for n in num[:lv])} {text}\n")
        elif kind == "p":
            out.append(v + "\n")
        elif kind == "ul":
            out.extend(f"- {x}" for x in v)
            out.append("")
        elif kind == "code":
            out.append("```\n" + v + "\n```\n")
        elif kind == "table":
            cap, head, rows = v
            out.append(f"*{cap}*\n")
            out.append("| " + " | ".join(head) + " |")
            out.append("|" + "---|" * len(head))
            out.extend("| " + " | ".join(str(c).replace("|", "\\|").replace("\n", " ") for c in r) + " |" for r in rows)
            out.append("")
    return "\n".join(out)


# ======================================================================
# 输出：Word（套用模板样式）
# ======================================================================
def to_docx():
    from docx import Document
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml.ns import qn
    from docx.shared import Pt

    d = Document(TEMPLATE)
    tbl_pr = copy.deepcopy(d.tables[0]._tbl.tblPr) if d.tables else None
    body = d.element.body
    for el in list(body):
        if el.tag != qn("w:sectPr"):
            body.remove(el)

    def style(name, fallback="Normal"):
        try:
            return d.styles[name]
        except KeyError:
            return d.styles[fallback]

    t = d.add_paragraph("未知资产行为刻画（资产属性判定 · 通联关系刻画）算法设计文档", style=style("Normal Indent"))
    t.alignment = WD_ALIGN_PARAGRAPH.CENTER
    for r in t.runs:
        r.bold, r.font.size = True, Pt(18)
    m = d.add_paragraph(f"版本 V0.1　　{date.today():%Y-%m-%d}", style=style("Normal"))
    m.alignment = WD_ALIGN_PARAGRAPH.CENTER

    hmap = {1: "Heading 3", 2: "Heading 4", 3: "Heading 5"}
    for kind, v in DOC:
        if kind == "h":
            lv, text = v
            if lv == 0:
                p = d.add_paragraph(text, style=style("Normal"))
                for r in p.runs:
                    r.bold = True
            else:
                d.add_paragraph(text, style=style(hmap[lv]))
        elif kind == "p":
            d.add_paragraph(v, style=style("Normal Indent"))
        elif kind == "ul":
            for x in v:
                d.add_paragraph("• " + x, style=style("Normal Indent"))
        elif kind == "code":
            for line in v.split("\n"):
                p = d.add_paragraph(style=style("Normal"))
                run = p.add_run(line if line else " ")
                run.font.name, run.font.size = "Consolas", Pt(8.5)
                run._element.rPr.rFonts.set(qn("w:eastAsia"), "等线")
                p.paragraph_format.space_after = Pt(0)
        elif kind == "table":
            cap, head, rows = v
            c = d.add_paragraph(cap, style=style("（新）表说明样式"))
            c.alignment = WD_ALIGN_PARAGRAPH.CENTER
            tb = d.add_table(rows=1 + len(rows), cols=len(head))
            if tbl_pr is not None:
                tb._tbl.remove(tb._tbl.tblPr)
                tb._tbl.insert(0, copy.deepcopy(tbl_pr))
            _borders(tb)
            for i, h in enumerate(head):
                cell = tb.rows[0].cells[i]
                cell.text = ""
                para = cell.paragraphs[0]
                para.style = style("（新）表格内容")
                rr = para.add_run(str(h))
                rr.bold = True
                _shade(cell, "D9E2F3")
            for ri, r in enumerate(rows, 1):
                for ci, val in enumerate(r):
                    cell = tb.rows[ri].cells[ci]
                    cell.text = ""
                    para = cell.paragraphs[0]
                    para.style = style("（新）表格内容")
                    para.add_run(str(val))
            d.add_paragraph("", style=style("Normal"))
    d.save(OUT_DOCX)


def _borders(tb):
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    pr = tb._tbl.tblPr
    for el in pr.findall(qn("w:tblBorders")):
        pr.remove(el)
    b = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        e = OxmlElement(f"w:{edge}")
        e.set(qn("w:val"), "single")
        e.set(qn("w:sz"), "4")
        e.set(qn("w:color"), "808080")
        b.append(e)
    pr.append(b)


def _shade(cell, color):
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    tcpr = cell._tc.get_or_add_tcPr()
    sh = OxmlElement("w:shd")
    sh.set(qn("w:val"), "clear")
    sh.set(qn("w:fill"), color)
    tcpr.append(sh)


if __name__ == "__main__":
    OUT_MD.write_text(to_md())
    to_docx()
    print("生成：", OUT_MD, OUT_DOCX)
