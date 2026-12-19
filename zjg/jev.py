"""Jev 决策层（System-One 式快速定性判定）。

分工：LLM（System 2）规划、取证、写结论；Jev（System 1）对"预先声明的候选项"给出校准概率。
低置信度结果（< confidence_floor）交回 LLM 复核或标注"待人工确认"。

后端（均实现同一接口 decide(state, features, questions)）：
  - systemone：标准 System One 接口 POST {base_url}/v1/systemone
               本地：Ollama(http://127.0.0.1:11434) / llama.cpp server / Laya / vLLM-SR 等开源决策模型；
               云端：TypeSafe Jev。同一客户端，换 base_url 与 model 即可。
  - llm      ：LLM-as-Jev，让规划 LLM 只输出候选项概率 JSON；
  - heuristic：离线启发式打分 + softmax（无模型时的基线 / 对照）。
"""
from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import httpx
import yaml

from .ops import Workspace, op

POLICY_PATH = Path(__file__).resolve().parent.parent / "config" / "policy.yaml"


def policy() -> dict:
    return yaml.safe_load(POLICY_PATH.read_text()) if POLICY_PATH.exists() else {}


ASSET_TYPES = {
    "用户终端": "办公人员使用的 PC/笔记本：主动发起为主、工作时段活跃、几乎不对外提供服务",
    "运维终端": "运维人员终端：频繁通过 SSH/RDP/SMB 等管理协议访问服务器",
    "服务器": "对外提供服务：开放服务端口、被多个源访问、7×24 在线",
    "应用系统": "业务应用（Web/接口服务）：服务端特征 + 非标准业务端口、跨单位汇聚访问",
    "安全保密产品": "安全审计/防护设备：接收 Syslog 等日志、专用协议",
    "互联边界": "边界网关/防火墙：大量内外网流量穿越、TTL=255",
    "网络设备": "交换机/路由器：TTL=255、SNMP/Syslog、管理流量为主",
    "其他/未知": "以上都不符合或证据不足（含 P2P 团簇等异常节点）",
}
def novelty_criteria() -> dict:
    """判定标准写入具体阈值（来自 policy.yaml），决策模型才能据 features 中的天数做判断。"""
    pol = policy().get("novelty", {})
    w, g = pol.get("new_window_days", 7), pol.get("dormant_gap_days", 14)
    return {
        "新增未知资产": f"in_ledger=false 且 days_since_first_seen ≤ {w}",
        "存量未登记": f"in_ledger=false 且 days_since_first_seen > {w}（台账遗漏/影子资产）",
        "沉寂复活": f"max_silence_days ≥ {g}，且最近 {w} 天内重新活跃",
        "台账已注销仍活跃": "in_ledger=true 但 ledger_status 为 报废/下线/注销，且仍在产生流量",
        "存量-疑似替换": "in_ledger=true，但 mac_changed=true 或 ttl_changed=true",
        "存量正常": "in_ledger=true 且 mac_changed=false 且 ttl_changed=false",
    }


NOVELTY = novelty_criteria()
PRESETS: dict[str, dict] = {
    "asset_type": {"type": "choice", "prompt": "该资产属于哪一类（7+1 分类）？", "criteria": ASSET_TYPES},
    "level": {"type": "choice", "prompt": "该资产在组织层级中属于哪一级节点（1.2 层级判别）？",
              "criteria": {"中心节点": "（运行时按单位-网段表替换）", "下属单位节点": "（运行时按单位-网段表替换）"}},
    "os_family": {"type": "choice", "prompt": "操作系统/设备大类？",
                  "criteria": {"Windows": "TTL≈128、Windows UA/DHCP 指纹", "Linux/Unix": "TTL≈64、Linux 指纹",
                               "信创(麒麟/统信)": "TTL≈64 且 UA/DHCP 显示麒麟/统信", "网络设备": "TTL≈255",
                               "指纹矛盾/疑似伪造": "TTL 推断与 UA/DHCP 等应用层指纹互相矛盾"}},
    "novelty": {"type": "choice", "prompt": "新旧判别？", "criteria": NOVELTY},
    "c2_beacon": {"type": "noul", "prompt": "存在 C2 心跳/隐蔽长连接嫌疑（周期规律 + 目的稀有/境外 + 载荷一致，多信号叠加）"},
    "lateral_scan": {"type": "noul", "prompt": "存在扫描探测/横向移动嫌疑（短时首连大量内网主机、管理端口、高拒绝率）"},
    "proxy_spoof": {"type": "noul", "prompt": "存在协议栈指纹与应用层指纹不一致（代理/伪造）"},
    "p2p_cluster": {"type": "noul", "prompt": "属于 P2P/致密互连团簇"},
    "unauthorized_center": {"type": "noul", "prompt": "为未登记的汇聚/中心服务节点（影子IT）：必须同时满足 in_ledger=false、对外提供服务（uniq_src≥5）且被多个单位访问（inbound_units≥2）；P2P 互连或主动外联不算"},
}

FEATURE_DOC = {
    "open_ports": "被成功访问的服务端口列表", "inbound_sessions": "被访会话数", "outbound_sessions": "主动发起会话数",
    "uniq_src": "来访唯一源数", "uniq_dst": "外联唯一目的数", "worktime_ratio": "工作时段占比", "night_ratio": "夜间占比",
    "hour_coverage": "小时覆盖率(7×24≈1)", "in_degree_pct": "入度百分位", "inbound_units": "来访单位数", "self_unit": "自身单位", "self_level": "自身所属层级(来自单位-网段表)",
    "segment_type": "所在网段用途(办公终端区/服务器区/运维管理区/互联边界区/未规划网段…)",
    "ttl": "TTL", "ttl_os": "TTL推断OS", "ua_os": "UA推断OS", "in_ledger": "是否在台账", "ledger_status": "台账状态(在用/报废/下线…)", "mac_changed": "MAC是否与台账不一致",
    "ttl_changed": "指纹是否突变", "days_since_first_seen": "首见距数据最晚时间的天数", "max_silence_days": "最长静默天数",
    "min_cv": "最规律对端间隔CV", "min_cv_external": "该对端是否境外", "min_cv_count": "该对端连接次数",
    "new_internal_peers": "近7天首连内网对端数", "rejected": "被拒连接数", "dense_cluster": "是否致密团簇",
    "external_peers": "境外对端数", "admin_ports_out": "成功的管理端口(22/3389/445)外联会话数",
}


def level_criteria(levels: dict) -> dict:
    """由单位-网段表推导的层级 → 判定标准。第一项恒为中心层级。"""
    c = levels["center"]
    out = {f"{c}节点": f"被 2 个及以上下属单位访问（inbound_units≥2）、流量汇聚、入度百分位高，通常位于{c}地址段（self_level={c}）"}
    for lv in levels["levels"][1:]:
        out[f"{lv}节点"] = f"归属某个{lv}（含其终端与服务器，self_level={lv}），主要与本单位及上级通信"
    return out


def options(q: dict) -> list[str]:
    return list(q["criteria"]) if q["type"] == "choice" else ["是", "否"]


def _softmax(scores: dict[str, float], temp: float = 1.0) -> dict[str, float]:
    m = max(scores.values())
    ex = {k: math.exp((v - m) / temp) for k, v in scores.items()}
    z = sum(ex.values())
    return {k: round(v / z, 4) for k, v in ex.items()}


def _sig(x: float) -> float:
    return 1 / (1 + math.exp(-x))


class HeuristicJev:
    name = "heuristic"

    def decide(self, state: str, features: dict, questions: list[dict]) -> dict:
        f = features or {}
        out = {}
        for q in questions:
            fn = getattr(self, f"q_{q['id']}", None)
            if fn is None:
                opts = options(q)
                out[q["id"]] = {"distribution": {o: round(1 / len(opts), 4) for o in opts}, "note": "启发式后端无此问题规则"}
            elif q["id"] == "level":
                out[q["id"]] = fn(f, list(q["criteria"]))
            else:
                out[q["id"]] = fn(f)
        return out

    @staticmethod
    def g(f, k, d=0):
        v = f.get(k, d)
        return d if v is None else v

    def q_asset_type(self, f):
        g = lambda k, d=0: self.g(f, k, d)  # noqa: E731
        ports = set(int(p) for p in g("open_ports", []) or [])
        inb, outb, seg = g("inbound_sessions"), g("outbound_sessions"), g("segment_type", "")
        s = {k: 0.0 for k in ASSET_TYPES}
        serverish = (g("uniq_src") >= 5) + (g("hour_coverage") > 0.6) + (inb > 2 * max(outb, 1))
        s["服务器"] += 1.4 * serverish + (1 if ports & {80, 443, 22, 3306, 1433} else 0) + (0.8 if seg == "服务器区" else 0)
        s["应用系统"] += 1.2 * serverish + (1.5 if ports & {8080, 8443, 8000, 9000} else 0) + (1 if g("inbound_units") >= 3 else 0)
        user = (g("worktime_ratio") > 0.7) + (outb > 3 * max(inb, 1)) + (g("ua_os") in ("Windows", "麒麟(信创)", "统信UOS(信创)"))
        s["用户终端"] += 1.5 * user - (1.5 if g("uniq_src") >= 5 else 0) + (0.8 if seg == "办公终端区" else 0)
        s["运维终端"] += 0.8 * user + (2 if g("admin_ports_out") >= 20 else 0) + (1.2 if seg == "运维管理区" else 0)
        if g("ttl", 0) >= 200:
            s["网络设备"] += 3.5
            s["互联边界"] += 1.5 + (2 if g("external_peers") >= 5 else 0) + (1 if seg == "互联边界区" else 0)
        if ports & {514, 1514} or seg == "安全设备区":
            s["安全保密产品"] += 2.5
        s["其他/未知"] += 1.0 + (1.5 if g("dense_cluster") else 0)
        return {"distribution": _softmax(s, 0.9)}

    def q_level(self, f, opts: list[str] | None = None):
        """opts[0] 为中心层级（由单位-网段表推导）；按特征判断是否为中心节点，其余按自身所属层级。"""
        g = lambda k, d=0: self.g(f, k, d)  # noqa: E731
        opts = opts or ["中心节点", "下属单位节点"]
        self_opt = f"{g('self_level', '')}节点"
        center = 2.5 * (g("inbound_units") >= 2) + 1.5 * (g("in_degree_pct") >= 98) + 1.0 * (self_opt == opts[0])
        s = {opts[0]: center}
        for o in opts[1:]:
            s[o] = 1.0 + 1.5 * (self_opt == o)
        return {"distribution": _softmax(s)}

    def q_os_family(self, f):
        ttl_os, ua_os = self.g(f, "ttl_os", ""), self.g(f, "ua_os", "")
        s = {k: 0.0 for k in PRESETS["os_family"]["criteria"]}
        if ttl_os == "Windows":
            s["Windows"] += 2.5
        elif ttl_os.startswith("Linux"):
            s["Linux/Unix"] += 2.0
            s["信创(麒麟/统信)"] += 0.8
        elif ttl_os == "网络设备":
            s["网络设备"] += 3.0
        if "信创" in ua_os:
            s["信创(麒麟/统信)"] += 3.0
        elif ua_os == "Windows":
            s["Windows"] += 1.5
        elif ua_os == "Linux/脚本":
            s["Linux/Unix"] += 1.0
        if ua_os and ua_os != "未知" and ttl_os and (
                (ttl_os == "Windows" and ua_os != "Windows") or (ttl_os.startswith("Linux") and ua_os == "Windows")):
            s["指纹矛盾/疑似伪造"] += 4.0
        return {"distribution": _softmax(s, 0.8)}

    def q_novelty(self, f):
        pol = policy().get("novelty", {})
        win, gap = pol.get("new_window_days", 7), pol.get("dormant_gap_days", 14)
        inl, mac, ttlc = bool(self.g(f, "in_ledger", False)), bool(self.g(f, "mac_changed", False)), bool(self.g(f, "ttl_changed", False))
        retired = str(self.g(f, "ledger_status", "")) in ("报废", "下线", "注销")
        age, sil = float(self.g(f, "days_since_first_seen", 0)), float(self.g(f, "max_silence_days", 0))
        recent = age <= win
        s = {"新增未知资产": 3.0 * (not inl and recent) + 0.5 * (not inl and age <= win * 1.5),
             "存量未登记": 3.0 * (not inl and not recent) + 0.5 * (not inl and age > win * 0.7),
             "沉寂复活": 3.5 * (sil >= gap),
             "存量-疑似替换": 2.0 * mac + 1.5 * ttlc,
             "台账已注销仍活跃": 4.0 * (inl and retired),
             "存量正常": 2.5 * inl - 2 * (mac or ttlc) - 3 * retired}
        return {"distribution": _softmax(s, 0.8)}

    def _bool(self, x):
        p = round(_sig(x), 4)
        return {"distribution": {"是": p, "否": round(1 - p, 4)}}

    def q_c2_beacon(self, f):
        cv, ext, n = self.g(f, "min_cv", 9), bool(self.g(f, "min_cv_external", False)), self.g(f, "min_cv_count", 0)
        return self._bool(-3 + 3.5 * (cv < 0.2) + 1.0 * (0.2 <= cv < 0.4) + 1.8 * ext + 1.0 * (n >= 50) - 2.0 * (not ext and cv < 0.2))

    def q_lateral_scan(self, f):
        return self._bool(-3 + 3.0 * (self.g(f, "new_internal_peers") >= 10) + 2.0 * (self.g(f, "rejected") >= 20)
                          + 1.0 * (self.g(f, "admin_ports_out") >= 20))

    def q_proxy_spoof(self, f):
        p = self.q_os_family(f)["distribution"]["指纹矛盾/疑似伪造"]
        return {"distribution": {"是": p, "否": round(1 - p, 4)}}

    def q_p2p_cluster(self, f):
        return self._bool(-2.5 + 4.0 * bool(self.g(f, "dense_cluster", False)))

    def q_unauthorized_center(self, f):
        return self._bool(-3 + 2.5 * (self.g(f, "inbound_units") >= 2) + 1.5 * (not self.g(f, "in_ledger", False))
                          + 1.0 * (self.g(f, "in_degree_pct") >= 98) + 0.8 * (self.g(f, "segment_type") == "未规划网段"))


def _state_text(state: str, features: dict) -> str:
    return f"{state}\n特征(均来自证据)：{json.dumps(features, ensure_ascii=False, default=str)}"


class LLMJev:
    """LLM-as-Jev：让通用 LLM 只输出候选项概率。"""
    name = "llm"

    def __init__(self, provider_factory):
        self.provider_factory = provider_factory

    def decide(self, state, features, questions):
        qs = [{"id": q["id"], "question": q["prompt"], "options": q.get("criteria") or {"是": "成立", "否": "不成立"}} for q in questions]
        prompt = ("你是一个决策模型（System-1）。不要解释，只输出 JSON。对每个问题给出每个候选项的概率（0-1，和为1），"
                  "概率需校准：证据不足时不要给出极端值。\n"
                  f"## 状态\n{_state_text(state, features)}\n## 问题\n{json.dumps(qs, ensure_ascii=False)}\n"
                  '输出：{"<问题id>": {"<候选项>": 概率, ...}, ...}')
        raw = self.provider_factory().complete_json(prompt)
        out = {}
        for q in questions:
            d = _extract_dist(raw.get(q["id"]), options(q))
            out[q["id"]] = {"distribution": d} if d else {"distribution": {}, "invalid": True, "note": f"模型输出无法解析: {str(raw.get(q['id']))[:120]}"}
        bad = [qid for qid, r in out.items() if r.get("invalid")]
        if len(bad) == len(out):
            raise ValueError(f"LLM-as-Jev 输出全部无法解析: {str(raw)[:200]}")
        if bad:  # 部分问题解析失败 → 这些问题用启发式补齐并注明
            fb = HeuristicJev().decide(state, features, [q for q in questions if q["id"] in bad])
            for qid in bad:
                out[qid] = {**fb[qid], "note": "LLM 输出无法解析，已用启发式补齐"}
        return out


def _extract_dist(v, opts: list[str]) -> dict | None:
    """兼容多种输出：{选项:p} / {distribution|probabilities:{...}} / [{option,prob}] / "选项"；选项名做宽松匹配。"""
    if isinstance(v, dict):
        for k in ("distribution", "probabilities", "probs", "scores"):
            if isinstance(v.get(k), (dict, list)):
                v = v[k]
                break
    if isinstance(v, list):
        v = {str(x.get("option") or x.get("label") or x.get("name")): x.get("prob", x.get("p", x.get("probability"))) for x in v if isinstance(x, dict)}
    if isinstance(v, str):
        v = {v: 1.0}
    if not isinstance(v, dict):
        return None
    norm = lambda x: str(x).strip().replace(" ", "").lower()  # noqa: E731
    mp = {norm(o): o for o in opts}
    mp.update({"true": "是", "yes": "是", "false": "否", "no": "否"} if "是" in opts else {})
    d = {o: 0.0 for o in opts}
    for k, p in v.items():
        o = mp.get(norm(k))
        try:
            p = float(p)
        except (TypeError, ValueError):
            continue
        if o is not None and p >= 0:
            d[o] += p
    z = sum(d.values())
    if z <= 0:
        return None
    return {k: round(x / z, 4) for k, x in d.items()}


class SystemOneJev:
    """标准 System One 接口客户端：POST {base_url}/v1/systemone
    请求 {model, state, questions: {id: {type: choice|score|noul, instructions, criteria}}}
    响应 {answers: {id: {type, choice, probabilities, confidence} | {type, noul: p} | {type, score}}}
    本地 Ollama 默认 http://127.0.0.1:11434；TypeSafe 云端换 base_url 与 api_key 即可。"""
    name = "systemone"

    def __init__(self, base_url: str, model: str, api_key: str = "", timeout: float = 15, transport=None):
        self.base_url, self.model, self.api_key, self.timeout, self.transport = base_url.rstrip("/"), model, api_key, timeout, transport

    def request_body(self, state, features, questions):
        qd = {}
        for q in questions:
            item = {"type": q["type"], "instructions": q["prompt"]}
            if q["type"] == "choice":
                item["criteria"] = q["criteria"]
            elif q["type"] == "noul":
                item["criteria"] = {"true": q["prompt"], "false": "不成立或证据不足"}
            qd[q["id"]] = item
        return {"model": self.model, "state": _state_text(state, features), "questions": qd}

    @staticmethod
    def parse_answers(data, questions):
        ans = data.get("answers") or {}
        out = {}
        for q in questions:
            a = ans.get(q["id"]) or {}
            if q["type"] == "noul" or "noul" in a:
                p = float(a.get("noul", 0.5))
                out[q["id"]] = {"distribution": {"是": round(p, 4), "否": round(1 - p, 4)}}
            elif a.get("probabilities"):
                out[q["id"]] = {"distribution": {k: round(float(v), 4) for k, v in a["probabilities"].items()}}
            elif a.get("choice"):
                c = float(a.get("confidence", 1.0))
                rest = [o for o in options(q) if o != a["choice"]]
                d = {a["choice"]: c, **{o: (1 - c) / max(len(rest), 1) for o in rest}}
                out[q["id"]] = {"distribution": {k: round(v, 4) for k, v in d.items()}}
            else:
                out[q["id"]] = {"distribution": {}, "note": f"无法解析答案 {a}"}
        return out

    def decide(self, state, features, questions):
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        with httpx.Client(timeout=self.timeout, transport=self.transport) as c:
            url = self.base_url + ("/systemone" if self.base_url.endswith("/v1") else "/v1/systemone")
            r = c.post(url, json=self.request_body(state, features, questions), headers=headers)
            r.raise_for_status()
            return self.parse_answers(r.json(), questions)


# 运行时由 server 注入
JEV_BACKEND: Any = HeuristicJev()
CONFIDENCE_FLOOR = 0.55


def finalize(dist_out: dict) -> dict:
    for r in dist_out.values():
        d = r.get("distribution") or {}
        if not d or max(d.values()) <= 0:
            r["answer"], r["confidence"], r["low_confidence"] = None, 0.0, True
            continue
        if d:
            top = max(d, key=d.get)
            r["answer"], r["confidence"] = top, d[top]
            r["low_confidence"] = d[top] < CONFIDENCE_FLOOR
    return dist_out


@op("jev_decide", "决策",
    "调用 Jev 决策模型做快速定性判定（返回各候选项校准概率）。presets 可选："
    + "; ".join(f"{k}[{'由单位-网段表决定：<层级名>节点（层级名见 ip_info 的 level）' if k == 'level' else '/'.join(options({'id': k, **v}))}]"
                for k, v in PRESETS.items())
    + "。也可在 questions 中自定义 {id, type: choice|noul, prompt, criteria:{候选项: 判定标准}}。"
    "features 填入从证据中读出的数值（推荐字段：" + ", ".join(FEATURE_DOC) + "），evidence 写来源证据编号。"
    "low_confidence=true 时需你结合证据复核或标注待人工确认。",
    {"state": {"type": "string", "description": "当前资产的简要状态描述"},
     "features": {"type": "object"}, "presets": {"type": "array", "items": {"type": "string"}},
     "questions": {"type": "array", "items": {"type": "object"}},
     "evidence": {"type": "array", "items": {"type": "string"}, "description": "features 来源的证据编号"}},
    ["state", "features"])
def jev_decide(ws: Workspace, state: str, features: dict, presets: list | None = None, questions: list | None = None,
               evidence: list | None = None, _step="", **_):
    PRESETS["novelty"]["criteria"] = novelty_criteria()
    try:
        PRESETS["level"]["criteria"] = level_criteria(ws.catalog.levels())
    except Exception:  # noqa: BLE001  无单位-网段表时保留通用选项
        pass
    qs = [{"id": p, **PRESETS[p]} for p in (presets or []) if p in PRESETS]
    for q in questions or []:
        q = dict(q)
        q.setdefault("type", "choice")
        if q["type"] in ("bool", "boolean"):
            q["type"] = "noul"
        if q["type"] == "choice" and isinstance(q.get("options"), list) and not q.get("criteria"):
            q["criteria"] = {o: o for o in q["options"]}
        qs.append(q)
    if not qs:
        raise ValueError("至少需要一个 preset 或 question")
    backend = JEV_BACKEND
    try:
        res = backend.decide(state, features, qs)
        used = backend.name
    except Exception as e:  # noqa: BLE001  后端不可用时回退启发式，并在证据中注明
        res = HeuristicJev().decide(state, features, qs)
        used = f"heuristic(回退: {backend.name} 不可用 {type(e).__name__})"
    res = finalize(res)
    data = {"backend": used, "decisions": res, "features": features, "based_on": evidence or []}
    summ = "；".join(f"{k}={v.get('answer')}({v.get('confidence', 0):.0%})" for k, v in res.items())
    eid = ws.add_evidence("jev_decide", {"presets": presets, "questions": [q["id"] for q in qs]}, f"Jev[{used}] {summ}", data, _step)
    return {"evidence": eid, "backend": used, "decisions": res}
