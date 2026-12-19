"""画像展示层增强：在不改变画像 schema / 校验 / RBA 的前提下，生成论文式结论、证据链解读与主机标签。

设计原则：
- 不依赖 LLM 新增字段，现有画像也能直接展示；
- 结论优先：把统计术语改写成自然语言结论，详细统计与原始数值保留在详情里；
- 证据链优先：把"证据编号列表"翻译成一段可读的推理链。
"""
from __future__ import annotations

import re

from .jev import policy

EID = re.compile(r"\bD\d+\b")

TECH_PATTERNS = [
    r"CV[=＝]?",
    r"入度",
    r"百分位",
    r"小时覆盖率",
    r"工作时段占比",
    r"长连接比例",
    r"上下行比",
    r"介数中心性",
    r"置信度",
    r"分布",
    r"方差",
    r"中位数",
    r"峰值",
    r"间隔",
    r"TopN",
    r"Top1",
    r"Top10",
]
TECH_RE = re.compile("|".join(TECH_PATTERNS), re.I)

PLAIN_TERM_MAP = {
    "工作时段占比": "正常上班时间活跃程度",
    "小时覆盖率": "全天在线覆盖程度",
    "入度百分位": "被访问热度排名",
    "入度": "被访问次数",
    "长连接比例": "长期保持连接的比例",
    "上下行比": "上行与下行流量比例",
    "介数中心性": "在通联网络中的中转程度",
    "最小间隔CV": "连接间隔规律程度",
    "CV": "间隔规律程度",
    "置信度": "可信度",
    "分布": "分布情况",
}

METRIC_EXPLAIN = {
    "工作时段占比": "衡量主机是否主要在上班时间活跃。占比越高，越像普通办公终端；很低或夜间占比偏高，可能说明存在异常活跃时段。",
    "小时覆盖率": "衡量主机一天内有多少小时出现过活动。覆盖率越高，越接近 7×24 在线的服务器；覆盖率较低则更像按需使用的终端。",
    "入度百分位": "衡量该主机被访问次数在同类资产中的相对位置。百分位越高，说明越多其他主机会访问它，常见于服务端或汇聚节点。",
    "最小间隔CV": "衡量相邻连接间隔是否规律。数值越小越规律；非常小且指向境外或稀有目的时，可能提示心跳/C2。",
    "近7天首连内网对端": "最近 7 天内首次联系的内网主机数量。数值突然升高，尤其伴随 445/3389 等管理端口，可能提示横向移动。",
    "首见距今(天)": "首次观测到该主机到现在经过的天数。时间很短且不在台账中，通常更符合新增未知资产特征。",
}

TAG_LABELS = {
    "lateral_scan": "横向移动嫌疑",
    "c2_beacon": "C2 心跳嫌疑",
    "unauthorized_center": "影子IT/未授权服务",
    "p2p_cluster": "P2P 致密团簇",
    "proxy_spoof": "指纹矛盾/代理伪造",
}
ITEM_TAGS = {
    "2.4": "通联广度异常",
    "2.5": "首连新对端异常",
    "2.6": "周期通信异常",
    "2.7": "图结构异常",
}


def _strip_ids(text: str) -> str:
    return EID.sub("", str(text or "")).replace("[]", "").strip()


def _dedup_keep(items: list[str]) -> list[str]:
    out = []
    seen = set()
    for x in items:
        x = str(x or "").strip()
        if x and x not in seen:
            seen.add(x)
            out.append(x)
    return out


def _short(text: str, limit: int = 44) -> str:
    s = str(text or "").strip()
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _split_sentences(text: str) -> list[str]:
    s = str(text or "").strip()
    if not s:
        return []
    parts = re.split(r"(?<=[。；;！!？?])\s*", s)
    return [p.strip() for p in parts if p.strip()]


def simplify_text(text: str, keep_ids: bool = True) -> str:
    """把偏统计措辞改写成更直观的自然语言结论；不改变证据编号。"""
    s = str(text or "")
    for k, v in PLAIN_TERM_MAP.items():
        s = s.replace(k, v)
    if keep_ids:
        return s
    return _strip_ids(s)


def metric_explain(name: str) -> str:
    return METRIC_EXPLAIN.get(str(name), f"指标「{name}」用于补充刻画主机行为，点击证据可查看它来自哪个算子和原始输出。")


def is_technical(text: str) -> bool:
    return bool(TECH_RE.search(str(text or "")))


def _severity_word(sev: str) -> str:
    return {"high": "高危", "medium": "中危", "low": "低危", "info": "无危"}.get(str(sev), str(sev))


def _join_cn(parts: list[str]) -> str:
    parts = [p for p in parts if p]
    if len(parts) <= 1:
        return parts[0] if parts else ""
    if len(parts) == 2:
        return f"{parts[0]}和{parts[1]}"
    return "、".join(parts[:-1]) + f"和{parts[-1]}"


def summarize_finding(c: dict) -> str:
    finding = simplify_text(str(c.get("finding", "")), keep_ids=False)
    sev = _severity_word(c.get("severity", "info"))
    title = str(c.get("title") or "结论")
    if finding.startswith("数据不足"):
        return "当前证据不足，暂时无法给出明确结论。"
    sentences = _split_sentences(finding)
    lead = sentences[0] if sentences else finding
    if len(sentences) <= 1:
        return lead
    return f"{lead}（{sev}）" if sev not in ("无危", "低危") else lead


def summarize_reason(a: dict) -> str:
    reason = simplify_text(str(a.get("reason", "")), keep_ids=False)
    value = str(a.get("value") or "")
    if value == "数据不足":
        return "当前证据不足，无法可靠判断。"
    if not reason:
        return value
    sentences = _split_sentences(reason)
    return sentences[0] if sentences else reason


def _group_evidence(ids: list[str], evidence_map: dict[str, dict]) -> list[dict]:
    """把证据按所属配方(step)分组：一条 D 只是一个算子，单个说明不了什么，
    多个 Dn 合在一起才能支撑一个结论。返回 [{step, ops, ids, text}]。"""
    ids = _dedup_keep(list(ids or []))
    groups: dict[str, list[str]] = {}
    for eid in ids:
        step = str((evidence_map.get(eid) or {}).get("step") or "") or "补充取证"
        groups.setdefault(step, []).append(eid)
    out = []
    for step, gids in groups.items():
        ops = _dedup_keep([str((evidence_map.get(e) or {}).get("op") or "") for e in gids])
        summaries = _dedup_keep([
            _gist(_short(simplify_text(str((evidence_map.get(e) or {}).get("summary") or ""), keep_ids=False), 40))
            for e in gids
        ])
        shown = summaries[:4]
        gist = "；".join(shown) + (" 等" if len(summaries) > 4 else "")
        id_list = "、".join(gids)
        n_ops = len(gids)
        verb = "表明" if n_ops == 1 else "共同表明"
        if step == "补充取证":
            src = f"{id_list} 来自配方外的补充取证（{_join_cn(ops)}）"
        elif n_ops == 1:
            src = f"「{step}」配方中的算子 {id_list}"
        else:
            src = f"「{step}」配方中 {_join_cn(ops)} 等 {n_ops} 个算子（{id_list}）"
        text = f"{src}{verb}：{gist}。"
        out.append({"step": step, "ops": ops, "ids": gids, "text": text})
    return out


def chain_ops_view(ids: list[str], evidence_map: dict[str, dict], max_items: int = 12) -> str:
    """算子视角的证据链：D1·load → D3·filter → …，保留原始算子序列。"""
    ids = _dedup_keep(list(ids or []))
    if not ids:
        return ""
    shown = ids[:max_items]
    parts = [f"{e}·{(evidence_map.get(e) or {}).get('op') or '?'}" for e in shown]
    if len(ids) > max_items:
        parts.append(f"…共 {len(ids)} 条")
    return " → ".join(parts)


def explain_evidence(ids: list[str], evidence_map: dict[str, dict]) -> str:
    """分组证据说明的一句话版本（供卡片折叠区外的简短提示使用）。"""
    groups = _group_evidence(ids, evidence_map)
    if not groups:
        return "该结论没有可用的底层证据，可信度需要人工复核。"
    return " ".join(g["text"] for g in groups)


def evidence_chain(ids: list[str], evidence_map: dict[str, dict]) -> str:
    """自然语言推理链：按分组（而非单条 Dn）组织 首先/随后/最后。"""
    groups = _group_evidence(ids, evidence_map)
    if not groups:
        return "当前结论没有形成完整证据链，建议补充取证后再研判。"
    bits = []
    for i, g in enumerate(groups, 1):
        prefix = "首先" if i == 1 else ("随后" if i < len(groups) else "最后")
        bits.append(f"{prefix}，{g['text'][:-1]}")
    return "；".join(bits) + "。综合来看，这些证据组共同支撑当前结论。"


def build_tags(p: dict, jev_decisions: dict | None = None) -> list[dict]:
    tags = []

    def add(label: str, kind: str = "info", title: str = ""):
        tags.append({"label": label, "kind": kind, "title": title or label})

    attrs = p.get("attributes") or {}
    nov = str((attrs.get("novelty") or {}).get("value", ""))
    if "新增" in nov:
        add("新增未知资产", "warn")
    elif "替换" in nov:
        add("疑似替换", "warn")
    elif "复活" in nov:
        add("沉寂复活", "warn")
    elif "注销" in nov:
        add("台账注销仍活跃", "warn")
    elif "未登记" in nov:
        add("存量未登记", "warn")

    seg = str((attrs.get("level") or {}).get("segment") or "")
    if seg == "未规划网段":
        add("未规划网段", "warn")

    comm = p.get("communication") or []
    for c in comm:
        sev = str(c.get("severity") or "info")
        item = str(c.get("item") or "")
        title = str(c.get("title") or "异常")
        if sev in ("high", "medium"):
            add(ITEM_TAGS.get(item, title), "bad" if sev == "high" else "warn", title)

    jd = jev_decisions or {}
    for key, label in TAG_LABELS.items():
        d = jd.get(key) or {}
        dist = d.get("distribution") or {}
        prob = dist.get("是", 0) or 0
        if prob >= 0.7:
            add(label, "bad", f"Jev 判定概率 {prob:.0%}")
        elif prob >= 0.45:
            add(label, "warn", f"Jev 判定概率 {prob:.0%}")
    labels = {t["label"] for t in tags}
    if "横向移动嫌疑" in labels:
        tags = [t for t in tags if t["label"] != "首连新对端异常"]
    if "C2 心跳嫌疑" in labels:
        tags = [t for t in tags if t["label"] != "周期通信异常"]
    if not tags:
        add("常规观察", "info", "未发现显著异常标签")
    return _dedup_tags(tags)


def _dedup_tags(tags: list[dict]) -> list[dict]:
    seen = set()
    out = []
    for t in tags:
        if t["label"] in seen:
            continue
        seen.add(t["label"])
        out.append(t)
    return out


def _metric_lookup(p: dict) -> dict[str, dict]:
    return {str(m.get("name")): m for m in p.get("metrics") or []}


def _evidence_time(ids: list[str], evidence_map: dict[str, dict]) -> str:
    """从证据原始输出中提取最早的时间戳（如 first_seen / ts / start），作为时间轴节点时间。"""
    ts_re = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}")
    found = []
    for eid in ids:
        data = (evidence_map.get(eid) or {}).get("data") or {}
        for v in list(data.values())[:20]:  # 顶层标量（data_range 的 start/end 等）
            m = ts_re.search(str(v))
            if m:
                found.append(m.group(0))
        rows = data.get("preview") or []
        if isinstance(rows, dict):
            rows = [rows]
        for row in rows[:50]:
            vals = list(row.values()) if isinstance(row, dict) else [row]
            for v in vals:
                m = ts_re.search(str(v))
                if m:
                    found.append(m.group(0))
    return min(found) if found else ""


_SHAPE_RE = re.compile(r"^\$\S+:\s*(\d+)\s*行\s*×\s*(\d+)\s*列$")


def _gist(summary: str) -> str:
    """把"$t6: 15 行 × 5 列"这类形状摘要转成可读描述；其他摘要保持原样。"""
    m = _SHAPE_RE.match(summary)
    if m:
        return f"输出 {m.group(1)} 行 × {m.group(2)} 列的记录"
    return summary


def _conclusion_cards(p: dict, evidence_map: dict[str, dict]) -> list[dict]:
    cards = []
    for c in sorted(p.get("communication") or [], key=lambda x: str(x.get("item"))):
        ids = _dedup_keep(c.get("evidence") or [])
        detailed = simplify_text(str(c.get("finding", "")), keep_ids=True)
        cards.append({
            "item": str(c.get("item") or ""),
            "title": str(c.get("title") or ""),
            "severity": str(c.get("severity") or "info"),
            "severity_label": _severity_word(str(c.get("severity") or "info")),
            "plain": summarize_finding(c),
            "detail": detailed,
            "technical": is_technical(detailed),
            "evidence": ids,
            "evidence_chain": evidence_chain(ids, evidence_map),
            "groups": _group_evidence(ids, evidence_map),
            "chain_ops": chain_ops_view(ids, evidence_map),
            "time": _evidence_time(ids, evidence_map),
        })
    return cards


def _attr_cards(p: dict, evidence_map: dict[str, dict]) -> list[dict]:
    cards = []
    titles = {"asset_type": "类型判别", "level": "层级判别", "os": "指纹与系统", "novelty": "新旧判别"}
    for key in ("asset_type", "level", "os", "novelty"):
        a = (p.get("attributes") or {}).get(key) or {}
        ids = _dedup_keep(a.get("evidence") or [])
        cards.append({
            "key": key,
            "title": titles[key],
            "value": str(a.get("value") or ""),
            "confidence": a.get("confidence"),
            "plain": summarize_reason(a),
            "detail": simplify_text(str(a.get("reason") or ""), keep_ids=True),
            "technical": is_technical(str(a.get("reason") or "")),
            "evidence": ids,
            "evidence_chain": evidence_chain(ids, evidence_map),
            "groups": _group_evidence(ids, evidence_map),
            "chain_ops": chain_ops_view(ids, evidence_map),
            "time": _evidence_time(ids, evidence_map),
        })
    return cards


def build_timeline(p: dict, evidence_map: dict[str, dict]) -> list[dict]:
    """关键结论时间线：以新旧判别为起点，按条目顺序列出高危/中危等关键结论，
    每个节点给出时间（能从证据中提取时）与分组证据描述，作为整条证据链。"""
    nodes = []
    attrs = p.get("attributes") or {}
    nov = attrs.get("novelty") or {}
    if str(nov.get("value") or "") and str(nov.get("value")) != "数据不足":
        ids = _dedup_keep(nov.get("evidence") or [])
        nodes.append({
            "item": "1.4",
            "title": f"新旧判别：{nov.get('value')}",
            "severity": "medium",
            "severity_label": "中危",
            "plain": summarize_reason(nov),
            "time": _evidence_time(ids, evidence_map),
            "groups": _group_evidence(ids, evidence_map),
            "ids": ids,
        })
    comm = sorted(p.get("communication") or [], key=lambda x: str(x.get("item")))
    rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
    picked = [c for c in comm if str(c.get("severity")) in ("high", "medium")]
    if len(picked) < 3:
        rest = sorted((c for c in comm if c not in picked), key=lambda c: rank.get(str(c.get("severity")), 3))
        picked += rest[: 3 - len(picked)]
    for c in picked[:6]:
        ids = _dedup_keep(c.get("evidence") or [])
        nodes.append({
            "item": str(c.get("item") or ""),
            "title": str(c.get("title") or ""),
            "severity": str(c.get("severity") or "info"),
            "severity_label": _severity_word(str(c.get("severity") or "info")),
            "plain": summarize_finding(c),
            "time": _evidence_time(ids, evidence_map),
            "groups": _group_evidence(ids, evidence_map),
            "ids": ids,
        })
    nodes.sort(key=lambda n: str(n.get("item") or ""))
    for i, n in enumerate(nodes, 1):
        n["seq"] = i
    return nodes


def _metric_cards(p: dict) -> list[dict]:
    cards = []
    for m in p.get("metrics") or []:
        name = str(m.get("name") or "")
        cards.append({
            "name": name,
            "value": m.get("value"),
            "evidence": str(m.get("evidence") or ""),
            "plain_name": simplify_text(name, keep_ids=False),
            "explain": metric_explain(name),
            "technical": is_technical(name),
        })
    return cards


def build_profile_view(p: dict, evidence: list[dict], jev_decisions: dict | None = None) -> dict:
    """为前端生成论文式画像视图：摘要、属性、通联结论、指标解释、Tag。"""
    evidence_map = {str(e.get("id")): e for e in (evidence or [])}
    attrs = _attr_cards(p, evidence_map)
    comm = _conclusion_cards(p, evidence_map)
    metrics = _metric_cards(p)
    tags = build_tags(p, jev_decisions)
    timeline = build_timeline(p, evidence_map)
    return {
        "ip": p.get("ip"),
        "summary": simplify_text(str(p.get("summary") or ""), keep_ids=True),
        "tags": tags,
        "timeline": timeline,
        "attributes": attrs,
        "communication": comm,
        "metrics": metrics,
        "risk": p.get("risk") or {},
        "recommendations": p.get("recommendations") or [],
        "data_gaps": p.get("data_gaps") or [],
        "provenance": p.get("provenance") or "",
    }
