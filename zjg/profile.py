"""画像提交、后端校验（证据编号合法性 + 数值一致性）与 RBA 风险评分。"""
from __future__ import annotations

import re
from typing import Any

from .ops import Workspace, op

SEV_W = {"info": 0, "low": 8, "medium": 20, "high": 40}
EID = re.compile(r"\bD\d+\b")

PROFILE_SCHEMA = {
    "ip": {"type": "string"},
    "summary": {"type": "string", "description": "一句话画像（可含 [Dn] 引用）"},
    "attributes": {
        "type": "object", "description": "一、资产属性判定。键: asset_type(1.1) / level(1.2) / os(1.3) / novelty(1.4)。"
                                          "每项 {value, confidence(0-100), reason, evidence:[Dn], override_reason?}。value 必须取规范枚举值"
                                          "（与 jev_decide 的候选项一致）或 '数据不足'；与 Jev 高置信(≥80%)结论不同时必须填写 override_reason。",
        "properties": {k: {"type": "object"} for k in ("asset_type", "level", "os", "novelty")}},
    "communication": {
        "type": "array", "description": "二、通联关系刻画，每项 {item:'2.1'..'2.7', title, finding, severity:info|low|medium|high, confidence(0-100), evidence:[Dn]}",
        "items": {"type": "object"}},
    "metrics": {"type": "array", "description": "关键数值 {name, value(数字), evidence:'Dn'}，后端会核对数值与证据一致",
                "items": {"type": "object"}},
    "data_gaps": {"type": "array", "items": {"type": "string"}, "description": "数据不足项，显式标注"},
    "recommendations": {"type": "array", "items": {"type": "string"}},
}


JEV_KEY = {"asset_type": "asset_type", "level": "level", "os": "os_family", "novelty": "novelty"}


def attr_enums(ws: Workspace | None = None) -> dict:
    from .jev import PRESETS, level_criteria, novelty_criteria
    lv = list(level_criteria(ws.catalog.levels())) if ws else list(PRESETS["level"]["criteria"])
    return {"asset_type": list(PRESETS["asset_type"]["criteria"]), "level": lv,
            "os": list(PRESETS["os_family"]["criteria"]), "novelty": list(novelty_criteria())}


def _latest_jev(ws: Workspace) -> dict:
    for e in reversed(ws.evidence):
        if e.op == "jev_decide":
            return (e.data or {}).get("decisions") or {}
    return {}


def _numbers(x: Any, out: list):
    if isinstance(x, bool):
        return
    if isinstance(x, (int, float)):
        out.append(float(x))
    elif isinstance(x, dict):
        for v in x.values():
            _numbers(v, out)
    elif isinstance(x, (list, tuple)):
        for v in x:
            _numbers(v, out)


def _match(v: float, nums: list[float]) -> bool:
    for n in nums:
        for cand in (n, n * 100, n / 100):
            if abs(cand - v) <= max(0.011, abs(cand) * 0.01):
                return True
    return False


def validate(ws: Workspace, p: dict) -> list[str]:
    errs = []
    ids = {e.id for e in ws.evidence}

    def check_ids(where: str, lst):
        if not lst:
            errs.append(f"{where} 未引用任何证据编号")
            return
        for e in lst:
            if e not in ids:
                errs.append(f"{where} 引用了不存在的证据 {e}")

    attrs = p.get("attributes") or {}
    enums = attr_enums(ws)
    jev_ans = _latest_jev(ws)
    for k in ("asset_type", "level", "os", "novelty"):
        if k not in attrs:
            errs.append(f"attributes 缺少 {k}（若数据不足请 value='数据不足' 并在 data_gaps 说明）")
            continue
        a = attrs[k] or {}
        v = a.get("value")
        if v == "数据不足":
            continue
        check_ids(f"attributes.{k}", a.get("evidence"))
        if v not in enums[k]:
            errs.append(f"attributes.{k}.value='{v}' 不是规范取值，必须是 {enums[k]} 之一（补充说明写在 reason 中）")
            continue
        j = jev_ans.get(JEV_KEY[k])
        if j and j.get("answer") and j["answer"] != v and (j.get("confidence") or 0) >= 0.8 and not str(a.get("override_reason", "")).strip():
            errs.append(f"attributes.{k}='{v}' 与 Jev 高置信判定 '{j['answer']}'({j['confidence']:.0%}) 不一致；"
                        f"如确有依据，请在 attributes.{k}.override_reason 说明理由并在 evidence 中引用支撑证据，否则采用 Jev 结论")
    items = {c.get("item") for c in p.get("communication") or []}
    for need in ("2.1", "2.2", "2.3", "2.4", "2.5", "2.6", "2.7"):
        if need not in items:
            errs.append(f"communication 缺少 {need}")
    for c in p.get("communication") or []:
        if str(c.get("finding", "")).startswith("数据不足") and not c.get("evidence"):
            continue
        check_ids(f"communication[{c.get('item')}]", c.get("evidence"))
        if c.get("severity") not in SEV_W:
            errs.append(f"communication[{c.get('item')}] severity 非法: {c.get('severity')}")
    for m in p.get("metrics") or []:
        e = ws.get_evidence(str(m.get("evidence")))
        if not e:
            errs.append(f"metric {m.get('name')} 引用了不存在的证据 {m.get('evidence')}")
            continue
        try:
            v = float(m.get("value"))
        except (TypeError, ValueError):
            errs.append(f"metric {m.get('name')} 的 value 不是数字")
            continue
        nums: list[float] = []
        _numbers(e.data, nums)
        if not _match(v, nums):
            near = sorted({round(n, 4) for n in nums}, key=lambda n: abs(n - v))[:6]
            errs.append(f"metric {m.get('name')}={v} 与证据 {e.id} 中的数值不一致；该证据中最接近的数为 {near}。"
                        f"请改为证据中的实际值、改引用正确的证据编号，或用 profile_update 以同名 metric 覆盖")
    text = " ".join([p.get("summary", "")] + [c.get("finding", "") for c in p.get("communication") or []]
                    + [str((attrs.get(k) or {}).get("reason", "")) for k in attrs])
    for e in set(EID.findall(text)):
        if e not in ids:
            errs.append(f"正文引用了不存在的证据 [{e}]")
    return errs


JEV_FLOORS = {  # Jev 威胁判定 → 对应刻画项的风险下限（概率 ≥ 0.7 生效）
    "c2_beacon": ("2.6", "C2 心跳嫌疑", 40), "lateral_scan": ("2.5", "扫描/横向移动嫌疑", 40),
    "unauthorized_center": ("2.2", "未登记汇聚节点（影子IT）", 20), "p2p_cluster": ("2.7", "P2P 致密团簇", 20),
    "proxy_spoof": ("1.3", "指纹矛盾（代理/伪造）", 15),
}


def risk_score(p: dict, ws: Workspace | None = None) -> dict:
    """RBA 式：每个刻画项取 max(LLM 严重度×置信度, Jev 威胁下限)，再加确定性因子（新旧/网段），× 资产关键性，封顶 100。
    能确定性计算的因子（网段、Jev 判定）不依赖 LLM 的措辞。"""
    from .jev import policy
    pol = policy()
    per_item: dict[str, tuple[float, str]] = {}
    for c in p.get("communication") or []:
        w = SEV_W.get(c.get("severity"), 0) * (float(c.get("confidence", 80)) / 100)
        if w:
            per_item[str(c.get("item"))] = (w, f"{c.get('item')} {c.get('title', '')}")
    jd = _latest_jev(ws) if ws else {}
    for q, (item, label, floor) in JEV_FLOORS.items():
        d = (jd.get(q) or {}).get("distribution") or {}
        pr = d.get("是", 0)
        if pr >= 0.7 and floor * pr > per_item.get(item, (0, ""))[0]:
            per_item[item] = (round(floor * pr, 1), f"{item} {label}（Jev {pr:.0%}）")
    parts = [{"src": lbl, "score": round(w, 1)} for w, lbl in sorted(per_item.values(), key=lambda x: x[1])]
    base = sum(w for w, _ in per_item.values())
    attrs = p.get("attributes") or {}
    weights = (pol.get("risk") or {}).get("novelty_weight") or {"新增未知资产": 15, "存量未登记": 10, "沉寂复活": 15, "存量-疑似替换": 20, "台账已注销仍活跃": 30}
    nov = str((attrs.get("novelty") or {}).get("value", ""))
    if nov in weights:
        parts.append({"src": f"1.4 {nov}", "score": weights[nov]})
        base += weights[nov]
    seg = ws.catalog.ip_info(p.get("ip", ""))["segment_type"] if ws else str((attrs.get("level") or {}).get("segment", ""))
    if seg == "未规划网段":
        w = (pol.get("segment") or {}).get("unplanned_risk", 10)
        parts.append({"src": "1.2 位于未规划网段", "score": w})
        base += w
    osv = str((attrs.get("os") or {}).get("value", ""))
    if ("伪造" in osv or "矛盾" in osv) and "1.3" not in per_item:
        parts.append({"src": "1.3 指纹矛盾", "score": 15})
        base += 15
    factor = 1.0
    t = str((attrs.get("asset_type") or {}).get("value", ""))
    lv = str((attrs.get("level") or {}).get("value", ""))
    if any(x in t for x in ("服务器", "应用系统", "安全保密", "互联边界")):
        factor = max(factor, 1.3)
    center_opt = f"{ws.catalog.levels()['center']}节点" if ws else "中心"
    if lv == center_opt or (not ws and "中心" in lv):
        factor = max(factor, 1.5)
    score = min(100.0, round(base * factor, 1))
    level = "高" if score >= 60 else ("中" if score >= 30 else "低")
    return {"score": score, "level": level, "factor": factor, "parts": parts}


def _merge(draft: dict, patch: dict) -> dict:
    for k, v in (patch or {}).items():
        if k == "attributes" and isinstance(v, dict):
            draft.setdefault("attributes", {})
            for ak, av in v.items():
                draft["attributes"][ak] = {**(draft["attributes"].get(ak) or {}), **(av or {})}
        elif k == "communication" and isinstance(v, list):
            cur = {c.get("item"): c for c in draft.get("communication") or []}
            for c in v:
                cur[c.get("item")] = {**(cur.get(c.get("item")) or {}), **c}
            draft["communication"] = sorted(cur.values(), key=lambda c: str(c.get("item")))
        elif k == "metrics" and isinstance(v, list):  # 按 name 覆盖（便于模型修正错误数值）
            cur = {m.get("name"): m for m in draft.get("metrics") or []}
            for m in v:
                cur[m.get("name")] = m
            draft[k] = list(cur.values())
        elif k in ("data_gaps", "recommendations") and isinstance(v, list):
            draft[k] = list(dict.fromkeys(list(draft.get(k) or []) + v))
        else:
            draft[k] = v
    return draft


@op("profile_update", "输出",
    "分步写入画像草稿（推荐：避免一次输出过长的 JSON）。patch 结构同 submit_profile 的参数，可只含一部分："
    "attributes 按键合并；communication 按 item 合并；metrics 按 name 覆盖；data_gaps/recommendations 去重追加；其余字段覆盖。"
    "写完后调用 submit_profile（不带参数）提交草稿。",
    {"patch": {"type": "object", "description": "如 {'attributes': {'asset_type': {...}}} 或 {'communication': [{'item': '2.1', ...}]}"}},
    ["patch"])
def profile_update(ws: Workspace, patch: dict, _step="", **_):
    draft = _merge(getattr(ws, "profile_draft", None) or {}, patch)
    ws.profile_draft = draft  # type: ignore[attr-defined]
    attrs = draft.get("attributes") or {}
    items = sorted(c.get("item") for c in draft.get("communication") or [])
    missing = [k for k in ("asset_type", "level", "os", "novelty") if k not in attrs] + \
              [i for i in ("2.1", "2.2", "2.3", "2.4", "2.5", "2.6", "2.7") if i not in items]
    return {"draft_sections": {"attributes": sorted(attrs), "communication": items, "metrics": len(draft.get("metrics") or []),
                               "summary": bool(draft.get("summary"))}, "missing": missing + ([] if draft.get("summary") else ["summary"])}


@op("submit_profile", "输出",
    "提交最终资产画像（只做一、二部分）。若已用 profile_update 分步写入草稿，可不带参数直接提交。后端会校验：证据编号存在、每项结论有证据、metrics 数值与证据一致、2.1–2.7 齐全。"
    "校验失败会返回错误列表，请修正后重新提交。风险分由后端按 RBA 规则计算，无需自己给。",
    PROFILE_SCHEMA, [])
def submit_profile(ws: Workspace, _step="", **profile):
    if getattr(ws, "profile_draft", None) and _step != "__system__":  # 合并分步写入的草稿（系统兜底提交不合并模型草稿）
        import copy
        profile = _merge(copy.deepcopy(ws.profile_draft), profile)
    if not profile.get("ip") and getattr(ws, "target_ip", None):  # 分析目标由系统已知，不要求模型重复填写
        profile["ip"] = ws.target_ip
    for k in ("ip", "summary", "attributes", "communication"):
        if not profile.get(k):
            return {"accepted": False, "errors": [f"缺少 {k}（可先用 profile_update 分步写入，再不带参数 submit_profile）"]}
    provenance = profile.pop("provenance", None) if _step == "__system__" else profile.pop("provenance", None) and None
    errs = validate(ws, profile)
    if errs:
        return {"accepted": False, "errors": errs}
    profile["risk"] = risk_score(profile, ws)
    if provenance:
        profile["provenance"] = provenance
    ws.tables.pop("__profile__", None)
    ws.profile = profile  # type: ignore[attr-defined]
    return {"accepted": True, "risk": profile["risk"]}
