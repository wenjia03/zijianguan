"""FastAPI 服务：未知资产列表、分析任务(SSE)、证据下钻、连接器/数据源接入、Tools/配方目录、引擎配置、人工研判、评估。"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import threading
import time
import uuid
from pathlib import Path

import pandas as pd
import yaml
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import agent, jev, profile, recipes, present  # noqa: F401  (注册算子)
from .connectors import TYPE_DOC, make_connector
from .llm import make_provider
from .ops import OPS, Catalog, Workspace, call_op, run_steps
from .store import DISPOSITIONS, REVIEW_STATUS, Store

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "raw"
CFG_DIR = ROOT / "config"
WEB = ROOT / "web"

if not (CFG_DIR / "catalog.yaml").exists():
    shutil.copy(CFG_DIR / "catalog.base.yaml", CFG_DIR / "catalog.yaml")
recipes.BOOK = recipes.RecipeBook(ROOT / "recipes" / "builtin.yaml", ROOT / "recipes" / "custom")
CATALOG = Catalog(DATA, CFG_DIR / "catalog.yaml", ROOT / "recipes")
STORE = Store(ROOT / "data" / "app.db")

PROVIDERS = ("anthropic", "openai", "deepseek")


def load_cfg() -> dict:
    p = CFG_DIR / "llm.yaml"
    return yaml.safe_load(p.read_text()) if p.exists() else {"provider": "offline", "jev": {"backend": "heuristic"}}


CFG = load_cfg()
SECRETS: dict = {}  # GUI 填入的密钥只存内存；也可放在本地 config/secrets.yaml（不提交、建议 chmod 600）
_sp = CFG_DIR / "secrets.yaml"
if _sp.exists():
    SECRETS.update({k: v for k, v in (yaml.safe_load(_sp.read_text()) or {}).items() if v})


def runtime_cfg() -> dict:
    c = json.loads(json.dumps(CFG))
    env = {"openai": "OPENAI_API_KEY", "deepseek": "DEEPSEEK_API_KEY"}
    for k in PROVIDERS:
        c.setdefault(k, {})
        if SECRETS.get(k):
            c[k]["api_key"] = SECRETS[k]
        elif k in env and os.environ.get(env[k]):
            c[k]["api_key"] = os.environ[env[k]]
    return c


def apply_jev():
    j = CFG.get("jev", {}) or {}
    b = j.get("backend", "heuristic")
    if b == "llm" and CFG.get("provider") in PROVIDERS:
        jev.JEV_BACKEND = jev.LLMJev(lambda: make_provider(runtime_cfg()))
    elif b == "systemone":
        s = j.get("systemone", {})
        jev.JEV_BACKEND = jev.SystemOneJev(s.get("base_url", "http://127.0.0.1:11434"), s.get("model", ""),
                                           SECRETS.get("jev") or os.environ.get("JEV_API_KEY", ""), float(s.get("timeout", 15)))
    else:
        jev.JEV_BACKEND = jev.HeuristicJev()
    jev.CONFIDENCE_FLOOR = float(j.get("confidence_floor", 0.55))


apply_jev()
app = FastAPI(title="未知资产画像 Harness MVP")
app.mount("/static", StaticFiles(directory=WEB), name="static")

JOBS: dict[str, dict] = {}  # 运行中的任务（含工作区，供实时证据下钻）


def silent_ws() -> Workspace:
    ws = Workspace(CATALOG)
    ws.record = False
    return ws


def default_mode() -> str:
    if CFG.get("provider") not in PROVIDERS:
        return "offline"
    return CFG.get("agent_mode") or ("autonomous" if CFG.get("provider") == "anthropic" else "hybrid")


@app.get("/")
def index():
    return FileResponse(WEB / "index.html")


@app.get("/api/state")
def state():
    c = json.loads(json.dumps(CFG))
    for k in PROVIDERS:
        (c.get(k) or {}).pop("api_key", None)
    groups: dict[str, list] = {}
    for s in OPS.values():
        groups.setdefault(s.group, []).append({"name": s.name, "description": s.description, "params": list(s.schema.get("properties", {}))})
    book = recipes.BOOK.all()
    return {
        "config": c, "default_mode": default_mode(),
        "has_key": {"anthropic": bool(SECRETS.get("anthropic") or os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")),
                    "openai": bool(SECRETS.get("openai") or os.environ.get("OPENAI_API_KEY")),
                    "deepseek": bool(SECRETS.get("deepseek") or os.environ.get("DEEPSEEK_API_KEY"))},
        "connectors": [CATALOG.connector(n).describe() for n in CATALOG.connectors_cfg],
        "connector_types": TYPE_DOC,
        "sources": CATALOG.sources,
        "views": {k: [{"source": d.get("source"), "steps": d["steps"]} for d in v] for k, v in CATALOG.views.items()},
        "ops": groups,
        "recipes": [{"name": k, "item": v.get("item"), "title": v.get("title"), "description": v.get("description", ""),
                     "custom": bool(v.get("custom")), "steps": v["steps"]} for k, v in book.items()],
        "review": {"status": REVIEW_STATUS, "dispositions": DISPOSITIONS,
                   "options": {"asset_type": list(jev.ASSET_TYPES), "level": list(jev.PRESETS["level"]["criteria"]),
                               "os": list(jev.PRESETS["os_family"]["criteria"]), "novelty": list(jev.NOVELTY)}},
    }


@app.get("/api/assets")
def assets():
    ws = silent_ws()
    run_steps(ws, recipes.BOOK.all()["discover_unknown"]["steps"], {}, step_label="d")
    unk = ws.tables["d_unknown"]
    out = []
    for r in unk.sort_values("events", ascending=False).itertuples():
        i = CATALOG.ip_info(r.ip)
        out.append({"ip": r.ip, "unit": i["unit"], "segment": i["segment_type"], "events": int(r.events),
                    "first_seen": str(r.first_seen)[:16], "last_seen": str(r.last_seen)[:16], "flag": "不在台账"})
    if "d_macchg" in ws.tables:
        for r in ws.tables["d_macchg"].itertuples():
            i = CATALOG.ip_info(r.ip)
            out.append({"ip": r.ip, "unit": i["unit"], "segment": i["segment_type"], "events": None, "first_seen": str(r.ts)[:16],
                        "last_seen": "", "flag": "MAC与台账不一致", "detail": f"台账 {r.mac_r} → 实测 {r.mac}"})
    if "d_retired" in ws.tables:
        for r in ws.tables["d_retired"].itertuples():
            i = CATALOG.ip_info(r.ip)
            out.append({"ip": r.ip, "unit": i["unit"], "segment": i["segment_type"], "events": int(r.events), "first_seen": str(r.first_seen)[:16],
                        "last_seen": str(r.last_seen)[:16], "flag": f"台账{r.status}仍活跃", "detail": f"{r.source} · {r.name} · 更新于 {str(r.updated_at)[:10]}"})
    last, rev = STORE.latest_by_ip(), STORE.latest_review_by_ip()
    for a in out:
        a["last"] = last.get(a["ip"])
        r = rev.get(a["ip"])
        a["review"] = {"status": r["status"], "disposition": r["disposition"]} if r else None
        if a.get("last"):
            j = STORE.job(a["last"]["job"]) or {}
            prof = j.get("profile") or {}
            a["tags"] = present.build_tags(prof, _latest_jev_decisions(j.get("events") or []))
        else:
            a["tags"] = []
    return {"assets": out, "ledger_size": len(CATALOG.load_kind("ledger"))}


class AnalyzeReq(BaseModel):
    ip: str | None = None
    mode: str = "auto"  # auto | offline | autonomous | hybrid
    question: str | None = None


def _features_of(ws: Workspace) -> dict | None:
    for e in reversed(ws.evidence):
        if e.op == "jev_decide":
            return e.data.get("features")
    return None


def _latest_jev_decisions(events: list[dict] | None) -> dict:
    for e in reversed(events or []):
        if e.get("type") == "jev":
            return e.get("decisions") or {}
    return {}


def _wrap_profile(job: dict) -> dict | None:
    p = job.get("profile")
    if not p:
        return None
    return present.build_profile_view(p, job.get("evidence") or [], _latest_jev_decisions(job.get("events")))


def _run_job(job: dict, mode: str):
    ws = Workspace(CATALOG)
    job["ws"] = ws

    def emit(ev: dict):
        ev["t"] = round(time.time() - job["t0"], 2)
        job["events"].append(ev)

    ws.on_evidence = lambda e: emit({"type": "evidence", "id": e.id, "op": e.op, "summary": e.summary, "step": e.step})
    emit({"type": "start", "mode": mode, "ip": job.get("ip"), "jev": jev.JEV_BACKEND.name, "provider": CFG.get("provider")})
    if mode == "offline":
        res = agent.safe_run(agent.run_offline_agent, ws, job["ip"], emit=emit)
    else:
        try:
            prov = make_provider(runtime_cfg())
        except Exception as e:  # noqa: BLE001
            prov = None
            emit({"type": "error", "text": f"模型初始化失败：{e}"})
        if prov is None:
            res = None
        elif mode == "hybrid" and not job.get("question"):
            res = agent.safe_run(agent.run_hybrid_agent, ws, prov, job["ip"], emit=emit)
        else:
            res = agent.safe_run(agent.run_llm_agent, ws, prov, job.get("ip"), emit=emit, question=job.get("question"))
    if res and "answer" in res:
        job["answer"] = res["answer"]
    elif res:
        job["profile"] = res
        emit({"type": "profile", "risk": res["risk"]})
    job["status"] = "done" if res else "failed"
    emit({"type": "done", "status": job["status"]})
    evid = [{"id": e.id, "op": e.op, "step": e.step, "summary": e.summary, "args": e.args, "data": e.data} for e in ws.evidence]
    STORE.save_job(job, evid, _features_of(ws))


@app.post("/api/analyze")
def analyze(req: AnalyzeReq):
    mode = default_mode() if req.mode == "auto" else req.mode
    if mode != "offline" and CFG.get("provider") not in PROVIDERS:
        raise HTTPException(400, "当前未配置 LLM（设置里选择 Claude / DeepSeek / OpenAI 兼容）")
    if req.question and mode == "offline":
        raise HTTPException(400, "自由提问需要配置 LLM")
    if not req.question and not req.ip:
        raise HTTPException(400, "需要 ip")
    jid = uuid.uuid4().hex[:8]
    job = {"id": jid, "ip": req.ip, "question": req.question, "mode": mode, "events": [], "status": "running", "t0": time.time()}
    JOBS[jid] = job
    threading.Thread(target=_run_job, args=(job, mode), daemon=True).start()
    return {"job": jid, "mode": mode}


@app.get("/api/jobs/{jid}/stream")
async def stream(jid: str):
    job = JOBS.get(jid)
    if not job:
        raise HTTPException(404)

    async def gen():
        i = 0
        while True:
            evs = job["events"]
            while i < len(evs):
                yield f"data: {json.dumps(evs[i], ensure_ascii=False, default=str)}\n\n"
                i += 1
            if job["status"] != "running" and i >= len(job["events"]):
                break
            await asyncio.sleep(0.15)

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})


@app.get("/api/jobs")
def jobs():
    running = [{"id": j["id"], "ip": j.get("ip"), "question": j.get("question"), "mode": j["mode"], "status": "running",
                "created": time.strftime("%m-%d %H:%M", time.localtime(j["t0"])), "risk": None}
               for j in JOBS.values() if j["status"] == "running"]
    return running + STORE.jobs()


@app.get("/api/jobs/{jid}")
def job_detail(jid: str):
    j = STORE.job(jid)
    if j:
        evid = [{k: e[k] for k in ("id", "op", "step", "summary", "args")} for e in j["evidence"] or []]
        wrapped = dict(j)
        wrapped["profile"] = _wrap_profile({"profile": j.get("profile"), "evidence": j.get("evidence") or [], "events": j.get("events") or []})
        return {"id": jid, "ip": j["ip"], "mode": j["mode"], "status": j["status"], "profile": wrapped["profile"], "answer": j["answer"],
                "question": j["question"], "evidence": evid, "events": j["events"] or [], "reviews": STORE.reviews(j["ip"]) if j["ip"] else []}
    j = JOBS.get(jid)
    if not j:
        raise HTTPException(404)
    ws: Workspace = j.get("ws")
    evid_full = [{"id": e.id, "op": e.op, "step": e.step, "summary": e.summary, "args": e.args, "data": e.data} for e in (ws.evidence if ws else [])]
    evid = [{k: e[k] for k in ("id", "op", "step", "summary", "args")} for e in evid_full]
    wrapped = dict(j)
    wrapped["profile"] = _wrap_profile({"profile": j.get("profile"), "evidence": evid_full, "events": j.get("events") or []})
    return {"id": jid, "ip": j.get("ip"), "mode": j["mode"], "status": j["status"], "profile": wrapped["profile"],
            "answer": j.get("answer"), "question": j.get("question"), "evidence": evid, "events": j["events"], "reviews": []}


@app.get("/api/jobs/{jid}/evidence/{eid}")
def evidence(jid: str, eid: str):
    j = STORE.job(jid)
    if j:
        for e in j["evidence"] or []:
            if e["id"] == eid:
                return e
    jj = JOBS.get(jid)
    ws: Workspace = jj.get("ws") if jj else None
    e = ws.get_evidence(eid) if ws else None
    if not e:
        raise HTTPException(404)
    return json.loads(json.dumps({"id": e.id, "op": e.op, "step": e.step, "args": e.args, "summary": e.summary, "data": e.data},
                                 ensure_ascii=False, default=str))


@app.get("/api/viz/{ip}")
def viz(ip: str):
    """图表数据（只读计算，不进入证据链）。"""
    ws = silent_ws()
    s = CATALOG.load_kind("session")
    call_op(ws, "filter", {"input": ws.put(s, "s"), "where": [{"col": "src_ip", "op": "==", "value": ip}], "as": "o"})
    call_op(ws, "filter", {"input": "$s", "where": [{"col": "dst_ip", "op": "==", "value": ip}], "as": "i"})
    call_op(ws, "concat", {"inputs": ["$o", "$i"], "columns": [["ts"], ["ts"]], "rename_to": ["ts"], "as": "all"})
    tp = call_op(ws, "time_profile", {"input": "$all"})
    call_op(ws, "build_graph", {"input": "$s", "as": "g"})
    ego = call_op(ws, "graph_ego", {"graph": "$g", "node": ip, "radius": 1, "max_nodes": 36})
    ledger = CATALOG.load_kind("ledger")
    ledger_map = {str(r.ip): str(r.asset_type) for r in ledger.itertuples() if pd.notna(r.asset_type)}
    for n in ego.get("nodes", []):
        n["level"] = CATALOG.ip_unit(n["id"])[1]
        n["asset_type"] = ledger_map.get(n["id"], "未知类型")
    call_op(ws, "derive", {"input": "$o", "column": "peer_unit", "fn": "ip_unit", "args": {"col": "dst_ip"}, "as": "o2"})
    call_op(ws, "group_agg", {"input": "$o2", "by": ["dst_ip", "peer_unit"], "aggs": {"sessions": "count:ts"}, "as": "g2"})
    top = call_op(ws, "top_n", {"input": "$g2", "by": "sessions", "n": 10})
    call_op(ws, "derive", {"input": "$i", "column": "peer_unit", "fn": "ip_unit", "args": {"col": "src_ip"}, "as": "i2"})
    call_op(ws, "group_agg", {"input": "$i2", "by": ["src_ip", "peer_unit"], "aggs": {"sessions": "count:ts"}, "as": "g3"})
    top_in = call_op(ws, "top_n", {"input": "$g3", "by": "sessions", "n": 10})
    outbound = ws.table("o").sort_values("ts")
    frames = []
    step = max(1, len(outbound) // 40) if len(outbound) else 1
    for idx in range(0, len(outbound), step):
        sub = outbound.iloc[: idx + step]
        if sub.empty:
            continue
        call_op(ws, "build_graph", {"input": ws.put(sub[["src_ip", "dst_ip"]].copy(), f"t{idx}"), "as": f"g{idx}"})
        frame = call_op(ws, "graph_ego", {"graph": f"$g{idx}", "node": ip, "radius": 1, "max_nodes": 36})
        for n in frame.get("nodes", []):
            n["level"] = CATALOG.ip_unit(n["id"])[1]
            n["asset_type"] = ledger_map.get(n["id"], "未知类型")
        frames.append({"time": str(sub["ts"].max()), "ego": frame})
    if not frames and len(ego.get("nodes", [])):
        frames.append({"time": str(outbound["ts"].max() if len(outbound) else ""), "ego": ego})
    return {"heatmap": tp.get("heatmap_weekday_hour"),
            "time": {k: tp.get(k) for k in ("worktime_ratio", "night_ratio", "hour_coverage", "first_seen", "last_seen")},
            "ego": ego, "ego_frames": frames, "out_top": top["preview"], "in_top": top_in["preview"],
            "ipinfo": CATALOG.ip_info(ip), "levels": CATALOG.levels()}


# ---------------- 人工研判 ----------------
class ReviewReq(BaseModel):
    ip: str
    job_id: str
    status: str
    disposition: str = ""
    corrected: dict = {}
    note: str = ""
    analyst: str = ""


@app.post("/api/reviews")
def add_review(r: ReviewReq):
    if r.status not in REVIEW_STATUS:
        raise HTTPException(400, f"status 必须是 {REVIEW_STATUS}")
    STORE.add_review(r.ip, r.job_id, r.status, r.disposition, {k: v for k, v in r.corrected.items() if v}, r.note, r.analyst)
    return {"ok": True, "reviews": STORE.reviews(r.ip)}


@app.get("/api/reviews")
def list_reviews(ip: str | None = None):
    return STORE.reviews(ip)


@app.get("/api/ledger/pending.csv", response_class=PlainTextResponse)
def ledger_pending():
    """研判结论为"纳入台账"的资产 → 待登记清单（交台账管理员导入；本系统对台账只读）。"""
    import csv
    import io
    arp = CATALOG.load_kind("arp") if "arp" in CATALOG.views else None
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["IP", "MAC(最近观测)", "建议资产类型", "建议OS", "归属单位", "网段用途", "首见", "研判人", "研判时间", "备注", "画像任务"])
    for ip, r in STORE.latest_review_by_ip().items():
        if r["disposition"] != "纳入台账" or r["status"] != "已确认":
            continue
        j = STORE.job(r["job_id"]) or {}
        a = ((j.get("profile") or {}).get("attributes")) or {}
        val = lambda k: (r["corrected"] or {}).get(k) or (a.get(k) or {}).get("value", "")  # noqa: E731
        mac = ""
        if arp is not None:
            m = arp[arp["ip"] == ip].sort_values("ts")
            mac = m["mac"].iloc[-1] if len(m) else ""
        i = CATALOG.ip_info(ip)
        fs = next((m["value"] for m in (j.get("profile") or {}).get("metrics", []) if "首见" in m["name"]), "")
        w.writerow([ip, mac, val("asset_type"), val("os"), i["unit"], i["segment_type"], fs, r["analyst"], r["time"], r["note"], r["job_id"]])
    return buf.getvalue()


@app.get("/api/ledger/quality")
def ledger_quality():
    ws = silent_ws()
    return recipes.run_recipe(ws, "ledger_quality")


@app.get("/api/labels.jsonl", response_class=PlainTextResponse)
def labels():
    return "\n".join(json.dumps(x, ensure_ascii=False, default=str) for x in STORE.labels())


# ---------------- 连接器 / 数据源接入 ----------------
class ConnReq(BaseModel):
    name: str
    config: dict


@app.post("/api/connectors/test")
def test_connector(req: ConnReq):
    try:
        objs = make_connector(req.name, req.config).list_objects()
        return {"ok": True, "objects": objs[:100]}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}


@app.post("/api/connectors")
def add_connector(req: ConnReq):
    try:
        CATALOG.add_connector(req.name, req.config)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, str(e))
    return {"ok": True}


@app.get("/api/connectors/{name}/objects")
def connector_objects(name: str):
    try:
        return {"objects": CATALOG.connector(name).list_objects()[:200]}
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, f"{type(e).__name__}: {e}")


class SourceReq(BaseModel):
    name: str
    connector: str
    object: str
    desc: str = ""


@app.post("/api/sources")
def add_source(req: SourceReq):
    ws = silent_ws()
    call_op(ws, "register_source", req.model_dump())
    sn = call_op(ws, "sniff_source", {"source": req.name})
    return {"ok": True, "sniff": sn}


# ---------------- 配置 ----------------
class CfgReq(BaseModel):
    provider: str | None = None
    agent_mode: str | None = None
    anthropic: dict | None = None
    openai: dict | None = None
    deepseek: dict | None = None
    jev: dict | None = None
    secrets: dict | None = None
    persist: bool = True


@app.post("/api/config")
def set_cfg(req: CfgReq):
    for k in ("provider", "agent_mode", "anthropic", "openai", "deepseek", "jev"):
        v = getattr(req, k)
        if v is None:
            continue
        if isinstance(v, dict):
            for kk, vv in v.items():
                if kk == "api_key":
                    continue
                if isinstance(vv, dict):
                    CFG.setdefault(k, {}).setdefault(kk, {}).update(vv)
                else:
                    CFG.setdefault(k, {})[kk] = vv
        else:
            CFG[k] = v
    new_secret = False
    for k, v in (req.secrets or {}).items():
        if v:
            SECRETS[k] = v
            new_secret = True
    if new_secret:  # 固化到本地密钥文件（已在 .gitignore，权限 600）
        _sp.write_text(yaml.safe_dump(SECRETS, allow_unicode=True))
        os.chmod(_sp, 0o600)
    if req.persist:
        (CFG_DIR / "llm.yaml").write_text(yaml.safe_dump(CFG, allow_unicode=True, sort_keys=False))
    apply_jev()
    return state()


@app.get("/api/llm/models")
def llm_models(provider: str | None = None):
    """列出当前 OpenAI 兼容网关（DeepSeek/OpenAI）上可用的模型 ID，用于核对模型名。"""
    kind = provider or CFG.get("provider")
    if kind not in ("deepseek", "openai"):
        raise HTTPException(400, "仅支持 OpenAI 兼容接口（deepseek / openai）")
    c = runtime_cfg().get(kind, {})
    from openai import OpenAI
    try:
        ids = sorted(m.id for m in OpenAI(base_url=c.get("base_url") or None, api_key=c.get("api_key") or "EMPTY", timeout=20).models.list())
    except Exception as e:  # noqa: BLE001
        raise HTTPException(502, f"{type(e).__name__}: {e}")
    return {"provider": kind, "configured": c.get("model"), "models": ids, "configured_available": c.get("model") in ids}


@app.post("/api/llm/probe")
def llm_probe(per_tool: bool = False):
    """连接诊断：纯对话 → 全部工具 →（可选）逐个工具，返回网关原始报错，定位请求格式问题。"""
    kind = CFG.get("provider")
    if kind not in ("deepseek", "openai"):
        raise HTTPException(400, "仅支持 OpenAI 兼容接口")
    from openai import OpenAI
    from .llm import sanitize_schema
    c = runtime_cfg()[kind]
    cli = OpenAI(base_url=c.get("base_url") or None, api_key=c.get("api_key") or "EMPTY", timeout=60)
    tools = [{"type": "function", "function": {"name": t["name"], "description": t["description"][:1000],
                                               "parameters": sanitize_schema(t["schema"])}} for t in agent.tool_specs()]
    msgs = [{"role": "user", "content": "回复 OK"}]

    def run(label, **kw):
        t0 = time.time()
        try:
            r = cli.chat.completions.create(model=c["model"], messages=msgs, max_tokens=16, **kw)
            return {"case": label, "ok": True, "ms": int((time.time() - t0) * 1000), "finish": r.choices[0].finish_reason}
        except Exception as e:  # noqa: BLE001
            body = getattr(getattr(e, "response", None), "text", "")
            return {"case": label, "ok": False, "error": f"{type(e).__name__}: {e}", "body": body[:500]}

    out = [run("纯对话"), run(f"全部 {len(tools)} 个工具", tools=tools)]
    if per_tool or not out[1]["ok"]:
        out += [r for r in (run("单工具 " + t["function"]["name"], tools=[t]) for t in tools) if not r["ok"]]
    return {"model": c["model"], "results": out}


@app.post("/api/jev/test")
def jev_test(all_presets: bool = False):
    """用一个固定样例测试当前 Jev 后端是否可用。"""
    ws = silent_ws()
    t0 = time.time()
    r = call_op(ws, "jev_decide", {"state": "连通性测试：某 IP 开放 443 端口，被 30 个源访问，7×24 在线",
                                   "features": {"open_ports": [443], "uniq_src": 30, "hour_coverage": 0.95, "inbound_sessions": 900,
                                                "outbound_sessions": 20},
                                   "presets": list(jev.PRESETS) if all_presets else ["asset_type", "c2_beacon"]})
    return {"backend": r["backend"], "ms": int((time.time() - t0) * 1000), "decisions": r["decisions"]}


@app.post("/api/reset_views")
def reset_views():
    """恢复初始视图（删除 Agent 自组装的视图与自定义配方），便于重新演示自组装。"""
    shutil.copy(CFG_DIR / "catalog.base.yaml", CFG_DIR / "catalog.yaml")
    global CATALOG
    CATALOG = Catalog(DATA, CFG_DIR / "catalog.yaml", ROOT / "recipes")
    for p in (ROOT / "recipes" / "custom").glob("*.yaml"):
        p.unlink()
    return {"ok": True}


@app.get("/api/eval")
def evaluate():
    truth = json.loads((DATA / "_ground_truth.json").read_text())
    last = STORE.latest_by_ip()
    rows = []
    for ip, t in truth.items():
        l = last.get(ip)
        p = (STORE.job(l["job"]) or {}).get("profile") if l else None
        rows.append({"ip": ip, "truth": t, "pred": None if not p else {
            "类型": p["attributes"]["asset_type"]["value"], "层级": p["attributes"]["level"]["value"],
            "OS": p["attributes"]["os"]["value"], "新旧": p["attributes"]["novelty"]["value"],
            "风险": p["risk"]["level"], "分数": p["risk"]["score"], "mode": (STORE.job(l["job"]) or {}).get("mode")}})
    return rows
