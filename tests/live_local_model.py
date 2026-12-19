"""【本地模型】评测：LM Studio 等 OpenAI 兼容本地服务上的小模型能否胜任本任务。
    .venv/bin/python tests/live_local_model.py [base_url] [model] [context_window]
默认 http://127.0.0.1:1234/v1  google/gemma-4-e4b  32768；Jev 用离线启发式（只考察规划模型本身，全链路离线）。
"""
import json
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _fixtures import C2_HOST, CENTER_SHADOW, SPOOF_HOST, TRUTH, run_dir  # noqa: E402
from zjg import agent, jev, profile, recipes  # noqa: E402,F401
from zjg.llm import OpenAICompatProvider, sanitize_schema  # noqa: E402
from zjg.ops import Catalog, Workspace  # noqa: E402

BASE_URL = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:1234/v1"
MODEL = sys.argv[2] if len(sys.argv) > 2 else "google/gemma-4-e4b"
CTX = int(sys.argv[3]) if len(sys.argv) > 3 else 32768
OUT = Path("/tmp/live_local")  # 工作数据副本（可丢弃）
RES = run_dir("local_" + MODEL.split("/")[-1])  # 结果与事件日志（持久保存）
shutil.rmtree(OUT, ignore_errors=True)
(OUT / "config").mkdir(parents=True)
shutil.copytree(ROOT / "data/raw", OUT / "raw", ignore=shutil.ignore_patterns("_ground_truth.json"))
shutil.copy(ROOT / "config/catalog.base.yaml", OUT / "config/catalog.yaml")
recipes.BOOK = recipes.RecipeBook(ROOT / "recipes/builtin.yaml", OUT / "custom")
cat = Catalog(OUT / "raw", OUT / "config/catalog.yaml", ROOT / "recipes")
ws0 = Workspace(cat)
for kind, src in (("dhcp", "dhcp_ipam"), ("dns", "dns_syslog")):  # 预装视图，只考察刻画能力
    agent._auto_view(ws0, lambda e: None, src, kind)
jev.JEV_BACKEND = jev.HeuristicJev()


def prov(**kw):
    return OpenAICompatProvider(MODEL, base_url=BASE_URL, api_key="lm-studio", temperature=0.2, max_tokens=4000,
                                context_window=CTX, timeout=600, **kw)


RESULT = {"model": MODEL, "context_window": CTX}
print(f"模型 {MODEL} @ {BASE_URL} · 上下文 {CTX}")

# ---------- 1. 连通与工具定义 ----------
print("\n== 1. 连通 / 工具定义 / 速度")
p = prov()
tools = [{"type": "function", "function": {"name": t["name"], "description": t["description"][:1000],
                                           "parameters": sanitize_schema(t["schema"])}} for t in agent.tool_specs()]
t0 = time.time()
r = p.client.chat.completions.create(model=MODEL, messages=[{"role": "user", "content": "用 100 字介绍资产台账的作用。"}], max_tokens=300)
dt = time.time() - t0
speed = (r.usage.completion_tokens or 0) / dt
print(f"  纯对话 ✓  {r.usage.completion_tokens} token / {dt:.1f}s ≈ {speed:.1f} token/s")
t0 = time.time()
r = p.client.chat.completions.create(model=MODEL, messages=[{"role": "user", "content": "列出数据源"}], tools=tools, max_tokens=200)
m = r.choices[0].message
print(f"  33 个工具定义 ✓  prompt {r.usage.prompt_tokens} token，首轮 {time.time() - t0:.1f}s；"
      f"返回工具调用：{[tc.function.name for tc in (m.tool_calls or [])] or '无（文本：' + (m.content or '')[:60] + '）'}")
RESULT.update(speed_tok_s=round(speed, 1), tools_prompt_tokens=r.usage.prompt_tokens)


def run(label, fn):
    ws, evs = Workspace(cat), []
    t0 = time.time()
    res = agent.safe_run(fn, ws, emit=evs.append)
    calls = [e["name"] for e in evs if e["type"] == "tool_call"]
    errs = [str(e["result"])[:120] for e in evs if e["type"] == "tool_result" and not e["ok"]]
    use = [e for e in evs if e["type"] == "usage"]
    gov = [e["action"] for e in evs if e["type"] == "governor" and e["action"] != "compact"]
    comp = sum(1 for e in evs if e["type"] == "governor" and e["action"] == "compact")
    val = [x[:100] for e in evs if e["type"] == "validator" for x in (e.get("errors") or [])]
    out = {"轮数": len(use), "工具调用": len(calls), "报错": len(errs), "校验打回": len(val), "治理器": gov, "上下文压缩": comp,
           "累计输入": use[-1]["in"] if use else 0, "耗时s": round(time.time() - t0)}
    print(f"\n== {label}：{out}")
    print("  调用:", " → ".join(calls[:40]) + (" …" if len(calls) > 40 else ""))
    for e in errs[:4]:
        print("  报错:", e)
    for v in val[:4]:
        print("  打回:", v)
    (RES / f"events_{label}.json").write_text(json.dumps(evs, ensure_ascii=False, default=str))
    return res, out


def judge(p_, ip):
    t = TRUTH[ip]
    if not p_ or "attributes" not in p_:
        return {"结果": "无画像"}
    a = p_["attributes"]
    ok = lambda k, tk: a[k]["value"] == t[tk] or (tk == "类型" and any(x and (x in a[k]["value"] or a[k]["value"] in x)  # noqa: E731
                                                                     for x in t[tk].replace("(", "/").replace(")", "").split("/"))) \
        or (tk == "新旧" and a[k]["value"].replace("未知资产", "") == t[tk])
    return {"来源": "兜底" if p_.get("provenance") else "模型提交", "类型": f"{a['asset_type']['value']}{'✓' if ok('asset_type', '类型') else '✗'}",
            "层级": f"{a['level']['value']}{'✓' if ok('level', '层级') else '✗'}", "新旧": f"{a['novelty']['value']}{'✓' if ok('novelty', '新旧') else '✗'}",
            "风险": f"{p_['risk']['level']}{p_['risk']['score']}（真值{t['风险']}）"}


# ---------- 2. 最小工具往返 ----------
res, o = run("2_最小往返", lambda ws, emit: agent.run_llm_agent(ws, prov(), None, emit,
             question="当前有哪些数据源？只调用 list_sources 一次，然后用一句话回答。"))
print("  回答:", (res or {}).get("answer", "")[:200].replace("\n", " "))
RESULT["roundtrip"] = {**o, "answer": (res or {}).get("answer", "")[:200]}

# ---------- 3. Gemma 作为 Jev（LLM-as-Jev） ----------
print("\n== 3. LLM-as-Jev（9 个预置问题）")
jj = jev.LLMJev(lambda: prov())
qs = [{"id": k, **v} for k, v in jev.PRESETS.items()]
qs = [dict(q, criteria=jev.level_criteria(cat.levels())) if q["id"] == "level" else q for q in qs]
jres = {}
for ip in (C2_HOST, CENTER_SHADOW, SPOOF_HOST):
    ws = Workspace(cat)
    R = {n: recipes.run_recipe(ws, n, {"ip": ip})["results"] for n in agent.ITEMS}
    f, _ = agent.extract_features(ws, ip, R)
    t0 = time.time()
    try:
        d = jev.finalize(jj.decide(f"资产 {ip}", f, qs))
        jres[ip] = {k: (v.get("answer"), round(v.get("confidence") or 0, 2)) for k, v in d.items()}
        bad = [k for k, v in d.items() if v.get("note")]
        print(f"  {ip} {time.time() - t0:.1f}s 解析失败项 {bad} → {jres[ip]}")
    except Exception as e:  # noqa: BLE001
        jres[ip] = {"error": str(e)[:150]}
        print(f"  {ip} 失败：{str(e)[:150]}")
    print(f"    真值：{TRUTH[ip]['类型']}/{TRUTH[ip]['层级']}/{TRUTH[ip]['新旧']}")
RESULT["llm_as_jev"] = jres

# ---------- 4. 混合模式 ----------
RESULT["hybrid"] = {}
for ip in (C2_HOST, CENTER_SHADOW):
    res, o = run(f"4_混合_{ip}", lambda ws, emit, ip=ip: agent.run_hybrid_agent(ws, prov(), ip, emit))
    j = judge(res, ip)
    print("  判定:", j)
    RESULT["hybrid"][ip] = {**o, **j}

# ---------- 5. 自主模式 ----------
res, o = run(f"5_自主_{C2_HOST}", lambda ws, emit: agent.run_llm_agent(ws, prov(), C2_HOST, emit))
j = judge(res, C2_HOST)
print("  判定:", j)
RESULT["autonomous"] = {C2_HOST: {**o, **j}}

(RES / "result.json").write_text(json.dumps(RESULT, ensure_ascii=False, indent=1))
print("\n结果已保存", RES / "result.json")
