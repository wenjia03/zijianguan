"""【真实模型】配方消融实验：删除 1.1–2.7 的全部分析配方，看 Agent 能否只用原语完成刻画，并与"完整配方"对比。
会产生真实调用费用，不在常规测试中运行：  .venv/bin/python tests/live_no_recipes.py
"""
import collections
import json
import shutil
import sys
import time
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _fixtures import C2_HOST, CENTER_SHADOW, TRUTH, run_dir  # noqa: E402
from zjg import agent, jev, profile, recipes  # noqa: E402,F401
from zjg.llm import make_provider  # noqa: E402
from zjg.ops import Catalog, Workspace  # noqa: E402

BASE = Path("/tmp/live_nr")  # 工作数据副本
RES = run_dir("recipe_ablation")
shutil.rmtree(BASE, ignore_errors=True)
(BASE / "config").mkdir(parents=True)
shutil.copytree(ROOT / "data/raw", BASE / "raw", ignore=shutil.ignore_patterns("_ground_truth.json"))
shutil.copy(ROOT / "config/catalog.base.yaml", BASE / "config/catalog.yaml")

# 两种条件共用：预先装好 dhcp/dns 视图（只考察"有无配方"一个变量）
cat0 = Catalog(BASE / "raw", BASE / "config/catalog.yaml", ROOT / "recipes")
ws0 = Workspace(cat0)
for kind, src in (("dhcp", "dhcp_ipam"), ("dns", "dns_syslog")):
    agent._auto_view(ws0, lambda e: None, src, kind)

full = yaml.safe_load((ROOT / "recipes/builtin.yaml").read_text())["recipes"]
KEEP = ("discover_unknown", "ledger_quality")
(BASE / "full.yaml").write_text(yaml.safe_dump({"recipes": full}, allow_unicode=True))
(BASE / "none.yaml").write_text(yaml.safe_dump({"recipes": {k: v for k, v in full.items() if k in KEEP}}, allow_unicode=True))
print("删除的配方:", [k for k in full if k not in KEEP])

cfg = yaml.safe_load((ROOT / "config/llm.yaml").read_text())
sec = yaml.safe_load((ROOT / "config/secrets.yaml").read_text()) or {}
for k, v in sec.items():
    if k in cfg and isinstance(cfg[k], dict):
        cfg[k]["api_key"] = v
jev.JEV_BACKEND = jev.SystemOneJev("https://emrank.tech/v1", "cloudflare/clef", sec.get("jev", ""), timeout=30)
print(f"模型: {cfg['provider']} / {cfg[cfg['provider']]['model']} · Jev: emrank cloudflare/clef")

KEYS = {"asset_type": "类型", "level": "层级", "novelty": "新旧"}


def hit(k, pred, t):
    tv = t[KEYS[k]]
    if k == "asset_type":
        return any(x and (x in pred or pred in x) for x in tv.replace("(", "/").replace(")", "").split("/"))
    return pred.replace("未知资产", "") == tv.replace("未知资产", "") or pred == tv


rows = []
CONDS = sys.argv[1].split(",") if len(sys.argv) > 1 else ["完整配方", "删除分析配方"]
IPS = sys.argv[2].split(",") if len(sys.argv) > 2 else [C2_HOST, CENTER_SHADOW]
for cond in CONDS:
    for ip in IPS:
        recipes.BOOK = recipes.RecipeBook(BASE / ("full.yaml" if cond == "完整配方" else "none.yaml"), BASE / f"custom_{cond}")
        cat = Catalog(BASE / "raw", BASE / "config/catalog.yaml", ROOT / "recipes")
        ws, evs = Workspace(cat), []
        t0 = time.time()
        p = agent.safe_run(agent.run_llm_agent, ws, make_provider(cfg), ip, emit=evs.append)
        calls = [e["name"] for e in evs if e["type"] == "tool_call"]
        use = [e for e in evs if e["type"] == "usage"]
        t = TRUTH[ip]
        r = {"条件": cond, "IP": ip, "完成方式": ("兜底" if p and p.get("provenance") else "模型提交") if p else "失败",
             "轮数": len(use), "工具调用": len(calls), "报错": sum(1 for e in evs if e["type"] == "tool_result" and not e["ok"]),
             "校验打回": sum(1 for e in evs if e["type"] == "validator"),
             "累计输入token": use[-1]["in"] if use else 0, "耗时s": round(time.time() - t0),
             "治理器": [e["action"] for e in evs if e["type"] == "governor" and e["action"] not in ("compact",)],
             "原语使用": dict(collections.Counter(calls).most_common(8))}
        if p:
            a = p["attributes"]
            r.update({f"{KEYS[k]}": f"{a[k]['value']}{'✓' if hit(k, a[k]['value'], t) else '✗'}" for k in KEYS})
            r["风险"] = f"{p['risk']['level']}{p['risk']['score']}（真值{t['风险']}）"
            r["通联高/中危项"] = [c["item"] for c in p["communication"] if c["severity"] in ("high", "medium")]
            r["provenance"] = p.get("provenance", "")
        r["打回原因"] = [x[:90] for e in evs if e["type"] == "validator" for x in (e.get("errors") or [])][:8]
        (RES / f"events_{cond}_{ip}.json").write_text(json.dumps(evs, ensure_ascii=False, default=str))
        rows.append(r)
        print(json.dumps(r, ensure_ascii=False))

(RES / "result.json").write_text(json.dumps(rows, ensure_ascii=False, indent=1))
print("\n===== 汇总 =====")
for r in rows:
    print(f"{r['条件']:6s} {r['IP']:11s} {r['完成方式']:4s} 轮数{r['轮数']:3d} 调用{r['工具调用']:3d} 报错{r['报错']:2d} 打回{r['校验打回']} "
          f"输入{r['累计输入token']:>9,} | {r.get('类型')} {r.get('层级')} {r.get('新旧')} | {r.get('风险')} | 治理器{r['治理器']}")
