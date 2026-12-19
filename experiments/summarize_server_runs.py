"""汇总 experiments/2026-11-25_deepseek_server_runs 中当前拓扑（data/raw/_ground_truth.json）下的真实运行，与真值比对。"""
import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TRUTH = json.loads((ROOT / "data/raw/_ground_truth.json").read_text())
rows = json.loads((Path(__file__).parent / "2026-11-25_deepseek_server_runs/index.json").read_text())


def ok(k, pred, t):
    tv = t[{"asset_type": "类型", "level": "层级", "novelty": "新旧"}[k]]
    if k == "asset_type":
        return any(x and (x in pred or pred in x) for x in tv.replace("(", "/").replace(")", "").split("/"))
    return pred == tv or pred.replace("未知资产", "") == tv.replace("未知资产", "")


cur = [r for r in rows if r["db"] == "app.db" and r["ip"] in TRUTH]
by = defaultdict(list)
for r in cur:
    if r["provenance"]:
        src = "兜底" if r["rounds"] else "兜底(服务不可用)"
    else:
        src = "模型提交" if r["status"] == "done" else "失败"
    by[src].append(r)
print(f"当前拓扑真实运行 {len(cur)} 次：" + "，".join(f"{k} {len(v)}" for k, v in by.items()))
ms = by.get("模型提交", [])
hit = {k: sum(ok(k, r["attributes"].get(k, ""), TRUTH[r["ip"]]) for r in ms) for k in ("asset_type", "level", "novelty")}
print(f"模型自行提交的 {len(ms)} 次：" + "，".join(f"{k} {v}/{len(ms)}" for k, v in hit.items()))
import statistics as st
print(f"  轮数 中位 {st.median(r['rounds'] for r in ms)}（{min(r['rounds'] for r in ms)}–{max(r['rounds'] for r in ms)}）；"
      f"累计输入 中位 {st.median(r['input_tokens'] for r in ms):,.0f} token")
print("\n| IP | 场景真值（类型/层级/新旧/风险） | 运行次数 | 模型提交 | 类型 | 层级 | 新旧 | 风险 |")
print("|---|---|---|---|---|---|---|---|")
for ip, t in TRUTH.items():
    rs = [r for r in cur if r["ip"] == ip]
    m = [r for r in rs if not r["provenance"] and r["status"] == "done"]
    f = lambda k: f"{sum(ok(k, r['attributes'].get(k, ''), t) for r in m)}/{len(m)}" if m else "—"  # noqa: E731
    print(f"| {ip} | {t['类型']}/{t['层级']}/{t['新旧']}/{t['风险']} | {len(rs)} | {len(m)} | {f('asset_type')} | {f('level')} | {f('novelty')} | "
          f"{'、'.join(r['risk'] or '-' for r in m) or '—'} |")
