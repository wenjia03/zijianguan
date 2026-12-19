"""【真实模型】自组装能力测试：不给正则/字段提示，让 Agent 自己
  任务1 接入：补齐缺失的 dhcp / dns 视图；发现一个未登记的新格式日志（CEF 防火墙归档），登记并接成 session 视图；
  任务2 沉淀：完成一个新分析（凌晨向境外外联 Top5），保存为配方并运行。
结果由脚本与生成器真值逐项比对（不看模型自述）。会产生真实调用费用，不在常规测试中运行：
    .venv/bin/python tests/live_self_assembly.py
"""
import ipaddress
import json
import random
import shutil
import sys
import time
import xml.etree.ElementTree as ET
from datetime import timedelta
from pathlib import Path

import pandas as pd
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from zjg import agent, jev, profile, recipes  # noqa: E402,F401
from zjg.datagen import START, UNIT_PREFIX  # noqa: E402
from zjg.llm import make_provider  # noqa: E402
from zjg.ops import Catalog, Workspace  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _fixtures import run_dir  # noqa: E402
RES = run_dir("self_assembly")

BASE = Path("/tmp/live_sa")
shutil.rmtree(BASE, ignore_errors=True)
(BASE / "config").mkdir(parents=True)
shutil.copytree(ROOT / "data/raw", BASE / "raw", ignore=shutil.ignore_patterns("_ground_truth.json"))
shutil.copy(ROOT / "config/catalog.base.yaml", BASE / "config/catalog.yaml")

# ---------- 准备一份"从没见过"的格式：CEF 防火墙历史归档（观测窗口之前 7 天，与现有会话不重叠） ----------
rng = random.Random(7)
rows, lines = [], []
terms = [f"{p}.8.{i}" for p in UNIT_PREFIX.values() for i in range(10, 20)]
for k in range(1500):
    ts = START - timedelta(days=7) + timedelta(seconds=rng.uniform(0, 7 * 86400 - 60))
    src = rng.choice(terms)
    dst = rng.choice(["203.0.113.5", "198.51.100.23", "192.0.2.80", f"{list(UNIT_PREFIX.values())[0].split('.')[0]}.1.1.10"])
    dpt, spt = rng.choice([443, 443, 80, 8443]), rng.randint(1025, 65000)
    out_b, in_b = rng.randint(300, 9000), rng.randint(500, 90000)
    act = "allow" if rng.random() > 0.05 else "deny"
    rt = int(ts.timestamp() * 1000)
    rows.append(dict(ts=ts.replace(microsecond=0), src_ip=src, dst_ip=dst, dst_port=dpt, bytes_up=out_b, bytes_down=in_b))
    lines.append(f"{ts:%b %d %H:%M:%S} fw-gw01 CEF:0|SecVendor|NGFW|6.2|1001|session-end|3|rt={rt} src={src} spt={spt} "
                 f"dst={dst} dpt={dpt} proto=TCP out={out_b} in={in_b} act={act} cs1Label=rule cs1=egress-web")
(BASE / "raw/fw_egress_archive.log").write_text("\n".join(lines) + "\n")
fw_truth = pd.DataFrame(rows)  # 真值留在数据目录之外，Agent 不可见

recipes.BOOK = recipes.RecipeBook(ROOT / "recipes/builtin.yaml", BASE / "custom")
cat = Catalog(BASE / "raw", BASE / "config/catalog.yaml", ROOT / "recipes")
jev.JEV_BACKEND = jev.HeuristicJev()

cfg = yaml.safe_load((ROOT / "config/llm.yaml").read_text())
sec = yaml.safe_load((ROOT / "config/secrets.yaml").read_text()) if (ROOT / "config/secrets.yaml").exists() else {}
for k, v in (sec or {}).items():
    if k in cfg and isinstance(cfg[k], dict):
        cfg[k]["api_key"] = v
print(f"模型: {cfg['provider']} / {cfg.get(cfg['provider'], {}).get('model')}")


def run(task: str, label: str) -> dict:
    ws, evs = Workspace(cat), []
    t0 = time.time()
    res = agent.safe_run(agent.run_llm_agent, ws, make_provider(cfg), None, emit=evs.append, question=task)
    calls = [e for e in evs if e["type"] == "tool_call"]
    errs = [e for e in evs if e["type"] == "tool_result" and not e["ok"]]
    use = [e for e in evs if e["type"] == "usage"]
    gov = [f"{e['action']}:{e['reason'][:40]}" for e in evs if e["type"] == "governor"]
    print(f"\n===== {label}：{len(use)} 轮 · {len(calls)} 次工具调用 · {len(errs)} 次报错 · "
          f"累计输入 {use[-1]['in'] if use else 0:,} token · {time.time() - t0:.0f}s")
    print("调用序列:", " → ".join(c["name"] for c in calls))
    for e in errs[:6]:
        print("  报错:", str(e["result"])[:150])
    if gov:
        print("  治理器:", gov)
    print("  模型汇报:", (res or {}).get("answer", "")[:400].replace("\n", " "))
    (RES / f"events_{label}.json").write_text(json.dumps(evs, ensure_ascii=False, default=str))
    return {"ws": ws, "events": evs}


# ================= 任务 1：接入 =================
run("数据接入任务：1) 检查哪些规范 kind 还没有视图，为能找到原始数据的 kind 组装并注册视图（字段映射到规范 schema，时间字段转换为时间类型）；"
    "2) local 连接器上可能还有尚未登记的数据文件，请判断其内容，若属于某个规范 kind，则登记为数据源并注册为该 kind 的视图（可与已有视图并存）。"
    "完成后用几句话汇报做了什么。", "任务1 接入")

cat2 = Catalog(BASE / "raw", BASE / "config/catalog.yaml", ROOT / "recipes")  # 重新读取持久化后的目录，确认真的落盘
checks = []


def check(name, cond, detail=""):
    checks.append((name, bool(cond)))
    print(f"  {'✓' if cond else '✗'} {name} {detail}")


print("\n----- 校验：DHCP 视图（对照 XML 原文） -----")
xml_events = list(ET.parse(BASE / "raw/dhcp_events.xml").getroot())
try:
    d = cat2.load_kind("dhcp")
    check("dhcp 视图已注册", True)
    check("行数一致", len(d) == len(xml_events), f"{len(d)} vs {len(xml_events)}")
    want = {(e.findtext("AssignedIP"), e.findtext("ClientMAC")) for e in xml_events}
    check("IP-MAC 对完全一致", set(zip(d["ip"].astype(str), d["mac"].astype(str))) == want)
    check("ts 为时间类型且年份正确", "ts" in d and pd.api.types.is_datetime64_any_dtype(d["ts"]) and d["ts"].dt.year.eq(2026).all())
except Exception as e:  # noqa: BLE001
    check("dhcp 视图已注册", False, str(e)[:120])

print("\n----- 校验：DNS 视图（对照 syslog 原文） -----")
dns_lines = [x for x in (BASE / "raw/dns_syslog.log").read_text().splitlines() if x.strip()]
try:
    d = cat2.load_kind("dns")
    check("dns 视图已注册", True)
    check("行数一致", len(d) == len(dns_lines), f"{len(d)} vs {len(dns_lines)}")
    check("ip/qname 无缺失且 ip 合法", d["ip"].notna().all() and d["qname"].notna().all()
          and d["ip"].astype(str).map(lambda x: bool(ipaddress.ip_address(x))).all())
    check("C2 域名可被检索到", d["qname"].astype(str).str.contains("update-check").any())
    check("ts 为时间类型", "ts" in d and pd.api.types.is_datetime64_any_dtype(d["ts"]))
except Exception as e:  # noqa: BLE001
    check("dns 视图已注册", False, str(e)[:120])

print("\n----- 校验：CEF 防火墙归档（新格式、未登记） -----")
src = [k for k, v in cat2.sources.items() if v["object"] == "fw_egress_archive.log"]
check("新文件已被发现并登记为数据源", bool(src), str(src))
fw_views = [v for v in cat2.views.get("session", []) if v.get("source") in src]
check("已注册为 session 的追加视图", bool(fw_views))
if fw_views:
    tmp = Workspace(cat2)
    tmp.record = False
    from zjg.ops import run_steps
    fv = tmp.table(run_steps(tmp, fw_views[0]["steps"], {}))
    check("行数一致", len(fv) == len(fw_truth), f"{len(fv)} vs {len(fw_truth)}")
    if {"ts", "src_ip", "dst_ip", "dst_port"} <= set(fv.columns) and pd.api.types.is_datetime64_any_dtype(fv["ts"]):
        a = set(zip(fv["ts"].dt.floor("s"), fv["src_ip"].astype(str), fv["dst_ip"].astype(str), pd.to_numeric(fv["dst_port"]).astype(int)))
        b = set(zip(fw_truth["ts"], fw_truth["src_ip"], fw_truth["dst_ip"], fw_truth["dst_port"]))
        check("(时间,源,目的,端口) 与真值完全一致", a == b, f"交集 {len(a & b)}/{len(b)}")
        if "bytes_up" in fv:
            check("上行字节映射正确(out→bytes_up)", pd.to_numeric(fv["bytes_up"]).sum() == fw_truth["bytes_up"].sum())
    else:
        check("必需字段齐全且 ts 为时间类型", False, str(list(fv.columns)))
    check("合并后 session 仍可正常加载", len(cat2.load_kind("session")) > len(fw_truth))

# ================= 任务 2：沉淀配方 =================
run("请统计每台内网主机在凌晨 0–5 点（含 0 点，不含 6 点）向境外/互联网 IP 发起的会话数，找出前 5 名；"
    "把这个分析保存为可复用配方，配方名 night_external_outbound（不需要参数），保存后运行它，并汇报前 5 名及会话数。", "任务2 沉淀配方")

print("\n----- 校验：配方 -----")
book = recipes.BOOK.all()
check("配方已保存", "night_external_outbound" in book)
if "night_external_outbound" in book:
    cat3 = Catalog(BASE / "raw", BASE / "config/catalog.yaml", ROOT / "recipes")
    ws3 = Workspace(cat3)
    try:
        out = recipes.run_recipe(ws3, "night_external_outbound")
        last = [r for r in out["results"] if r.get("preview")]
        got = [(r.get("src_ip"), r) for r in (last[-1]["preview"] if last else [])]
        s = cat3.load_kind("session")
        n = s[(s["ts"].dt.hour < 6) & ~s["dst_ip"].astype(str).map(lambda x: ipaddress.ip_address(x).is_private)]
        truth = n.groupby("src_ip").size().sort_values(ascending=False).head(5)
        print("  真值 Top5:", list(truth.items()))
        print("  配方 Top5:", [(ip, {k: v for k, v in r.items() if k != "src_ip"}) for ip, r in got][:5])
        check("配方可独立重跑", True)
        check("Top1 与真值一致", got and got[0][0] == truth.index[0], f"{got[0][0] if got else None} vs {truth.index[0]}")
        nums = [v for _, r in got[:1] for v in r.values() if isinstance(v, (int, float))]
        check("Top1 会话数与真值一致", int(truth.iloc[0]) in nums, f"真值 {int(truth.iloc[0])}，配方 {nums}")
    except Exception as e:  # noqa: BLE001
        check("配方可独立重跑", False, str(e)[:150])

print(f"\n===== 合计：{sum(ok for _, ok in checks)}/{len(checks)} 项通过 =====")
(RES / "checks.json").write_text(json.dumps([{"check": n, "ok": o} for n, o in checks], ensure_ascii=False, indent=1))
for d in ("config/catalog.yaml",):  # 保存 Agent 组装出的视图配置，便于复查
    shutil.copy(BASE / d, RES / "agent_built_catalog.yaml")
