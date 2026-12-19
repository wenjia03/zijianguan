"""治理器测试：死循环 / 发散不收敛 / 只说不做 → 逐级干预并最终产出画像（不因步数失败）。"""
import json, shutil, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent))
from _fixtures import C2_HOST, CENTER_SHADOW, SPOOF_HOST  # noqa: E402
from zjg.ops import Catalog, Workspace
from zjg import recipes, jev, profile, agent  # noqa
from zjg.llm import Turn, ToolCall
recipes.BOOK = recipes.RecipeBook(ROOT / "recipes/builtin.yaml", Path("/tmp/zjg_custom"))
shutil.copy(ROOT / "config/catalog.base.yaml", "/tmp/catalog_g.yaml")
cat = Catalog(ROOT / "data/raw", Path("/tmp/catalog_g.yaml"), ROOT / "recipes")
IP = CENTER_SHADOW

class Base:
    """记录每步可用工具与收到的提醒。"""
    def start(self, system, tools, user): self.i = 0; self.allowed_log = []; self.reminders = []; self.compacted = 0
    def add_tool_results(self, r, reminder=None):
        self.last = [json.loads(x["content"]) for x in r]
        if reminder: self.reminders.append(reminder)
    def add_user(self, t): self.reminders.append(t)
    def compact(self, keep): return 0
    def step(self, allowed=None):
        self.i += 1; self.allowed_log.append(None if allowed is None else sorted(allowed))
        return self.act(allowed)

class Looper(Base):
    """死循环：反复同一个调用，永不提交。"""
    def act(self, allowed):
        if allowed is not None and "load" not in allowed:
            return Turn(text="我再看看", tool_calls=[ToolCall(f"x{self.i}", "peek", {"input": "$nope"})]) if self.i % 2 else Turn(text="...")
        return Turn(tool_calls=[ToolCall(f"c{self.i}", "load", {"kind": "session", "where": [{"col": "dst_ip", "op": "==", "value": IP}]})])

class Wanderer(Base):
    """发散：先跑完清单，然后不停探索不同的东西；收尾阶段才提交。"""
    def act(self, allowed):
        if self.i == 1:
            return Turn(tool_calls=[ToolCall(f"r{n}", "run_recipe", {"name": n, "params": {"ip": IP}}) for n in agent.ITEMS])
        if self.i == 2:
            self.R = {r["recipe"]: r["results"] for r in self.last}
            return Turn(tool_calls=[ToolCall("j", "jev_decide", {"state": "x", "features": {"uniq_src": 30}, "presets": ["asset_type"]})])
        if allowed is not None and "submit_profile" in allowed and "load" not in allowed and "peek" not in allowed:
            ws = self.ws; f, ev = agent.extract_features(ws, IP, self.R)
            j = jev.finalize(jev.HeuristicJev().decide("", f, [{"id": k, **v} for k, v in jev.PRESETS.items()]))
            jid = next(e.id for e in ws.evidence if e.op == "jev_decide")
            return Turn(tool_calls=[ToolCall("s", "submit_profile", agent.compose_profile(ws, IP, self.R, f, ev, j, jid))])
        port = 1000 + self.i  # 每次都不同 → 不是死循环，但不收敛
        return Turn(tool_calls=[ToolCall(f"w{self.i}", "load", {"kind": "session", "where": [{"col": "dst_port", "op": "==", "value": port}]})])

class Talker(Base):
    """只说话不调用工具。"""
    def act(self, allowed): return Turn(text="我认为这是一台服务器。")

for name, cls, expect in (("死循环", Looper, "fallback"), ("发散不收敛", Wanderer, "model"), ("只说不做", Talker, "fallback")):
    ws = Workspace(cat); evs = []; prov = cls(); prov.ws = ws
    p = agent.run_llm_agent(ws, prov, IP, evs.append)
    gov = [(e["action"], e["reason"][:40]) for e in evs if e["type"] == "governor"]
    assert p is not None, f"{name}: 应产出画像"
    src = "fallback" if p.get("provenance") else "model"
    assert src == expect, (name, src, gov)
    print(f"{name} ✓  步数={prov.i}  干预={gov}  画像来源={'兜底' if p.get('provenance') else '模型提交'}  风险={p['risk']['level']}")
    if name == "发散不收敛":
        assert any(a == ["profile_update", "submit_profile"] for a in prov.allowed_log if a), "应进入只允许提交的收尾阶段"
        assert any("narrow" == g[0] for g in gov) and any("remind" == g[0] for g in gov)
print("治理器 ✓")

# ---- 配方被删除时：覆盖由 profile_update 草稿体现；模型不提交 → 用模型草稿兜底（不依赖配方） ----
import yaml as _y
book = _y.safe_load((ROOT / "recipes/builtin.yaml").read_text())["recipes"]
Path("/tmp/zjg_norecipe").mkdir(exist_ok=True)
Path("/tmp/zjg_norecipe/builtin.yaml").write_text(_y.safe_dump({"recipes": {k: v for k, v in book.items() if k in ("discover_unknown", "ledger_quality")}}, allow_unicode=True))
recipes.BOOK = recipes.RecipeBook(Path("/tmp/zjg_norecipe/builtin.yaml"), Path("/tmp/zjg_norecipe/custom"))

class Partial(Base):
    """不用配方：写了属性和部分通联项，然后一直说话不提交。"""
    def act(self, allowed):
        if self.i == 1:
            return Turn(tool_calls=[ToolCall("l", "load", {"kind": "session", "where": [{"col": "dst_ip", "op": "==", "value": IP}]})])
        if self.i == 2:
            e = self.last[0]["evidence"]
            return Turn(tool_calls=[ToolCall("p", "profile_update", {"patch": {"ip": IP, "summary": f"{IP} 汇聚节点 [{e}]",
                "attributes": {k: {"value": v, "confidence": 60, "evidence": [e], "reason": "被访汇总"} for k, v in
                               (("asset_type", "服务器"), ("level", "国家局中心节点"), ("os", "Linux/Unix"), ("novelty", "存量未登记"))},
                "communication": [{"item": "2.2", "title": "被访", "finding": f"被大量访问 [{e}]", "severity": "medium", "confidence": 70, "evidence": [e]}]}})])
        return Turn(text="我觉得差不多了。")

ws = Workspace(cat); evs = []; prov = Partial(); prov.ws = ws
p = agent.run_llm_agent(ws, prov, IP, evs.append)
assert p and "规则草稿不可用" in p.get("provenance", ""), (p or {}).get("provenance")
assert p["attributes"]["asset_type"]["value"] == "服务器" and any("未完成" in g for g in p["data_gaps"])
print("配方删除后兜底 ✓ ", p["provenance"][:40], "| 缺项", len([g for g in p["data_gaps"] if "未完成" in g]))
