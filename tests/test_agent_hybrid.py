"""混合模式：确定性配方 → 草稿 → （假）LLM 补充取证并修改 → 提交，校验通过。"""
import json, shutil, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent))
from _fixtures import C2_HOST, CENTER_SHADOW, SPOOF_HOST  # noqa: E402
from zjg.ops import Catalog, Workspace
from zjg import recipes, jev, profile, agent  # noqa
from zjg.llm import Turn, ToolCall, sanitize_schema
recipes.BOOK = recipes.RecipeBook(ROOT / "recipes/builtin.yaml", Path("/tmp/zjg_custom"))
shutil.copy(ROOT / "config/catalog.base.yaml", "/tmp/catalog_h.yaml")
cat = Catalog(ROOT / "data/raw", Path("/tmp/catalog_h.yaml"), ROOT / "recipes")

class Fake:
    def start(self, system, tools, user):
        self.draft = json.loads(user.split("## 画像草稿\n", 1)[1]); self.i = 0
        assert "[D" in user and "Jev 判定" in user
        # OpenAI 兼容 schema 处理后必须仍是合法 JSON Schema，且顶层为 object
        try:
            from jsonschema import Draft202012Validator as V  # 开发依赖；部署环境未安装时跳过元模式校验
        except ImportError:
            V = None
        for t in tools:
            sc = sanitize_schema(t["schema"])
            if V:
                V.check_schema(sc)
            assert sc["type"] == "object" and isinstance(sc["properties"], dict), t["name"]
    def add_tool_results(self, r, reminder=None): self.last = [json.loads(x["content"]) for x in r]
    def compact(self, k): return 0
    def add_user(self, t): pass
    def step(self, allowed=None):
        self.i += 1
        if self.i == 1:   # 补充取证：凌晨该 IP 的外联
            return Turn(text="草稿基本合理，补查凌晨外联", tool_calls=[ToolCall("a", "load", {"kind": "session", "where": [
                {"col": "src_ip", "op": "==", "value": C2_HOST}, {"col": "dst_port", "op": "==", "value": "445"}]})])  # 端口故意传字符串
        if self.i == 2:
            e = self.last[0]["evidence"]; n = self.last[0]["rows"]
            assert n > 0, "字符串端口应被自动转换为数值比较"
            d = self.draft
            for c in d["communication"]:
                if c["item"] == "2.5":
                    c["finding"] += f"；复核：445 端口外联 {n} 次 [{e}]"; c["evidence"].append(e)
            d["metrics"].append({"name": "445外联次数", "value": n, "evidence": e})
            return Turn(tool_calls=[ToolCall("b", "submit_profile", d)])
        return Turn(text="done")

ws = Workspace(cat); evs = []
p = agent.run_hybrid_agent(ws, Fake(), C2_HOST, evs.append)
assert p and p["risk"]["level"] == "高", p and p["risk"]
assert any("复核：445" in c["finding"] for c in p["communication"])
assert not [e for e in evs if e["type"] in ("error", "validator")]
print("混合模式 ✓  风险", p["risk"]["score"], "· 工具调用", sum(e["type"] == "tool_call" for e in evs), "次 · 证据", len(ws.evidence), "条")
