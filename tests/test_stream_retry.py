"""OpenAI 兼容流式拼装（工具调用参数分片）+ Harness 重试/兜底。"""
import json, sys, shutil
from pathlib import Path
import httpx
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent))
from _fixtures import C2_HOST, CENTER_SHADOW, SPOOF_HOST  # noqa: E402
from zjg.llm import OpenAICompatProvider, Turn
from zjg import agent, recipes, jev, profile  # noqa
from zjg.ops import Catalog, Workspace

# ---- 1) 流式：tool_call 参数被拆成多片，且有 reasoning_content ----
def sse(chunks):
    return "".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n"
def ch(delta=None, finish=None, usage=None):
    c = {"id": "x", "object": "chat.completion.chunk", "created": 0, "model": "m",
         "choices": [] if delta is None and finish is None else [{"index": 0, "delta": delta or {}, "finish_reason": finish}]}
    if usage: c["usage"] = usage
    return c
calls = {"n": 0}
def handler(req):
    calls["n"] += 1
    body = json.loads(req.content)
    assert body["stream"] is True
    chunks = [ch({"role": "assistant", "reasoning_content": "想一下"}),
              ch({"tool_calls": [{"index": 0, "id": "call_a", "type": "function", "function": {"name": "load", "arguments": '{"kind": "ses'}}]}),
              ch({"tool_calls": [{"index": 0, "function": {"arguments": 'sion"}'}}]}),
              ch({"tool_calls": [{"index": 1, "id": "call_b", "type": "function", "function": {"name": "list_sources", "arguments": "{}"}}]}),
              ch(finish="tool_calls"), ch(usage={"prompt_tokens": 120, "completion_tokens": 30, "total_tokens": 150})]
    return httpx.Response(200, text=sse(chunks), headers={"content-type": "text/event-stream"})
from openai import OpenAI
prov = OpenAICompatProvider("m", base_url="http://gw/v1", api_key="k")
prov.client = OpenAI(base_url="http://gw/v1", api_key="k", http_client=httpx.Client(transport=httpx.MockTransport(handler)), max_retries=0)
prov.start("sys", [{"name": "load", "description": "d", "schema": {"type": "object", "properties": {"kind": {"type": "string"}}}},
                   {"name": "list_sources", "description": "d", "schema": {"type": "object", "properties": {}}}], "hi")
t = prov.step()
assert [(c.name, c.input) for c in t.tool_calls] == [("load", {"kind": "session"}), ("list_sources", {})], t.tool_calls
assert t.thinking == "想一下" and t.usage == {"in": 120, "out": 30} and t.stop == "tool_calls"
assert prov.messages[-1]["tool_calls"][0]["function"]["arguments"] == '{"kind": "session"}'
print("流式拼装 ✓（分片参数 / 并行调用 / reasoning / usage）")

# ---- 2) 重试：前两次 502，第三次成功 ----
class Flaky:
    def __init__(self, fails): self.fails = fails; self.n = 0
    def step(self, allowed=None):
        self.n += 1
        if self.n <= self.fails:
            raise httpx.HTTPStatusError("bad gateway", request=httpx.Request("POST", "http://x"), response=httpx.Response(502))
        return Turn(text="ok")
evs = []
f = Flaky(2)
t, _ = agent._step_with_retry(f, None, evs.append, {"retry_delays": [0, 0, 0]})
assert t and t.text == "ok" and f.n == 3 and sum(e.get("action") == "retry" for e in evs) == 2
print("临时错误重试 ✓")

# ---- 3) 持续不可用 → 兜底生成画像 ----
recipes.BOOK = recipes.RecipeBook(ROOT / "recipes/builtin.yaml", Path("/tmp/zjg_custom"))
shutil.copy(ROOT / "config/catalog.base.yaml", "/tmp/catalog_r.yaml")
cat = Catalog(ROOT / "data/raw", Path("/tmp/catalog_r.yaml"), ROOT / "recipes")
jev.JEV_BACKEND = jev.HeuristicJev()
class Down(Flaky):
    def start(self, *a): pass
    def add_tool_results(self, *a, **k): pass
    def add_user(self, *a): pass
from zjg import governor
orig = governor.DEFAULTS.copy(); governor.DEFAULTS["retry_delays"] = [0, 0]
ws = Workspace(cat); evs = []
p = agent.run_llm_agent(ws, Down(99), C2_HOST, evs.append)
governor.DEFAULTS.update(orig)
assert p and "重试耗尽" in p.get("provenance", "") and p["risk"]["level"] == "高", p and p.get("provenance")
print("服务不可用兜底 ✓ ", p["provenance"][:30], "| 风险", p["risk"]["level"])

# ---- 4) 模型输出不合法：附提醒重试，成功则继续 ----
class Malformed:
    def __init__(self): self.n = 0; self.hint = []
    def add_user(self, t): self.hint.append(t)
    def step(self, allowed=None):
        self.n += 1
        if self.n == 1:
            raise Exception("Error code: 400 - The model generated an invalid tool call (tool_call_malformed).")
        return Turn(text="ok")
m = Malformed(); evs = []
t, why = agent._step_with_retry(m, None, evs.append, {"retry_delays": [0]})
assert t and m.n == 2 and m.hint and "profile_update" in m.hint[0]
print("模型输出错误重试 ✓")

# ---- 5) 分步写入画像 ----
from zjg.ops import call_op
ws = Workspace(cat); evs = []
draft, _ = agent._rule_draft(ws, CENTER_SHADOW, evs.append)
r = call_op(ws, "profile_update", {"patch": {"ip": draft["ip"], "summary": draft["summary"], "attributes": draft["attributes"]}})
assert "2.1" in r["missing"]
call_op(ws, "profile_update", {"patch": {"communication": draft["communication"][:4]}})
r = call_op(ws, "profile_update", {"patch": {"communication": draft["communication"][4:], "metrics": draft["metrics"]}})
assert r["missing"] == [], r
r = call_op(ws, "submit_profile", {})
assert r["accepted"], r
print("分步写入画像 ✓  风险", ws.profile["risk"]["level"])

# ---- 草稿修正：同名 metric 覆盖；ip 由系统填入；数值打回给出最接近的数 ----
ws = Workspace(cat); evs = []; ws.target_ip = CENTER_SHADOW
draft, _ = agent._rule_draft(ws, CENTER_SHADOW, evs.append)
m0 = draft["metrics"][0]
bad = dict(m0, value=987654.321)
call_op(ws, "profile_update", {"patch": {k: v for k, v in draft.items() if k not in ("ip", "metrics")}})
call_op(ws, "profile_update", {"patch": {"metrics": [bad]}})
r = call_op(ws, "submit_profile", {})
assert not r["accepted"] and "最接近的数" in r["errors"][0], r
call_op(ws, "profile_update", {"patch": {"metrics": [m0]}})   # 同名覆盖修正
r = call_op(ws, "submit_profile", {})
assert r["accepted"] and ws.profile["ip"] == CENTER_SHADOW, r
print("草稿修正 ✓（同名 metric 覆盖 / ip 自动填入 / 打回给出候选值）")

# ---- 真实 Provider 类的接口契约：Harness 用到的每个方法都必须存在且可用（防止误删，如 add_user） ----
from zjg.llm import AnthropicProvider
need = ["start", "step", "add_tool_results", "add_user", "compact", "complete_json"]
for cls in (OpenAICompatProvider, AnthropicProvider):
    miss = [m for m in need if not callable(getattr(cls, m, None))]
    assert not miss, f"{cls.__name__} 缺少方法 {miss}"
prov.add_user("提醒")
prov.add_tool_results([{"id": "call_a", "content": "{}"}], reminder="<system-reminder>x</system-reminder>")
assert prov.messages[-1] == {"role": "user", "content": "<system-reminder>x</system-reminder>"}
assert prov.compact(1, lambda c: "S") >= 0
print("Provider 接口契约 ✓（OpenAI 兼容 / Claude）")

# ---- 循环内代码异常 → 兜底而不是失败 ----
class Boom(Base if False else object):
    def start(self, *a): pass
    def step(self, allowed=None): raise AttributeError("模拟：Provider 缺少方法")
    def add_tool_results(self, *a, **k): pass
    def add_user(self, *a): pass
    def compact(self, *a): return 0
ws = Workspace(cat); evs = []
p = agent.run_llm_agent(ws, Boom(), C2_HOST, evs.append)
assert p and ("异常" in p.get("provenance", "") or "不可恢复" in p.get("provenance", "")), p and p.get("provenance")
print("循环异常兜底 ✓ ", p["provenance"][:40])

# ---- 错误说明：502/401/断连分别给出可读原因；代理失效时自动直连 ----
import httpx as _h
def _err(code):
    return _h.HTTPStatusError("x", request=_h.Request("POST", "http://gw/v1"), response=_h.Response(code))
assert "与凭证无关" in agent.explain_error(_err(502)) and "凭证无效" in agent.explain_error(_err(401))
import openai as _o
ce = _o.APIConnectionError(request=_h.Request("POST", "http://gw/v1"))
assert "网络连接失败" in agent.explain_error(ce)
import os as _os
_os.environ["HTTPS_PROXY"] = "http://127.0.0.1:9"; _os.environ.pop("NO_PROXY", None)
class ViaProxy(OpenAICompatProvider):
    calls = 0
    def step(self, allowed=None):
        ViaProxy.calls += 1
        if not self._direct:
            raise ce
        return Turn(text="ok")
pp = ViaProxy("m", base_url="http://gw/v1", api_key="k")
evs = []
t, _ = agent._step_with_retry(pp, None, evs.append, {"retry_delays": [0]})
assert t and pp._direct and any("切换为直连" in e.get("reason", "") for e in evs), evs
print("错误说明与代理失效直连 ✓")

# ---- 内容被链路安全设备拦截：同一请求连续失败、探测成功 → 立即停止重试并说明 ----
class Blocked:
    n = 0
    def step(self, allowed=None):
        Blocked.n += 1
        raise _h.HTTPStatusError("bad gateway", request=_h.Request("POST", "http://gw/v1"), response=_h.Response(502))
    def probe(self): return True
    def add_user(self, *a): pass
evs = []
t, why = agent._step_with_retry(Blocked(), None, evs.append, {"retry_delays": [0, 0, 0, 0, 0]})
assert t is None and "拦截" in why and Blocked.n == 2, (why, Blocked.n)
print("内容拦截识别 ✓（2 次失败后探测成功即停止重试）")
