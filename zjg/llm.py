"""LLM Provider 抽象：Claude（Anthropic SDK）与 OpenAI 兼容接口（vLLM/Ollama/Qwen/DeepSeek 等内网部署）。

统一接口：
  start(system, tools, user)  -> 初始化会话
  step()                      -> Turn(text, thinking, tool_calls, stop)
  add_tool_results(results)   -> 回填工具结果
  complete_json(prompt)       -> 单次 JSON 输出（LLM-as-Jev 使用）
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field


@dataclass
class ToolCall:
    id: str
    name: str
    input: dict


@dataclass
class Turn:
    text: str = ""
    thinking: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    stop: str = ""
    usage: dict = field(default_factory=dict)


def _parse_json(text: str) -> dict:
    m = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if m:
        text = m.group(1)
    s, e = text.find("{"), text.rfind("}")
    return json.loads(text[s:e + 1]) if s >= 0 else {}


class AnthropicProvider:
    def __init__(self, model: str = "claude-opus-5-5", api_key: str | None = None, base_url: str | None = None,
                 effort: str = "medium", fallbacks: bool = True, max_tokens: int = 16000, clear_tool_uses: bool = True):
        import anthropic
        kw = {}
        if api_key:
            kw["api_key"] = api_key
        if base_url:
            kw["base_url"] = base_url
        self.client = anthropic.Anthropic(max_retries=0, **kw)  # 重试由 Harness 统一处理
        self.anthropic = anthropic
        self.model, self.effort, self.fallbacks, self.max_tokens = model, effort, fallbacks, max_tokens
        self.clear_tool_uses = clear_tool_uses
        self.messages: list = []
        self.system = ""
        self.tools: list = []

    def start(self, system: str, tools: list[dict], user: str):
        self.system = system
        self.tools = [{"name": t["name"], "description": t["description"], "input_schema": t["schema"]} for t in tools]
        self.messages = [{"role": "user", "content": user}]

    def _create(self, **kw):
        base = dict(model=self.model, max_tokens=self.max_tokens, thinking={"type": "adaptive", "display": "summarized"},
                    output_config={"effort": self.effort}, cache_control={"type": "ephemeral"}, **kw)
        betas, extra = [], {}
        if self.fallbacks:  # 服务端拒答回退：按拒答类别自动路由到可用模型
            betas.append("server-side-fallback-2026-07-01")
            extra["fallbacks"] = "default"
        if self.clear_tool_uses:  # 服务端上下文编辑：自动清理旧工具结果（不改写本地历史，兼容 thinking 校验）
            betas.append("context-management-2025-06-27")
            extra["context_management"] = {"edits": [{"type": "clear_tool_uses_20250919"}]}
        if betas:  # 流式 + get_final_message：长输出不触发 HTTP 超时
            with self.client.beta.messages.stream(betas=betas, **extra, **base) as st:
                return st.get_final_message()
        with self.client.messages.stream(**base) as st:
            return st.get_final_message()

    def step(self, allowed: set | None = None) -> Turn:
        tools = self.tools if allowed is None else [t for t in self.tools if t["name"] in allowed]
        r = self._create(system=self.system, messages=self.messages, **({"tools": tools} if tools else {}))
        turn = Turn(stop=r.stop_reason or "", usage={"in": r.usage.input_tokens, "out": r.usage.output_tokens,
                                                     "cache_read": getattr(r.usage, "cache_read_input_tokens", 0) or 0})
        for b in r.content:
            if b.type == "text":
                turn.text += b.text
            elif b.type == "thinking":
                turn.thinking += getattr(b, "thinking", "") or ""
            elif b.type == "tool_use":
                turn.tool_calls.append(ToolCall(b.id, b.name, dict(b.input)))
        if r.stop_reason == "refusal":
            cat = getattr(getattr(r, "stop_details", None), "category", None)
            turn.text += f"\n[模型拒答: {cat}]"
        self.messages.append({"role": "assistant", "content": r.content})
        return turn

    def add_tool_results(self, results: list[dict], reminder: str | None = None):
        content = [{"type": "tool_result", "tool_use_id": x["id"], "content": x["content"], **({"is_error": True} if x.get("is_error") else {})}
                   for x in results]
        if reminder:
            content.append({"type": "text", "text": reminder})
        self.messages.append({"role": "user", "content": content})

    def add_user(self, text: str):
        self.messages.append({"role": "user", "content": text})

    def probe(self) -> bool:
        try:
            self.client.messages.create(model=self.model, max_tokens=16, messages=[{"role": "user", "content": "ping"}])
            return True
        except Exception:  # noqa: BLE001
            return False

    def compact(self, keep_steps: int, summarize=None):
        """Claude 走服务端 context_management 清理旧工具结果，本地历史保持只追加。"""
        return 0

    def complete_json(self, prompt: str) -> dict:
        r = self.client.messages.create(model=self.model, max_tokens=4000, output_config={"effort": "low"},
                                        messages=[{"role": "user", "content": prompt}])
        return _parse_json("".join(b.text for b in r.content if b.type == "text"))


def sanitize_schema(x, _key: str | None = None):
    """兼容部分 OpenAI 兼容网关（vLLM/DeepSeek 等）：
    - 值为"任意类型"的空 schema（如 where.value: {}）补成 string（后端会按列类型自动转换）；
    - 去掉 default、空 required；
    - 注意：properties 本身是"字段名→schema"的映射，空 properties 不能被改写。"""
    if isinstance(x, dict):
        if _key == "properties":
            return {k: sanitize_schema(v, "schema") for k, v in x.items()}
        if not x or set(x) <= {"description"}:
            return {"type": "string", **x}
        out = {}
        for k, v in x.items():
            if k == "default" or (k == "required" and not v):
                continue
            out[k] = sanitize_schema(v, k)
        return out
    if isinstance(x, list):
        return [sanitize_schema(v, "schema") for v in x]
    return x


class OpenAICompatProvider:
    """OpenAI 兼容接口：DeepSeek（官方或内网 vLLM/SGLang 部署）、Qwen、Ollama 等。"""

    def __init__(self, model: str, base_url: str | None = None, api_key: str | None = None, max_tokens: int = 8000,
                 temperature: float | None = 0.2, pass_reasoning_content: bool = False, timeout: float = 300, stream: bool = True,
                 context_window: int | None = None, proxy: str = "auto"):
        from openai import OpenAI
        self._client_args = dict(base_url=base_url, api_key=api_key or "EMPTY", timeout=timeout, max_retries=0)  # 重试由 Harness 统一处理
        self.proxy = proxy
        self._direct = proxy == "direct"
        self.client = self._make_client()
        self.stream = stream
        self.context_window = context_window  # 模型上下文窗口（token）；小模型时 Harness 据此收紧上下文
        self.model, self.max_tokens, self.temperature = model, max_tokens, temperature
        self.pass_reasoning_content = pass_reasoning_content
        self.messages: list = []
        self.tools: list = []

    def _make_client(self):
        """proxy: auto（跟随系统代理，失败时可切直连）| direct（始终直连）| env（始终走系统代理）。"""
        import httpx
        from openai import OpenAI
        kw = dict(self._client_args)
        if self._direct:
            kw["http_client"] = httpx.Client(trust_env=False, timeout=kw["timeout"])
        return OpenAI(**kw)

    def probe(self) -> bool:
        """发一个极小的请求，判断服务本身是否可用（用于区分"服务故障"与"请求内容被上游安全设备拦截"）。"""
        try:
            self.client.chat.completions.create(model=self.model, messages=[{"role": "user", "content": "ping"}], max_tokens=1)
            return True
        except Exception:  # noqa: BLE001
            return False

    def use_direct(self) -> bool:
        """代理失效时切换为直连；仅在 auto 模式、且当前确实在走系统代理时生效。返回是否发生了切换。"""
        import os
        has_proxy = any(os.environ.get(k) for k in ("https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"))
        if self.proxy != "auto" or self._direct or not has_proxy or os.environ.get("NO_PROXY") == "*":
            return False
        self._direct = True
        self.client = self._make_client()
        return True

    def start(self, system: str, tools: list[dict], user: str):
        self.tools = [{"type": "function", "function": {"name": t["name"], "description": t["description"][:1000],
                                                        "parameters": sanitize_schema(t["schema"])}} for t in tools]
        self.messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]

    def step(self, allowed: set | None = None) -> Turn:
        tools = self.tools if allowed is None else [t for t in self.tools if t["function"]["name"] in allowed]
        kw = dict(model=self.model, messages=self.messages, max_tokens=self.max_tokens, **({"tools": tools} if tools else {}))
        if self.temperature is not None:
            kw["temperature"] = self.temperature
        content, rc, finish, usage, calls = self._stream(kw) if self.stream else self._once(kw)
        turn = Turn(text=content, stop=finish, usage=usage, thinking=rc)
        msg = {"role": "assistant", "content": content}
        if rc and self.pass_reasoning_content:  # DeepSeek 思考模式 + 工具调用时，部分版本要求在本轮内回传
            msg["reasoning_content"] = rc
        if calls:
            msg["tool_calls"] = [{"id": c["id"], "type": "function", "function": {"name": c["name"], "arguments": c["args"]}} for c in calls]
            for c in calls:
                try:
                    args = json.loads(c["args"] or "{}")
                except json.JSONDecodeError:
                    args = {"__invalid_json__": c["args"]}
                turn.tool_calls.append(ToolCall(c["id"], c["name"], args))
        self.messages.append(msg)
        return turn

    def _once(self, kw):
        r = self.client.chat.completions.create(**kw)
        m = r.choices[0].message
        calls = [{"id": tc.id, "name": tc.function.name, "args": tc.function.arguments} for tc in (m.tool_calls or [])]
        return (m.content or "", getattr(m, "reasoning_content", None) or "", r.choices[0].finish_reason or "",
                {"in": getattr(r.usage, "prompt_tokens", 0), "out": getattr(r.usage, "completion_tokens", 0)}, calls)

    def _stream(self, kw):
        """流式接收：长输出（如整份画像 JSON）时保持连接有数据，避免网关空闲超时（502/504）。"""
        try:
            st = self.client.chat.completions.create(stream=True, stream_options={"include_usage": True}, **kw)
        except Exception as e:  # noqa: BLE001  网关不支持 stream_options 时退回
            if getattr(e, "status_code", 500) >= 500:
                raise
            st = self.client.chat.completions.create(stream=True, **kw)
        content, rc, finish, usage, calls = [], [], "", {"in": 0, "out": 0}, {}
        for ch in st:
            if getattr(ch, "usage", None):
                usage = {"in": ch.usage.prompt_tokens or 0, "out": ch.usage.completion_tokens or 0}
            if not ch.choices:
                continue
            c = ch.choices[0]
            d = c.delta
            if getattr(d, "content", None):
                content.append(d.content)
            r = getattr(d, "reasoning_content", None)
            if r:
                rc.append(r)
            for tc in getattr(d, "tool_calls", None) or []:
                slot = calls.setdefault(tc.index if tc.index is not None else len(calls), {"id": "", "name": "", "args": ""})
                if tc.id:
                    slot["id"] = tc.id
                if tc.function and tc.function.name:
                    slot["name"] += tc.function.name
                if tc.function and tc.function.arguments:
                    slot["args"] += tc.function.arguments
            if c.finish_reason:
                finish = c.finish_reason
        out = [calls[k] for k in sorted(calls)]
        for i, c in enumerate(out):
            c["id"] = c["id"] or f"call_{i}"
        return "".join(content), "".join(rc), finish, usage, out

    def add_tool_results(self, results: list[dict], reminder: str | None = None):
        for x in results:
            self.messages.append({"role": "tool", "tool_call_id": x["id"], "content": x["content"]})
        if reminder:
            self.messages.append({"role": "user", "content": reminder})

    def add_user(self, text: str):
        self.messages.append({"role": "user", "content": text})

    def compact(self, keep_steps: int, summarize) -> int:
        """客户端上下文管理：最近 keep_steps 轮的工具结果保留全文，更早的替换为摘要（证据编号 + 关键数值）。返回压缩条数。"""
        asst = [i for i, m in enumerate(self.messages) if m.get("role") == "assistant"]
        if len(asst) <= keep_steps:
            return 0
        cutoff = asst[-keep_steps]
        n = 0
        for i in range(cutoff):
            m = self.messages[i]
            if m.get("role") == "tool" and len(m["content"]) > 400 and not m["content"].startswith("[较早"):
                m["content"] = summarize(m["content"])
                n += 1
        return n

    def complete_json(self, prompt: str) -> dict:
        kw = dict(model=self.model, messages=[{"role": "user", "content": prompt}], max_tokens=6000, temperature=0)
        try:  # 优先要求 JSON 输出；网关不支持时退回普通输出
            r = self.client.chat.completions.create(response_format={"type": "json_object"}, **kw)
        except Exception:  # noqa: BLE001
            r = self.client.chat.completions.create(**kw)
        return _parse_json(r.choices[0].message.content or "")


def make_provider(cfg: dict):
    kind = cfg.get("provider", "offline")
    if kind == "anthropic":
        c = cfg.get("anthropic", {})
        return AnthropicProvider(model=c.get("model", "claude-opus-5-5"), api_key=c.get("api_key") or None,
                                 base_url=c.get("base_url") or None, effort=c.get("effort", "medium"),
                                 fallbacks=c.get("fallbacks", True))
    if kind in ("openai", "deepseek"):
        c = cfg.get(kind, {})
        return OpenAICompatProvider(model=c["model"], base_url=c.get("base_url") or None, api_key=c.get("api_key") or None,
                                    temperature=c.get("temperature", 0.2), max_tokens=int(c.get("max_tokens", 8000)),
                                    pass_reasoning_content=bool(c.get("pass_reasoning_content", False)),
                                    stream=bool(c.get("stream", True)), context_window=c.get("context_window"),
                                    proxy=c.get("proxy", "auto"))
    return None
