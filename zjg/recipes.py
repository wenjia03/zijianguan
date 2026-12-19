"""配方（Recipe）：原语组合的可复用分析流程。LLM 可直接运行内置配方，也可把自己组装的链路 save_recipe 沉淀下来。"""
from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import yaml

from .ops import OPS, Workspace, op, run_steps


class RecipeBook:
    def __init__(self, builtin: Path, custom_dir: Path):
        self.builtin = builtin
        self.custom_dir = custom_dir
        custom_dir.mkdir(parents=True, exist_ok=True)

    def all(self) -> dict[str, dict]:
        r = dict(yaml.safe_load(self.builtin.read_text())["recipes"])
        for p in sorted(self.custom_dir.glob("*.yaml")):
            d = yaml.safe_load(p.read_text())
            d["custom"] = True
            r[p.stem] = d
        return r

    def save(self, name: str, d: dict):
        (self.custom_dir / f"{name}.yaml").write_text(yaml.safe_dump(d, allow_unicode=True, sort_keys=False))


BOOK: RecipeBook | None = None


def _resolve_params(ws: Workspace, spec: dict, given: dict) -> dict:
    out = {}
    for k, s in (spec or {}).items():
        s = s or {}
        if k in given:
            out[k] = given[k]
        elif "default" in s:
            out[k] = s["default"]
        elif s.get("required"):
            raise ValueError(f"缺少参数 {k}")
    for k, v in list(out.items()):
        if v == "@recent_7d":
            ts = ws.catalog.load_kind("session")["ts"]
            out[k] = (ts.max() - timedelta(days=7)).isoformat()
    return out


@op("list_recipes", "配方", "列出可用配方（内置 + 自定义），含编号、标题、参数。配方是原语的组合，可直接 run_recipe。", {})
def list_recipes(ws: Workspace, **_):
    return {"recipes": [{"name": k, "item": v.get("item", ""), "title": v.get("title", ""), "params": list((v.get("params") or {})),
                         "custom": bool(v.get("custom"))} for k, v in BOOK.all().items()]}


@op("run_recipe", "配方", "运行配方，返回各 report 步骤的结果和证据编号。params 如 {'ip':'10.12.8.66'}。",
    {"name": {"type": "string"}, "params": {"type": "object"}}, ["name"])
def run_recipe(ws: Workspace, name: str, params: dict | None = None, **_):
    book = BOOK.all()
    if name not in book:
        raise KeyError(f"未知配方 {name}，可用: {list(book)}")
    r = book[name]
    p = _resolve_params(ws, r.get("params"), params or {})
    report: list = []
    run_steps(ws, r["steps"], p, step_label=name, report=report)
    return {"recipe": name, "item": r.get("item"), "title": r.get("title"), "params": p, "results": report}


@op("save_recipe", "配方",
    "把一条原语组合链保存为新配方，供后续复用（自组装）。steps: [{op, args, as, report?, optional?, label?}]，args 中 ${param} 引用参数、$as名 引用前序步骤。",
    {"name": {"type": "string", "description": "英文蛇形命名"}, "title": {"type": "string"}, "item": {"type": "string"},
     "description": {"type": "string"}, "params": {"type": "object", "description": "如 {'ip': {'required': true}}"},
     "steps": {"type": "array", "items": {"type": "object"}}, "test_params": {"type": "object", "description": "用于试运行验证"}},
    ["name", "title", "steps"])
def save_recipe(ws: Workspace, name: str, title: str, steps: list, params: dict | None = None, item: str = "",
                description: str = "", test_params: dict | None = None, **_):
    for s in steps:
        if s.get("op") not in OPS or s.get("op") in ("save_recipe", "run_recipe", "submit_profile"):
            raise ValueError(f"步骤算子非法: {s.get('op')}")
    d = {"item": item, "title": title, "description": description, "params": params or {}, "steps": steps}
    if test_params is not None:
        tmp = Workspace(ws.catalog)
        tmp.record = False
        run_steps(tmp, steps, _resolve_params(tmp, d["params"], test_params), step_label=name, report=[])
    BOOK.save(name, d)
    return {"saved": name, "steps": len(steps), "tested": test_params is not None}
