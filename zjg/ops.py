"""细粒度原语算子（Tools）+ 工作区句柄 + 证据链。

设计原则：
- 每个算子只做一件小事，输入输出都是"句柄"（$名字），可以任意串联组合；
- 解析类原语（parse/flatten/rename/cast）把异构格式变成表，检索/统计/图原语只认表——不为任何日志源写专用适配；
- 组合好的链路可存成 view（数据源视图）或 recipe（分析配方），实现自组装与复用；
- 每次调用产生一条证据 [Dn]，大模型结论必须引用证据编号，后端据此校验。
"""
from __future__ import annotations

import ipaddress
import json
import math
import re
import sqlite3
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable

import networkx as nx
import numpy as np
import pandas as pd
import yaml

# ======================================================================
# 规范 Schema（kind -> 字段）。算子与配方只依赖这些字段名。
# ======================================================================
CANONICAL: dict[str, dict[str, str]] = {
    "session": {"ts": "会话开始时间", "ts_end": "会话结束时间", "src_ip": "源IP", "dst_ip": "目的IP",
                "src_port": "源端口", "dst_port": "目的端口", "proto": "协议", "bytes_up": "源→目的字节",
                "bytes_down": "目的→源字节", "conn_state": "连接状态(SF成功/REJ拒绝)"},
    "fingerprint": {"ip": "主机IP", "ts": "观测时间", "ttl": "初始TTL", "tcp_win": "TCP窗口", "mss": "MSS",
                    "df": "DF位", "tcp_opts": "TCP选项顺序"},
    "http_ua": {"ip": "客户端IP", "ts": "时间", "host": "访问Host", "user_agent": "UA"},
    "dhcp": {"ip": "分配IP", "mac": "MAC", "hostname": "主机名", "dhcp_opt55": "Option55", "dhcp_opt60": "Option60厂商标识", "ts": "时间"},
    "dns": {"ts": "时间", "ip": "查询客户端IP", "qname": "查询域名", "qtype": "类型", "rcode": "响应码"},
    "arp": {"ts": "时间", "ip": "IP", "mac": "MAC"},
    "ledger": {"ip": "IP", "mac": "MAC(规范为小写冒号分隔)", "name": "资产名称", "unit": "归属单位(与 unit_map 一致)",
               "asset_type": "资产类型(用户终端/运维终端/服务器/应用系统/安全保密产品/互联边界/网络设备)", "os": "操作系统",
               "registered_at": "登记时间", "asset_id": "资产编号", "status": "状态(在用/报废/下线/待登记)",
               "updated_at": "台账更新时间", "source": "来源台账(多台账合并时区分)"},
    "unit_map": {"cidr": "网段(CIDR)", "unit": "单位名称", "unit_code": "单位编码", "level": "层级名称（取值由组织自定，如 中心/下属单位/地市；上级单位为空者视为中心层级）",
                 "parent_unit": "上级单位", "segment_type": "网段用途(办公终端区/服务器区/运维管理区/安全设备区/互联边界区/DMZ…)",
                 "segment_name": "网段名称", "nat": "是否NAT/地址复用(0/1)", "valid_from": "生效日期", "valid_to": "失效日期"},
}
REQUIRED = {"session": ["ts", "src_ip", "dst_ip", "dst_port"], "fingerprint": ["ip", "ttl"], "http_ua": ["ip", "user_agent"],
            "dhcp": ["ip", "mac"], "dns": ["ip", "qname"], "arp": ["ip", "mac", "ts"], "ledger": ["ip"],
            "unit_map": ["cidr", "unit", "level"]}

WORK_START, WORK_END = 8, 18


def data_tz() -> str:
    """系统统一时区：所有数据源的时间在视图中都换算到该时区的本地时间（墙上时间）。"""
    p = Path(__file__).resolve().parent.parent / "config" / "policy.yaml"
    try:
        return ((yaml.safe_load(p.read_text()) or {}).get("data") or {}).get("timezone") or "Asia/Shanghai"
    except Exception:  # noqa: BLE001
        return "Asia/Shanghai"
NIGHT = (0, 6)


# ======================================================================
# 证据与工作区
# ======================================================================
@dataclass
class Evidence:
    id: str
    op: str
    args: dict
    summary: str
    data: Any
    step: str = ""  # 所属配方/视图


@dataclass
class Workspace:
    catalog: "Catalog"
    tables: dict[str, pd.DataFrame] = field(default_factory=dict)
    graphs: dict[str, nx.DiGraph] = field(default_factory=dict)
    evidence: list[Evidence] = field(default_factory=list)
    _n: int = 0
    on_evidence: Callable[[Evidence], None] | None = None
    record: bool = True

    def new_name(self, prefix="t") -> str:
        self._n += 1
        return f"{prefix}{self._n}"

    def table(self, ref: str) -> pd.DataFrame:
        key = ref.lstrip("$")
        if key not in self.tables:
            raise KeyError(f"表句柄 ${key} 不存在，现有: {['$' + k for k in self.tables]}")
        return self.tables[key]

    def graph(self, ref: str) -> nx.DiGraph:
        key = ref.lstrip("$")
        if key not in self.graphs:
            raise KeyError(f"图句柄 ${key} 不存在，现有: {['$' + k for k in self.graphs]}")
        return self.graphs[key]

    def put(self, df: pd.DataFrame, name: str | None = None) -> str:
        name = (name or self.new_name()).lstrip("$")
        self.tables[name] = df
        return "$" + name

    def add_evidence(self, op: str, args: dict, summary: str, data: Any, step: str = "") -> str:
        eid = f"D{len(self.evidence) + 1}"
        ev = Evidence(eid, op, args, summary, data, step)
        if self.record:
            self.evidence.append(ev)
            if self.on_evidence:
                self.on_evidence(ev)
        return eid

    def get_evidence(self, eid: str) -> Evidence | None:
        for e in self.evidence:
            if e.id == eid:
                return e
        return None


# ======================================================================
# Catalog：连接器 + 原始数据源(连接器上的对象) + 视图（view = 解析链路的组合，产出规范 kind 表）
# ======================================================================
class Catalog:
    def __init__(self, data_root: Path, catalog_path: Path, recipes_dir: Path):
        self.data_root = data_root
        self.catalog_path = catalog_path
        self.recipes_dir = recipes_dir
        cfg = yaml.safe_load(catalog_path.read_text())
        self.connectors_cfg: dict[str, dict] = cfg.get("connectors") or {}
        self.connectors_cfg.setdefault("local", {"type": "file", "root": str(data_root)})
        self.sources: dict[str, dict] = cfg.get("sources", {})
        for s in self.sources.values():  # 兼容旧格式 {path: ...}
            if "path" in s and "object" not in s:
                s["connector"], s["object"] = "local", s.pop("path")
        self.views: dict[str, list[dict]] = cfg.get("views", {}) or {}
        self._kind_cache: dict[str, pd.DataFrame] = {}
        self._conns: dict = {}

    def save(self):
        conns = {k: {kk: vv for kk, vv in v.items() if not kk.startswith("_")} for k, v in self.connectors_cfg.items() if k != "local"}
        self.catalog_path.write_text(yaml.safe_dump({"connectors": conns, "sources": self.sources, "views": self.views},
                                                    allow_unicode=True, sort_keys=False))

    def connector(self, name: str):
        from .connectors import make_connector
        if name not in self.connectors_cfg:
            raise KeyError(f"未知连接器 {name}，可用: {list(self.connectors_cfg)}")
        if name not in self._conns:
            cfg = dict(self.connectors_cfg[name])
            proj = Path(__file__).resolve().parent.parent  # 相对路径一律相对项目根目录
            if cfg.get("type") == "file" and not Path(cfg["root"]).is_absolute():
                cfg["root"] = str((proj / cfg["root"]).resolve())
            if cfg.get("type") == "sql" and cfg["url"].startswith("sqlite:///") and not cfg["url"][10:].startswith("/"):
                cfg["url"] = "sqlite:///" + str((proj / cfg["url"][10:]).resolve())
            self._conns[name] = make_connector(name, cfg)
        return self._conns[name]

    def add_connector(self, name: str, cfg: dict, persist=True):
        from .connectors import make_connector
        make_connector(name, cfg)  # 校验类型
        self.connectors_cfg[name] = cfg
        self._conns.pop(name, None)
        if persist:
            self.save()

    def resolve(self, source: str):
        if source not in self.sources:
            raise KeyError(f"未知数据源 {source}，可用: {list(self.sources)}")
        s = self.sources[source]
        return self.connector(s.get("connector", "local")), s["object"]

    def invalidate(self, kind: str | None = None):
        if kind:
            self._kind_cache.pop(kind, None)
        else:
            self._kind_cache.clear()
        if kind in (None, "unit_map"):
            self.unit_nets.cache_clear()
            _ip_info.cache_clear()

    def load_kind(self, kind: str) -> pd.DataFrame:
        if kind in self._kind_cache:
            return self._kind_cache[kind]
        defs = self.views.get(kind)
        if not defs:
            raise ValueError(f"尚无 kind={kind} 的视图。请用 sniff_source/parse/... 组装解析链后 register_view。"
                             f"已有视图: {list(self.views)}")
        frames = []
        for d in defs:
            ws = Workspace(self)
            ws.record = False
            out = run_steps(ws, d["steps"], {})
            frames.append(ws.table(out))
        df = pd.concat(frames, ignore_index=True) if len(frames) > 1 else frames[0]
        self._kind_cache[kind] = df
        return df

    # ---- 单位/网段富化（最长前缀匹配，见 docs/unit_map_spec.md） ----
    @lru_cache(maxsize=1)
    def unit_nets(self):
        um = self.load_kind("unit_map")
        rows = []
        for r in um.to_dict(orient="records"):
            rows.append((ipaddress.ip_network(r["cidr"], strict=False), str(r.get("unit") or ""), str(r.get("level") or ""),
                         str(r.get("segment_type") or "") if pd.notna(r.get("segment_type")) else "",
                         str(r.get("segment_name") or "") if pd.notna(r.get("segment_name")) else ""))
        rows.sort(key=lambda x: -x[0].prefixlen)
        return tuple(rows)

    def levels(self) -> dict:
        """层级完全来自单位-网段表：level 字段的取值即层级；parent_unit 为空的单位所在层级即"中心"。代码里不写任何单位/层级名。"""
        um = self.load_kind("unit_map")
        lv = [str(x) for x in um["level"].dropna().unique()]
        center = None
        if "parent_unit" in um.columns:
            top = um[um["parent_unit"].isna() | (um["parent_unit"].astype(str).str.strip().isin(["", "nan"]))]
            if len(top):
                center = str(top["level"].mode().iloc[0])
        center = center or (lv[0] if lv else "中心")
        ordered = [center] + [x for x in lv if x != center]
        return {"center": center, "levels": ordered, "options": [f"{x}节点" for x in ordered]}

    def ip_info(self, ip: str) -> dict:
        return _ip_info(self.unit_nets(), str(ip))

    def ip_unit(self, ip: str) -> tuple[str, str]:
        i = self.ip_info(ip)
        return (i["unit"], i["level"])


@lru_cache(maxsize=200000)
def _ip_info(nets, ip: str) -> dict:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {"unit": "未知", "level": "未知", "segment_type": "未知", "segment_name": ""}
    unit = level = seg = segname = None
    for net, u, lv, st, sn in nets:  # 已按前缀长度降序
        if addr in net:
            if unit is None and u:
                unit, level = u, lv
            if seg is None and st:
                seg, segname = st, sn
            if unit and seg:
                break
    if unit is None:
        if addr.is_private:
            return {"unit": "内网未归属", "level": "未知", "segment_type": "未规划网段", "segment_name": ""}
        return {"unit": "境外/互联网", "level": "外部", "segment_type": "互联网", "segment_name": ""}
    return {"unit": unit, "level": level, "segment_type": seg or "未规划网段", "segment_name": segname or ""}


# ======================================================================
# 工具注册
# ======================================================================
@dataclass
class OpSpec:
    name: str
    fn: Callable
    description: str
    schema: dict
    group: str


OPS: dict[str, OpSpec] = {}


def op(name: str, group: str, description: str, props: dict, required: list[str] | None = None):
    def deco(fn):
        OPS[name] = OpSpec(name, fn, description, {
            "type": "object", "properties": props, "required": required or [], "additionalProperties": False}, group)
        return fn
    return deco


T = {"type": "string", "description": "表句柄，如 $t3"}
WHERE = {"type": "array", "description": "过滤条件列表(AND)。op ∈ ==,!=,>,>=,<,<=,in,not_in,contains,startswith,regex,cidr,isnull,notnull",
         "items": {"type": "object", "properties": {"col": {"type": "string"}, "op": {"type": "string"}, "value": {}},
                   "required": ["col", "op"]}}
AS = {"type": "string", "description": "可选：结果句柄名"}


def _preview(df: pd.DataFrame, n=8) -> list[dict]:
    return json.loads(df.head(n).to_json(orient="records", force_ascii=False, date_format="iso"))


def _table_result(ws: Workspace, opname: str, args: dict, df: pd.DataFrame, name: str | None, note="", n=8, step=""):
    h = ws.put(df, name)
    summary = f"{h}: {len(df)} 行 × {len(df.columns)} 列" + (f"；{note}" if note else "")
    prev = _preview(df, n)
    eid = ws.add_evidence(opname, args, summary, {"rows": len(df), "columns": list(df.columns), "preview": prev}, step)
    return {"evidence": eid, "handle": h, "rows": len(df), "columns": list(df.columns), "preview": prev,
            **({"note": note} if note else {})}


def _scalar_result(ws: Workspace, opname: str, args: dict, data: dict, summary: str, step=""):
    eid = ws.add_evidence(opname, args, summary, data, step)
    return {"evidence": eid, **data}


# ----------------------------------------------------------------------
# 1. 数据源发现与解析（格式级原语，非源级适配）
# ----------------------------------------------------------------------
@op("list_sources", "数据源", "列出连接器、已登记的数据源(连接器上的对象)、已注册的规范视图(kind)以及规范 Schema。分析开始时先调用。", {})
def list_sources(ws: Workspace, _step="", **_):
    c = ws.catalog
    conns = [c.connector(n).describe() for n in c.connectors_cfg]
    src = [{"source": k, "connector": v.get("connector", "local"), "object": v["object"], "desc": v.get("desc", "")} for k, v in c.sources.items()]
    views = {k: [d.get("source") for d in v] for k, v in c.views.items()}
    missing = [k for k in CANONICAL if k not in c.views]
    return {"connectors": conns, "sources": src, "views": views, "kinds_without_view": missing,
            "canonical_schema": {k: list(v) for k, v in CANONICAL.items()}}


@op("list_objects", "数据源", "列出某个连接器上可用的对象（文件/表/索引/topic），用于发现尚未登记的数据。",
    {"connector": {"type": "string"}}, ["connector"])
def list_objects(ws: Workspace, connector: str, _step="", **_):
    objs = ws.catalog.connector(connector).list_objects()
    known = {(v.get("connector", "local"), v["object"]) for v in ws.catalog.sources.values()}
    for o in objs:
        o["registered"] = (connector, o["object"]) in known
    return _scalar_result(ws, "list_objects", {"connector": connector}, {"connector": connector, "objects": objs[:200]},
                          f"{connector}: {len(objs)} 个对象", step=_step)


@op("register_source", "数据源", "把连接器上的某个对象登记为数据源（之后可 sniff_source/parse）。",
    {"name": {"type": "string"}, "connector": {"type": "string"}, "object": {"type": "string"}, "desc": {"type": "string"}},
    ["name", "connector", "object"])
def register_source(ws: Workspace, name: str, connector: str, object: str, desc: str = "", _step="", **_):
    ws.catalog.connector(connector)
    ws.catalog.sources[name] = {"connector": connector, "object": object, "desc": desc}
    ws.catalog.save()
    return _scalar_result(ws, "register_source", {"name": name, "connector": connector, "object": object},
                          {"source": name, "connector": connector, "object": object}, f"登记数据源 {name}", step=_step)


@op("sniff_source", "数据源", "嗅探数据源：返回开头若干行原文/样本/表结构与格式猜测(csv/jsonl/json/xml/sql/es/regex/kv)，用于决定如何 parse。",
    {"source": {"type": "string"}, "n_lines": {"type": "integer", "default": 4}}, ["source"])
def sniff_source(ws: Workspace, source: str, n_lines: int = 4, _step="", **_):
    conn, obj = ws.catalog.resolve(source)
    d = conn.sniff(obj, n_lines)
    hint = {"json": "用 options.records_path 指向记录数组，再 flatten", "regex": "用 options.pattern 写带命名分组(?P<name>..)的正则",
            "xml": "用 options.record_tag 指定记录元素名", "kv": "默认空格分隔、= 连接", "sql": "用 options.query 写 SELECT（可把过滤下推）",
            "es": "用 options.query 写 ES DSL（可把过滤下推）"}.get(d.get("format_guess"), "")
    d = json.loads(json.dumps({"connector": conn.type, **d, "hint": hint}, ensure_ascii=False, default=str))
    return _scalar_result(ws, "sniff_source", {"source": source}, d, f"{source}({conn.type}): 猜测格式 {d.get('format_guess')}", step=_step)


def _parse_lines(lines: list[str], format: str, o: dict) -> pd.DataFrame:
    if format == "csv":
        import io
        return pd.read_csv(io.StringIO("\n".join(lines)), sep=o.get("delimiter", ","))
    if format == "jsonl":
        return pd.json_normalize([json.loads(x) for x in lines if x.strip()])
    if format == "regex":
        pat = re.compile(o["pattern"])
        return pd.DataFrame([m.groupdict() for m in (pat.search(x) for x in lines) if m])
    if format == "kv":
        ps, ks = o.get("pair_sep", " "), o.get("kv_sep", "=")
        rows = []
        for line in lines:
            line = line.strip()
            if line:
                rows.append(dict(tok.split(ks, 1) for tok in line.split(ps) if ks in tok))
        return pd.DataFrame(rows)
    raise ValueError(format)


@op("parse", "解析", "把数据源解析成表（格式与来源无关）。format: csv{delimiter} | jsonl | regex{pattern(命名分组)} | kv{pair_sep,kv_sep}（行式）"
    " | json{records_path:'a.b'} | xml{record_tag} | xlsx{sheet, header_row(表头所在行,从0计)}（文档式） | sql{query} | es{query:DSL}（可下推的查询式）。",
    {"source": {"type": "string"}, "format": {"type": "string", "enum": ["csv", "jsonl", "json", "xml", "xlsx", "sql", "es", "regex", "kv"]},
     "options": {"type": "object"}, "limit": {"type": "integer", "description": "只解析前N条(试解析用)"}, "as": AS},
    ["source", "format"])
def parse(ws: Workspace, source: str, format: str, options: dict | None = None, limit: int | None = None, _step="", **kw):
    o = options or {}
    conn, obj = ws.catalog.resolve(source)
    if format in ("csv", "jsonl", "regex", "kv"):
        n = None if limit is None else (limit + 1 if format == "csv" else limit * (20 if format == "regex" else 1))
        df = _parse_lines(conn.lines(obj, n), format, o)
        if limit:
            df = df.head(limit)
    elif format == "json":
        doc = json.loads(conn.text(obj))
        for k in (o.get("records_path") or "").split("."):
            if k:
                doc = doc[k]
        if isinstance(doc, dict):
            doc = [doc]
        df = pd.json_normalize(doc[:limit] if limit else doc)
    elif format == "xml":
        tag = o.get("record_tag")
        root = ET.fromstring(conn.text(obj).encode())
        rows = []
        for e in (root.iter(tag) if tag else list(root)):
            r = dict(e.attrib)
            for c in e:
                r[c.tag] = c.text
            rows.append(r)
            if limit and len(rows) >= limit:
                break
        df = pd.DataFrame(rows)
    elif format == "xlsx":
        import io
        df = pd.read_excel(io.BytesIO(conn.binary(obj)), sheet_name=o.get("sheet", 0), header=int(o.get("header_row", 0)), nrows=limit)
        df = df.dropna(how="all")
        df.columns = [str(c).strip() for c in df.columns]
    elif format in ("sql", "es"):
        df = conn.query(obj, o.get("query"), limit)
    else:
        raise ValueError(f"不支持的 format {format}")
    args = {"source": source, "format": format, "options": o, **({"limit": limit} if limit else {})}
    return _table_result(ws, "parse", args, df, kw.get("as"), n=3, step=_step)


@op("flatten", "解析", "展平表中嵌套的 dict 列(JSON 对象)为 a.b 形式的列。",
    {"input": T, "as": AS}, ["input"])
def flatten(ws: Workspace, input: str, _step="", **kw):
    df = ws.table(input)
    df = pd.json_normalize(df.to_dict(orient="records"))
    return _table_result(ws, "flatten", {"input": input}, df, kw.get("as"), n=3, step=_step)


@op("rename", "解析", "字段重命名/选择：mapping {原字段: 规范字段}。keep_only=true 时只保留映射后的列。",
    {"input": T, "mapping": {"type": "object"}, "keep_only": {"type": "boolean", "default": True}, "as": AS},
    ["input", "mapping"])
def rename(ws: Workspace, input: str, mapping: dict, keep_only: bool = True, _step="", **kw):
    df = ws.table(input)
    miss = [k for k in mapping if k not in df.columns]
    if miss:
        raise KeyError(f"字段不存在: {miss}，可用: {list(df.columns)}")
    out = df[list(mapping)] if keep_only else df
    out = out.rename(columns=mapping)
    return _table_result(ws, "rename", {"input": input, "mapping": mapping}, out, kw.get("as"), n=3, step=_step)


@op("cast", "解析", "类型转换：columns {列: datetime|epoch_ms|epoch_s|int|float|str}。所有时间统一换算为系统时区（policy.yaml data.timezone，默认 Asia/Shanghai）的本地时间："
    "epoch 按 UTC 解释后换算；带偏移的文本按偏移换算；不带偏移的文本视为已是本地时间。",
    {"input": T, "columns": {"type": "object"}, "as": AS}, ["input", "columns"])
def cast(ws: Workspace, input: str, columns: dict, _step="", **kw):
    df = ws.table(input).copy()
    for c, t in columns.items():
        if t == "datetime":
            s = pd.to_datetime(df[c], errors="coerce", format="mixed", utc=False)
            if getattr(s.dt, "tz", None) is not None:  # 带时区偏移 → 换算到系统时区后去掉时区标记
                s = s.dt.tz_convert(data_tz()).dt.tz_localize(None)
            df[c] = s
        elif t in ("epoch_ms", "epoch_s"):  # 时间戳是绝对时间：按 UTC 解释，再换算到系统时区
            df[c] = (pd.to_datetime(pd.to_numeric(df[c], errors="coerce"), unit="ms" if t == "epoch_ms" else "s", utc=True)
                     .dt.tz_convert(data_tz()).dt.tz_localize(None))
        elif t == "int":
            df[c] = pd.to_numeric(df[c], errors="coerce").astype("Int64")
        elif t == "float":
            df[c] = pd.to_numeric(df[c], errors="coerce")
        else:
            df[c] = df[c].astype(str)
    return _table_result(ws, "cast", {"input": input, "columns": columns}, df, kw.get("as"), n=3, step=_step)


@op("register_view", "解析",
    "把一条解析链(steps)注册为某 kind 的规范视图，之后 load(kind) 即可使用，所有配方自动复用。steps 格式同 save_recipe；最后一步输出须包含该 kind 的必需字段。",
    {"kind": {"type": "string", "enum": list(CANONICAL)}, "source": {"type": "string"},
     "steps": {"type": "array", "items": {"type": "object"}}, "persist": {"type": "boolean", "default": True}},
    ["kind", "source", "steps"])
def register_view(ws: Workspace, kind: str, source: str, steps: list, persist: bool = True, **_):
    tmp = Workspace(ws.catalog)
    tmp.record = False
    out = run_steps(tmp, steps, {})
    df = tmp.table(out)
    miss = [c for c in REQUIRED[kind] if c not in df.columns]
    if miss:
        raise ValueError(f"视图输出缺少 {kind} 必需字段 {miss}；当前列 {list(df.columns)}")
    defs = [d for d in ws.catalog.views.get(kind, []) if d.get("source") != source]
    defs.append({"source": source, "steps": steps})
    ws.catalog.views[kind] = defs
    ws.catalog.invalidate(kind)
    if persist:
        ws.catalog.save()
    return _scalar_result(ws, "register_view", {"kind": kind, "source": source},
                          {"kind": kind, "source": source, "rows": len(df), "columns": list(df.columns), "preview": _preview(df, 3)},
                          f"注册视图 {kind} ← {source}（{len(df)} 行）")


@op("load", "检索", "按规范 kind 加载数据(会合并该 kind 的全部视图)，可带 where 过滤。kind ∈ session/fingerprint/http_ua/dhcp/dns/arp/ledger/unit_map。",
    {"kind": {"type": "string"}, "where": WHERE, "as": AS}, ["kind"])
def load(ws: Workspace, kind: str, where: list | None = None, _step="", **kw):
    df = ws.catalog.load_kind(kind)
    if where:
        df = _apply_where(df, where)
    return _table_result(ws, "load", {"kind": kind, "where": where or []}, df, kw.get("as"), n=5, step=_step)


# ----------------------------------------------------------------------
# 2. 表算子
# ----------------------------------------------------------------------
def _apply_where(df: pd.DataFrame, where: list) -> pd.DataFrame:
    mask = pd.Series(True, index=df.index)
    for c in where:
        col, o, v = c["col"], c["op"], c.get("value")
        if col not in df.columns:
            raise KeyError(f"过滤字段 {col} 不存在，可用: {list(df.columns)}")
        s = df[col]
        v = _coerce(s, v, o)
        if o == "==":
            m = s == v
        elif o == "!=":
            m = s != v
        elif o == ">":
            m = s > v
        elif o == ">=":
            m = s >= v
        elif o == "<":
            m = s < v
        elif o == "<=":
            m = s <= v
        elif o == "in":
            m = s.isin(v)
        elif o == "not_in":
            m = ~s.isin(v)
        elif o == "contains":
            m = s.astype(str).str.contains(str(v), regex=False, na=False)
        elif o == "startswith":
            m = s.astype(str).str.startswith(str(v), na=False)
        elif o == "regex":
            m = s.astype(str).str.contains(str(v), regex=True, na=False)
        elif o == "cidr":
            net = ipaddress.ip_network(v, strict=False)
            m = s.astype(str).map(lambda x: _in_net(x, net))
        elif o == "isnull":
            m = s.isna()
        elif o == "notnull":
            m = s.notna()
        else:
            raise ValueError(f"不支持的 op {o}")
        mask &= m.fillna(False).astype(bool)
    return df[mask]


def _coerce(s: pd.Series, v, op: str | None = None):
    """按列类型转换比较值（部分模型只会传字符串）。"""
    if op in ("in", "not_in") and isinstance(v, str):
        v = [x.strip() for x in v.split(",") if x.strip()]
    if op in ("contains", "startswith", "regex", "isnull", "notnull"):
        return v  # 文本类匹配不做类型转换
    if isinstance(v, list):
        return [_coerce(s, x) for x in v]
    if isinstance(v, str):
        if pd.api.types.is_datetime64_any_dtype(s):
            return pd.Timestamp(v)
        if pd.api.types.is_bool_dtype(s) and v.lower() in ("true", "false"):
            return v.lower() == "true"
        if pd.api.types.is_numeric_dtype(s):
            try:
                return float(v) if "." in v else int(v)
            except ValueError:
                return v
    return v


def _in_net(x, net):
    try:
        return ipaddress.ip_address(x) in net
    except ValueError:
        return False


@op("filter", "表算子", "按条件过滤表。", {"input": T, "where": WHERE, "as": AS}, ["input", "where"])
def filter_(ws: Workspace, input: str, where: list, _step="", **kw):
    df = _apply_where(ws.table(input), where)
    return _table_result(ws, "filter", {"input": input, "where": where}, df, kw.get("as"), step=_step)


def _ttl_os(t):
    try:
        t = int(t)
    except (TypeError, ValueError):
        return "未知"
    if t <= 64:
        return "Linux/Unix(含信创)"
    if t <= 128:
        return "Windows"
    return "网络设备"


def _ua_os(ua):
    u = str(ua).lower()
    if "kylin" in u:
        return "麒麟(信创)"
    if "uos" in u or "uniontech" in u:
        return "统信UOS(信创)"
    if "windows" in u:
        return "Windows"
    if "mac os" in u:
        return "macOS"
    if "android" in u or "iphone" in u:
        return "移动端"
    if "linux" in u or "x11" in u or u.startswith("curl") or u.startswith("wget") or "python" in u:
        return "Linux/脚本"
    return "未知"


DERIVE_FNS = "norm_mac(col) | map(col, mapping{原值:新值}, default=保留原值) | age_days(col,kind=session: 距该 kind 数据最晚时间的天数) | const(value) | eq(a,b) | ip_segment(col) | hour | weekday | date | is_worktime | is_night | duration_s(a=ts,b=ts_end) | add(a,b) | ratio(a,b) | ip_unit(col) | ip_level(col) | is_internal(col) | ttl_os(col) | ua_os(col) | port_bucket(col)"


@op("derive", "表算子", f"新增派生列（column 为输出的新列名，不能与已有列同名；输入列写在 args 里）。fn: {DERIVE_FNS}。参数放在 args 中，如 {{'col':'dst_ip'}} 或 {{'a':'bytes_up','b':'bytes_down'}}。时间类 fn 默认取 ts 列。",
    {"input": T, "column": {"type": "string"}, "fn": {"type": "string"}, "args": {"type": "object"}, "as": AS},
    ["input", "column", "fn"])
def derive(ws: Workspace, input: str, column: str, fn: str, args: dict | None = None, _step="", **kw):
    a = args or {}
    df = ws.table(input).copy()
    if column in df.columns and not a.get("overwrite"):
        raise ValueError(f"column='{column}' 是新列名（输出列），但该列已存在；请换一个新列名（如 '{column}_{fn}'）。"
                         f"输入列请写在 args.col / args.a,b 中。若确需覆盖，args.overwrite=true")
    tcol = a.get("col", "ts")
    if fn == "norm_mac":
        df[column] = df[a["col"]].map(_norm_mac)
    elif fn == "map":
        mp = a.get("mapping") or {}
        df[column] = df[a["col"]].map(lambda v: mp.get(str(v).strip(), a.get("default", v)))
    elif fn == "age_days":
        end = ws.catalog.load_kind(a.get("kind", "session"))["ts"].max()
        df[column] = ((end - pd.to_datetime(df[a["col"]])).dt.total_seconds() / 86400).round(2)
    elif fn == "const":
        df[column] = a.get("value", 1)
    elif fn == "ip_segment":
        uniq = {ip: ws.catalog.ip_info(ip)["segment_type"] for ip in df[a["col"]].astype(str).unique()}
        df[column] = df[a["col"]].astype(str).map(uniq)
    elif fn == "eq":
        df[column] = df[a["a"]].astype(str) == df[a["b"]].astype(str)
    elif fn == "hour":
        df[column] = df[tcol].dt.hour
    elif fn == "weekday":
        df[column] = df[tcol].dt.weekday
    elif fn == "date":
        df[column] = df[tcol].dt.strftime("%Y-%m-%d")
    elif fn == "is_worktime":
        df[column] = (df[tcol].dt.weekday < 5) & df[tcol].dt.hour.between(WORK_START, WORK_END - 1)
    elif fn == "is_night":
        df[column] = df[tcol].dt.hour.between(NIGHT[0], NIGHT[1] - 1)
    elif fn == "duration_s":
        df[column] = (df[a.get("b", "ts_end")] - df[a.get("a", "ts")]).dt.total_seconds()
    elif fn == "add":
        df[column] = df[a["a"]] + df[a["b"]]
    elif fn == "ratio":
        df[column] = df[a["a"]] / df[a["b"]].replace(0, np.nan)
    elif fn in ("ip_unit", "ip_level"):
        idx = 0 if fn == "ip_unit" else 1
        uniq = {ip: ws.catalog.ip_unit(ip)[idx] for ip in df[a["col"]].astype(str).unique()}
        df[column] = df[a["col"]].astype(str).map(uniq)
    elif fn == "is_internal":
        df[column] = df[a["col"]].astype(str).map(lambda x: _is_private(x))
    elif fn == "ttl_os":
        df[column] = df[a["col"]].map(_ttl_os)
    elif fn == "ua_os":
        df[column] = df[a["col"]].map(_ua_os)
    elif fn == "port_bucket":
        df[column] = df[a["col"]].map(lambda p: "知名(<1024)" if p < 1024 else ("注册(<49152)" if p < 49152 else "动态"))
    else:
        raise ValueError(f"不支持的 fn {fn}，可用: {DERIVE_FNS}")
    return _table_result(ws, "derive", {"input": input, "column": column, "fn": fn, "args": a}, df, kw.get("as"), n=3, step=_step)


def _norm_mac(v):
    """各种 MAC 写法 → aa:bb:cc:dd:ee:ff（00-1A-2B-…、001a.2b3c.4d5e、001A2B3C4D5E…）。"""
    h = re.sub(r"[^0-9a-fA-F]", "", str(v or ""))
    return ":".join(h[i:i + 2] for i in range(0, 12, 2)).lower() if len(h) == 12 else (None if not h else str(v))


def _is_private(x):
    try:
        return ipaddress.ip_address(x).is_private
    except ValueError:
        return False


AGG_DOC = "aggs: {输出列: '函数:列'}，函数 ∈ count,nunique,sum,mean,std,min,max,median,first,last,cv(变异系数)"


@op("group_agg", "表算子", f"分组聚合。by 为空则全表聚合。{AGG_DOC}",
    {"input": T, "by": {"type": "array", "items": {"type": "string"}}, "aggs": {"type": "object"}, "as": AS},
    ["input", "aggs"])
def group_agg(ws: Workspace, input: str, aggs: dict, by: list | None = None, _step="", **kw):
    df = ws.table(input)
    spec = {}
    for out, s in aggs.items():
        if s in ("count", "size", "count:*"):  # 兼容模型常见写法：不带列名的 count 即计行数
            s = f"count:{df.columns[0]}"
        if not isinstance(s, str) or ":" not in s:
            raise ValueError(f"aggs['{out}']='{s}' 格式错误，应为 '函数:列'，如 'count:ts'、'nunique:dst_ip'（计行数可直接写 'count'）")
        f, c = s.split(":", 1)
        if c not in df.columns:
            raise KeyError(f"aggs['{out}'] 引用的列 {c} 不存在，可用: {list(df.columns)}")
        if f == "cv":
            spec[out] = pd.NamedAgg(column=c, aggfunc=lambda x: float(np.std(x) / np.mean(x)) if len(x) and np.mean(x) else np.nan)
        else:
            spec[out] = pd.NamedAgg(column=c, aggfunc=f)
    if by:
        res = df.groupby(by, dropna=False).agg(**spec).reset_index()
    else:
        res = df.assign(_k=1).groupby("_k").agg(**spec).reset_index(drop=True)
    return _table_result(ws, "group_agg", {"input": input, "by": by or [], "aggs": aggs}, res, kw.get("as"), n=10, step=_step)


@op("top_n", "表算子", "按列排序取前 N。", {"input": T, "by": {"type": "string"}, "n": {"type": "integer", "default": 10},
                                         "ascending": {"type": "boolean", "default": False}, "as": AS}, ["input", "by"])
def top_n(ws: Workspace, input: str, by: str, n: int = 10, ascending: bool = False, _step="", **kw):
    df = ws.table(input)
    if by not in df.columns:
        if len(df):
            raise KeyError(f"排序列 {by} 不存在，可用: {list(df.columns)}")
    else:
        df = df.sort_values(by, ascending=ascending)
    df = df.head(int(n))
    return _table_result(ws, "top_n", {"input": input, "by": by, "n": n}, df, kw.get("as"), n=int(n), step=_step)


@op("join", "表算子", "两表连接。how ∈ inner,left,right,outer。",
    {"left": T, "right": T, "left_on": {"type": "string"}, "right_on": {"type": "string"},
     "how": {"type": "string", "default": "left"}, "as": AS}, ["left", "right", "left_on", "right_on"])
def join(ws: Workspace, left: str, right: str, left_on: str, right_on: str, how: str = "left", _step="", **kw):
    l, r = ws.table(left), ws.table(right)
    res = l.merge(r, left_on=left_on, right_on=right_on, how=how, suffixes=("", "_r"))
    return _table_result(ws, "join", {"left": left, "right": right, "on": [left_on, right_on], "how": how}, res, kw.get("as"), step=_step)


@op("anti_join", "表算子", "差集：保留 left 中 key 不出现在 right 的行（如：不在台账中的 IP、首次出现的对端）。",
    {"left": T, "right": T, "left_on": {"type": "string"}, "right_on": {"type": "string"}, "as": AS},
    ["left", "right", "left_on", "right_on"])
def anti_join(ws: Workspace, left: str, right: str, left_on: str, right_on: str, _step="", **kw):
    l, r = ws.table(left), ws.table(right)
    res = l[~l[left_on].isin(set(r[right_on]))]
    return _table_result(ws, "anti_join", {"left": left, "right": right, "on": [left_on, right_on]}, res, kw.get("as"), step=_step)


@op("concat", "表算子", "纵向合并多张表；可用 rename_to 把各表的某列统一命名(如把 src_ip/dst_ip 都改为 ip)。",
    {"inputs": {"type": "array", "items": {"type": "string"}}, "columns": {"type": "array", "items": {"type": "array", "items": {"type": "string"}},
     "description": "可选，每张表要取的列，与 rename_to 一一对应"}, "rename_to": {"type": "array", "items": {"type": "string"}}, "as": AS},
    ["inputs"])
def concat(ws: Workspace, inputs: list, columns: list | None = None, rename_to: list | None = None, _step="", **kw):
    frames = []
    for i, h in enumerate(inputs):
        df = ws.table(h)
        if columns and rename_to:
            df = df[columns[i]].copy()
            df.columns = rename_to
        frames.append(df)
    res = pd.concat(frames, ignore_index=True)
    return _table_result(ws, "concat", {"inputs": inputs}, res, kw.get("as"), step=_step)


@op("distinct", "表算子", "按列去重。", {"input": T, "columns": {"type": "array", "items": {"type": "string"}}, "as": AS}, ["input", "columns"])
def distinct(ws: Workspace, input: str, columns: list, _step="", **kw):
    res = ws.table(input)[columns].drop_duplicates().reset_index(drop=True)
    return _table_result(ws, "distinct", {"input": input, "columns": columns}, res, kw.get("as"), n=10, step=_step)


@op("explode", "表算子", "把一格里的多个值拆成多行（如 IP 列写了 '10.1.1.1；10.1.1.2、10.1.1.3'）。sep 为正则，默认按中英文逗号/分号/顿号/空白拆分。",
    {"input": T, "column": {"type": "string"}, "sep": {"type": "string"}, "as": AS}, ["input", "column"])
def explode(ws: Workspace, input: str, column: str, sep: str = r"[,;，；、\s/]+", _step="", **kw):
    df = ws.table(input).copy()
    df[column] = df[column].astype(str).map(lambda v: [x for x in re.split(sep, v.strip()) if x and x.lower() != "nan"])
    df = df.explode(column).dropna(subset=[column]).reset_index(drop=True)
    return _table_result(ws, "explode", {"input": input, "column": column}, df, kw.get("as"), n=5, step=_step)


@op("peek", "表算子", "查看表的若干行与列分布(不产生新句柄)。", {"input": T, "n": {"type": "integer", "default": 5},
                                                     "columns": {"type": "array", "items": {"type": "string"}}}, ["input"])
def peek(ws: Workspace, input: str, n: int = 5, columns: list | None = None, _step="", **_):
    df = ws.table(input)
    if columns:
        df = df[columns]
    desc = {}
    for c in df.columns[:12]:
        s = df[c]
        if pd.api.types.is_numeric_dtype(s):
            desc[c] = {"min": _num(s.min()), "max": _num(s.max()), "mean": _num(s.mean())}
        else:
            desc[c] = {"nunique": int(s.nunique()), "top": {str(k): int(v) for k, v in s.astype(str).value_counts().head(5).items()}}
    return _scalar_result(ws, "peek", {"input": input}, {"rows": len(df), "preview": _preview(df, n), "profile": desc},
                          f"{input}: {len(df)} 行", step=_step)


def _num(v):
    if v is None:
        return None
    try:
        f = float(v)
    except (TypeError, ValueError):
        return str(v)
    if math.isnan(f):
        return None
    return round(f, 4)


# ----------------------------------------------------------------------
# 3. 统计/时序算子
# ----------------------------------------------------------------------
@op("stats", "统计", "单列描述统计：count/sum/mean/std/cv/min/p50/p95/max。", {"input": T, "column": {"type": "string"}}, ["input", "column"])
def stats(ws: Workspace, input: str, column: str, _step="", **_):
    s = pd.to_numeric(ws.table(input)[column], errors="coerce").dropna()
    d = {"column": column, "count": int(len(s)), "sum": _num(s.sum()), "mean": _num(s.mean()), "std": _num(s.std(ddof=0)),
         "cv": _num(s.std(ddof=0) / s.mean()) if len(s) and s.mean() else None,
         "min": _num(s.min()), "p50": _num(s.median()), "p95": _num(s.quantile(0.95)) if len(s) else None, "max": _num(s.max())}
    return _scalar_result(ws, "stats", {"input": input, "column": column}, d, f"{input}.{column} 统计", step=_step)


@op("interval_stats", "统计", "按分组计算相邻事件的时间间隔统计(μ/σ/CV/次数)，用于心跳/周期性/定时任务识别。CV<0.2 强周期，0.2–0.4 可疑。",
    {"input": T, "group_by": {"type": "array", "items": {"type": "string"}}, "ts_col": {"type": "string", "default": "ts"},
     "min_count": {"type": "integer", "default": 10}, "as": AS}, ["input", "group_by"])
def interval_stats(ws: Workspace, input: str, group_by: list, ts_col: str = "ts", min_count: int = 10, _step="", **kw):
    df = ws.table(input).sort_values(ts_col)
    rows = []
    for k, g in df.groupby(group_by):
        if len(g) < min_count:
            continue
        iv = g[ts_col].diff().dt.total_seconds().dropna()
        iv = iv[iv > 0]
        if len(iv) < min_count - 1:
            continue
        mu, sd = iv.mean(), iv.std(ddof=0)
        key = k if isinstance(k, tuple) else (k,)
        row = dict(zip(group_by, key))
        row.update(count=int(len(g)), interval_mean_s=round(float(mu), 2), interval_std_s=round(float(sd), 2),
                   interval_max_s=round(float(iv.max()), 1),
                   cv=round(float(sd / mu), 4) if mu else None)
        if "bytes_up" in g.columns:
            b = g["bytes_up"]
            row["bytes_up_cv"] = round(float(b.std(ddof=0) / b.mean()), 4) if b.mean() else None
        rows.append(row)
    res = pd.DataFrame(rows, columns=None if rows else [*group_by, "count", "interval_mean_s", "interval_std_s", "cv"])
    if len(res):
        res = res.sort_values("cv")
    return _table_result(ws, "interval_stats", {"input": input, "group_by": group_by, "min_count": min_count}, res,
                         kw.get("as"), n=10, step=_step)


@op("time_profile", "统计", "时间活跃画像：小时×星期分布、工作时段占比、夜间(0-6点)占比、活跃天数、在线小时覆盖率(用于判别7×24 vs 5×8)。",
    {"input": T, "ts_col": {"type": "string", "default": "ts"}}, ["input"])
def time_profile(ws: Workspace, input: str, ts_col: str = "ts", _step="", **_):
    df = ws.table(input)
    t = df[ts_col].dropna()
    if not len(t):
        return _scalar_result(ws, "time_profile", {"input": input}, {"events": 0}, "无事件", step=_step)
    heat = pd.crosstab(t.dt.weekday, t.dt.hour).reindex(index=range(7), columns=range(24), fill_value=0)
    work = ((t.dt.weekday < 5) & t.dt.hour.between(WORK_START, WORK_END - 1)).mean()
    night = t.dt.hour.between(NIGHT[0], NIGHT[1] - 1).mean()
    weekend = (t.dt.weekday >= 5).mean()
    hours = t.dt.floor("h").nunique()
    span_h = max(1, (t.max() - t.min()).total_seconds() / 3600)
    d = {"events": int(len(t)), "first_seen": t.min().isoformat(), "last_seen": t.max().isoformat(),
         "active_days": int(t.dt.date.nunique()), "worktime_ratio": round(float(work), 4),
         "night_ratio": round(float(night), 4), "weekend_ratio": round(float(weekend), 4),
         "hour_coverage": round(float(hours / span_h), 4),
         "hourly": [int(x) for x in heat.sum(axis=0).tolist()],
         "heatmap_weekday_hour": heat.values.tolist()}
    return _scalar_result(ws, "time_profile", {"input": input}, d,
                          f"工作时段占比 {d['worktime_ratio']:.0%}，夜间 {d['night_ratio']:.0%}，小时覆盖率 {d['hour_coverage']:.0%}",
                          step=_step)


@op("data_range", "统计", "某 kind 数据的观测时间范围（最早/最晚时间、天数）。判断'新增/首见距今'时以数据最晚时间为'现在'。",
    {"kind": {"type": "string", "default": "session"}}, [])
def data_range(ws: Workspace, kind: str = "session", _step="", **_):
    t = ws.catalog.load_kind(kind)["ts"].dropna()
    d = {"kind": kind, "start": t.min().isoformat(), "end": t.max().isoformat(),
         "days": round((t.max() - t.min()).total_seconds() / 86400, 2)}
    return _scalar_result(ws, "data_range", {"kind": kind}, d, f"{kind} 观测范围 {d['start'][:10]} ~ {d['end'][:10]}", step=_step)


@op("ip_info", "统计", "查询 IP 的单位/层级/网段用途(segment_type)（基于单位-网段映射表最长前缀匹配；'未规划网段'本身是风险信号）。",
    {"ips": {"type": "array", "items": {"type": "string"}}}, ["ips"])
def ip_info(ws: Workspace, ips: list, _step="", **_):
    d = {"ips": {ip: ws.catalog.ip_info(ip) for ip in ips}}
    return _scalar_result(ws, "ip_info", {"ips": ips}, d, "；".join(f"{k}:{v['unit']}/{v['segment_type']}" for k, v in d["ips"].items()), step=_step)


# ----------------------------------------------------------------------
# 4. 图算子
# ----------------------------------------------------------------------
@op("build_graph", "图", "由表构建有向通联图(节点=IP，边=src→dst，权重=会话数或指定列之和)。",
    {"input": T, "src": {"type": "string", "default": "src_ip"}, "dst": {"type": "string", "default": "dst_ip"},
     "weight": {"type": "string", "description": "可选：权重列，不填为会话次数"}, "as": AS}, ["input"])
def build_graph(ws: Workspace, input: str, src: str = "src_ip", dst: str = "dst_ip", weight: str | None = None, _step="", **kw):
    df = ws.table(input)
    if weight:
        e = df.groupby([src, dst])[weight].sum().reset_index(name="w")
    else:
        e = df.groupby([src, dst]).size().reset_index(name="w")
    g = nx.DiGraph()
    g.add_weighted_edges_from(e[[src, dst, "w"]].itertuples(index=False, name=None))
    name = (kw.get("as") or ws.new_name("g")).lstrip("$")
    ws.graphs[name] = g
    d = {"handle": "$" + name, "nodes": g.number_of_nodes(), "edges": g.number_of_edges(),
         "weakly_connected_components": nx.number_weakly_connected_components(g)}
    return _scalar_result(ws, "build_graph", {"input": input, "src": src, "dst": dst, "weight": weight}, d,
                          f"图 ${name}: {d['nodes']} 节点 / {d['edges']} 边", step=_step)


@op("graph_metrics", "图", "节点图指标：in_degree,out_degree,betweenness,pagerank,clustering，并给出在全图中的百分位。",
    {"graph": {"type": "string"}, "nodes": {"type": "array", "items": {"type": "string"}},
     "metrics": {"type": "array", "items": {"type": "string"}}}, ["graph", "nodes"])
def graph_metrics(ws: Workspace, graph: str, nodes: list, metrics: list | None = None, _step="", **_):
    g = ws.graph(graph)
    metrics = metrics or ["in_degree", "out_degree", "betweenness", "pagerank"]
    allm: dict[str, dict] = {}
    if "in_degree" in metrics:
        allm["in_degree"] = dict(g.in_degree())
    if "out_degree" in metrics:
        allm["out_degree"] = dict(g.out_degree())
    if "betweenness" in metrics:
        allm["betweenness"] = nx.betweenness_centrality(g, k=min(200, g.number_of_nodes()), seed=7)
    if "pagerank" in metrics:
        allm["pagerank"] = nx.pagerank(g, weight="weight")
    if "clustering" in metrics:
        allm["clustering"] = nx.clustering(g.to_undirected())
    out = {}
    for n in nodes:
        if n not in g:
            out[n] = {"error": "节点不在图中"}
            continue
        r = {}
        for m, vals in allm.items():
            v = vals[n]
            arr = np.array(list(vals.values()), dtype=float)
            r[m] = round(float(v), 6)
            r[m + "_pct"] = round(float((arr <= v).mean() * 100), 1)
        out[n] = r
    return _scalar_result(ws, "graph_metrics", {"graph": graph, "nodes": nodes, "metrics": metrics}, {"metrics": out},
                          f"{len(nodes)} 个节点图指标", step=_step)


@op("graph_community", "图", "节点所属社区(无向 Louvain)：社区规模与密度；并计算节点所在最大团规模(clique，已剔除被大量访问的枢纽服务器)与局部聚类系数，最大团≥4 视为致密互连团簇(P2P 嫌疑)。",
    {"graph": {"type": "string"}, "node": {"type": "string"}}, ["graph", "node"])
def graph_community(ws: Workspace, graph: str, node: str, _step="", **_):
    g = ws.graph(graph).to_undirected()
    if node not in g:
        return _scalar_result(ws, "graph_community", {"graph": graph, "node": node}, {"error": "节点不在图中"}, "节点不在图中", step=_step)
    comms = nx.community.louvain_communities(g, weight="weight", seed=7)
    # 计算团之前剔除枢纽节点（被大量主机访问的服务器），避免"共同访问同一服务器"被误当成互连团簇
    dg = ws.graph(graph)
    indeg = dict(dg.in_degree())
    thr = max(10.0, float(np.percentile(list(indeg.values()), 95)))
    hubs = {n for n, d in indeg.items() if d >= thr and n != node}
    ego = nx.ego_graph(g, node, radius=1).copy()
    ego.remove_nodes_from(hubs)
    clique = nx.node_clique_number(ego, node)
    members = []
    for i, c in enumerate(comms):
        if node in c:
            sub = g.subgraph(c)
            dens = nx.density(sub)
            cid, size = i, len(c)
            break
    clq_members = sorted(max((cl for cl in nx.find_cliques(ego) if node in cl), key=len))
    d = {"community_id": cid, "size": size, "density": round(dens, 4), "n_communities": len(comms),
         "max_clique": int(clique), "hubs_excluded": len(hubs), "clique_members": clq_members[:10], "local_clustering": round(nx.clustering(g, node), 4),
         "dense_cluster": bool(clique >= 4)}
    return _scalar_result(ws, "graph_community", {"graph": graph, "node": node}, d,
                          f"{node} 社区#{cid} 规模 {size}；最大团 {clique}", step=_step)


@op("graph_ego", "图", "取节点的 ego 子图(用于可视化与结构判断：星型中心/叶子)。",
    {"graph": {"type": "string"}, "node": {"type": "string"}, "radius": {"type": "integer", "default": 1},
     "max_nodes": {"type": "integer", "default": 40}}, ["graph", "node"])
def graph_ego(ws: Workspace, graph: str, node: str, radius: int = 1, max_nodes: int = 40, _step="", **_):
    g = ws.graph(graph)
    if node not in g:
        return _scalar_result(ws, "graph_ego", {"graph": graph, "node": node}, {"error": "节点不在图中"}, "节点不在图中", step=_step)
    ego = nx.ego_graph(g, node, radius=radius, undirected=True)
    nodes = sorted(ego.nodes, key=lambda n: -(ego.degree(n, weight="weight")))[:max_nodes]
    if node not in nodes:
        nodes = [node] + nodes[:-1]
    sub = ego.subgraph(nodes)
    ind, outd = g.in_degree(node), g.out_degree(node)
    shape = "星型中心(被访)" if ind >= 10 and ind > 3 * max(outd, 1) else ("主动发散" if outd >= 10 and outd > 3 * max(ind, 1) else "普通/叶子")
    d = {"center": node, "shape": shape, "in_degree": ind, "out_degree": outd,
         "nodes": [{"id": n, "unit": ws.catalog.ip_unit(n)[0]} for n in sub.nodes],
         "edges": [{"s": a, "t": b, "w": float(w)} for a, b, w in sub.edges(data="weight")]}
    return _scalar_result(ws, "graph_ego", {"graph": graph, "node": node, "radius": radius}, d,
                          f"{node} ego 子图 {len(d['nodes'])} 节点，结构={shape}", step=_step)


# ======================================================================
# 组合执行：steps -> 句柄
# ======================================================================
_PARAM = re.compile(r"\$\{(\w+)\}")


def _subst(v, params: dict, local: dict):
    if isinstance(v, str):
        m = _PARAM.fullmatch(v)
        if m:
            return params[m.group(1)]
        v = _PARAM.sub(lambda mm: str(params[mm.group(1)]), v)
        if v.startswith("$") and v[1:] in local:
            return local[v[1:]]
        return v
    if isinstance(v, list):
        return [_subst(x, params, local) for x in v]
    if isinstance(v, dict):
        return {k: _subst(x, params, local) for k, x in v.items()}
    return v


def call_op(ws: Workspace, name: str, args: dict, step: str = "") -> dict:
    if name not in OPS:
        raise KeyError(f"未知算子 {name}")
    a = dict(args)
    if "as" in a and a["as"] is None:
        a.pop("as")
    return OPS[name].fn(ws, _step=step, **a)


def run_steps(ws: Workspace, steps: list, params: dict, step_label: str = "", report: list | None = None) -> str:
    """执行组合链。每步 {op, args, as, optional?, report?}；args 中 ${p} 引用参数，$name 引用前序步骤的 as。
    optional=true 的步骤失败时记为"数据不足"继续执行；report=true 的步骤结果汇总进 report。返回最后一个表句柄。"""
    local: dict[str, str] = {}
    last = None
    for s in steps:
        try:
            args = _subst(s.get("args", {}), params, local)
            if s.get("as"):
                args["as"] = f"{step_label}_{s['as']}" if step_label else s["as"]
            res = call_op(ws, s["op"], args, step_label)
        except Exception as e:  # noqa: BLE001
            if not s.get("optional"):
                raise
            eid = ws.add_evidence(s["op"], s.get("args", {}), f"数据不足：{e}", {"data_gap": str(e)}, step_label)
            if report is not None:
                report.append({"step": s.get("as") or s["op"], "label": s.get("label", ""), "evidence": eid, "data_gap": str(e)})
            continue
        h = res.get("handle")
        if s.get("as") and h:
            local[s["as"]] = h
        last = h or last
        if report is not None and s.get("report"):
            item = {"step": s.get("as") or s["op"], "label": s.get("label", ""), "evidence": res["evidence"]}
            item.update({k: v for k, v in res.items() if k not in ("evidence", "columns", "handle")})
            if "heatmap_weekday_hour" in item:
                item.pop("heatmap_weekday_hour")
            if "nodes" in item and isinstance(item["nodes"], list):
                item["nodes"] = len(item["nodes"])
                item.pop("edges", None)
            report.append(item)
    return last
