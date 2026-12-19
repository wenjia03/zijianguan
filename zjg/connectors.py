"""数据源连接器（Connector）：只负责"取数"，不负责"理解格式"。

分层：
  Connector（在哪、怎么连）  file / sql / elasticsearch / http / kafka
      ↓ 提供三种取数形态
  lines(obj)   → 文本行     （csv/jsonl/regex/kv 等行式格式）
  text(obj)    → 整段文本   （json/xml 等文档式格式）
  query(obj,q) → 结构化记录 （sql / es 等可下推查询的引擎）
      ↓
  parse 原语（格式级）→ rename/cast → 规范 kind 视图

接入一个新系统 = 加一个 connector 配置；接入一种新格式 = parse 里加一个 format。两者正交，互不影响。
"""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any

import httpx
import pandas as pd


class Connector:
    type = "base"

    def __init__(self, name: str, **cfg):
        self.name, self.cfg = name, cfg

    def describe(self) -> dict:
        safe = {k: ("***" if any(s in k.lower() for s in ("pass", "key", "token", "secret")) else v) for k, v in self.cfg.items()}
        return {"name": self.name, "type": self.type, **safe}

    # 子类按能力实现
    def list_objects(self) -> list[dict]:
        raise NotImplementedError

    def lines(self, obj: str, limit: int | None = None) -> list[str]:
        raise NotImplementedError(f"{self.type} 连接器不支持按行读取")

    def text(self, obj: str) -> str:
        raise NotImplementedError(f"{self.type} 连接器不支持整段读取")

    def binary(self, obj: str) -> bytes:
        raise NotImplementedError(f"{self.type} 连接器不支持二进制读取（如 xlsx）")

    def query(self, obj: str, q: Any, limit: int | None = None) -> pd.DataFrame:
        raise NotImplementedError(f"{self.type} 连接器不支持查询")

    def sniff(self, obj: str, n: int = 4) -> dict:
        head = [x[:400] for x in self.lines(obj, n)]
        return {"head": head, "format_guess": guess_format(head)}


def guess_format(head: list[str]) -> str:
    first = head[0].lstrip() if head else ""
    if first.startswith("<"):
        return "xml"
    if first.startswith("{") and len(head) > 1 and head[1].lstrip().startswith("{"):
        return "jsonl"
    if first.startswith("{") or first.startswith("["):
        return "json"
    if re.match(r"^(\w+=\S+\s*)+$", first):
        return "kv"
    if first.count(",") >= 2:
        return "csv"
    return "regex"


# ----------------------------------------------------------------------
class FileConnector(Connector):
    """本地/挂载目录（NAS、日志落盘目录）。obj = 相对路径。"""
    type = "file"

    def _p(self, obj: str) -> Path:
        root = Path(self.cfg["root"]).resolve()
        p = (root / obj).resolve()
        if root not in p.parents and p != root:
            raise ValueError("路径越界")
        return p

    def list_objects(self):
        root = Path(self.cfg["root"])
        return [{"object": str(p.relative_to(root)), "size": p.stat().st_size}
                for p in sorted(root.rglob("*")) if p.is_file() and not p.name.startswith((".", "_"))]

    def lines(self, obj, limit=None):
        out = []
        with open(self._p(obj), errors="replace") as f:
            for line in f:
                out.append(line.rstrip("\n"))
                if limit and len(out) >= limit:
                    break
        return out

    def text(self, obj):
        return self._p(obj).read_text(errors="replace")

    def binary(self, obj):
        return self._p(obj).read_bytes()

    def query(self, obj, q, limit=None):
        p = self._p(obj)
        if p.suffix not in (".sqlite", ".db"):
            raise ValueError("文件连接器只对 SQLite 文件支持 SQL 查询")
        return _sqlite_query(p, q, limit)

    def sniff(self, obj, n=4):
        p = self._p(obj)
        if p.suffix in (".sqlite", ".db"):
            return {"format_guess": "sql", "tables": _sqlite_tables(p)}
        if p.suffix in (".xlsx", ".xls"):
            xl = pd.ExcelFile(p)
            first = pd.read_excel(p, sheet_name=xl.sheet_names[0], header=None, nrows=n + 2)
            return {"format_guess": "xlsx", "sheets": xl.sheet_names, "size": p.stat().st_size,
                    "head_rows": json.loads(first.to_json(orient="values", force_ascii=False, date_format="iso"))}
        return {**super().sniff(obj, n), "size": p.stat().st_size}


def _check_select(q: str):
    if not re.match(r"^\s*(select|with)\b", q or "", re.I) or ";" in q.strip().rstrip(";"):
        raise ValueError("只允许单条只读 SELECT 语句")


def _sqlite_query(p: Path, q: str, limit):
    _check_select(q)
    con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
    try:
        return pd.read_sql_query(q.rstrip(";") + (f" LIMIT {int(limit)}" if limit else ""), con)
    finally:
        con.close()


def _sqlite_tables(p: Path):
    con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
    out = {}
    for (t,) in con.execute("SELECT name FROM sqlite_master WHERE type='table'"):
        out[t] = {"columns": [r[1] for r in con.execute(f"PRAGMA table_info('{t}')")],
                  "sample": con.execute(f"SELECT * FROM '{t}' LIMIT 2").fetchall()}
    con.close()
    return out


# ----------------------------------------------------------------------
class SQLConnector(Connector):
    """关系型/分析型数据库：SQLAlchemy URL（mysql+pymysql:// / postgresql:// / clickhouse+http:// / sqlite:/// 等）。
    obj = 表名（仅作提示），查询由 parse(format=sql, options.query) 给出，支持把过滤下推到库里。"""
    type = "sql"

    def _engine(self):
        url = self.cfg["url"]
        if url.startswith("sqlite:///"):
            return None
        from sqlalchemy import create_engine  # 可选依赖
        return create_engine(url)

    def list_objects(self):
        url = self.cfg["url"]
        if url.startswith("sqlite:///"):
            return [{"object": t, "columns": v["columns"]} for t, v in _sqlite_tables(Path(url[10:])).items()]
        from sqlalchemy import inspect
        insp = inspect(self._engine())
        return [{"object": t, "columns": [c["name"] for c in insp.get_columns(t)]} for t in insp.get_table_names()]

    def query(self, obj, q, limit=None):
        _check_select(q)
        url = self.cfg["url"]
        if url.startswith("sqlite:///"):
            return _sqlite_query(Path(url[10:]), q, limit)
        from sqlalchemy import text
        with self._engine().connect() as c:
            return pd.read_sql_query(text(q.rstrip(";") + (f" LIMIT {int(limit)}" if limit else "")), c)

    def sniff(self, obj, n=4):
        objs = self.list_objects()
        cols = next((o["columns"] for o in objs if o["object"] == obj), None)
        sample = self.query(obj, f"SELECT * FROM {obj}", n).to_dict(orient="records") if cols else []
        return {"format_guess": "sql", "tables": {o["object"]: o["columns"] for o in objs},
                "sample": json.loads(json.dumps(sample, default=str))}


# ----------------------------------------------------------------------
class ESConnector(Connector):
    """Elasticsearch / OpenSearch。obj = 索引（可通配）。query 为 ES DSL（dict）。"""
    type = "elasticsearch"

    def _client(self):
        auth = (self.cfg["username"], self.cfg.get("password", "")) if self.cfg.get("username") else None
        headers = {"Authorization": f"ApiKey {self.cfg['api_key']}"} if self.cfg.get("api_key") else {}
        return httpx.Client(base_url=self.cfg["url"].rstrip("/"), auth=auth, headers=headers,
                            verify=self.cfg.get("verify_tls", True), timeout=30, transport=self.cfg.get("_transport"))

    def list_objects(self):
        with self._client() as c:
            r = c.get("/_cat/indices", params={"format": "json"})
            r.raise_for_status()
            return [{"object": x["index"], "docs": x.get("docs.count")} for x in r.json() if not x["index"].startswith(".")]

    def query(self, obj, q, limit=None):
        limit = int(limit or self.cfg.get("max_docs", 100000))
        body = {"query": q or {"match_all": {}}, "size": min(limit, 5000), "sort": [{"_doc": "asc"}]}
        rows, after = [], None
        with self._client() as c:
            while len(rows) < limit:
                if after:
                    body["search_after"] = after
                r = c.post(f"/{obj}/_search", json=body)
                r.raise_for_status()
                hits = r.json()["hits"]["hits"]
                if not hits:
                    break
                rows += [h["_source"] for h in hits]
                after = hits[-1].get("sort")
                if not after:
                    break
        return pd.json_normalize(rows[:limit])

    def lines(self, obj, limit=None):
        return [json.dumps(r, ensure_ascii=False) for r in self.query(obj, None, limit or 4).to_dict(orient="records")]

    def sniff(self, obj, n=4):
        df = self.query(obj, None, n)
        return {"format_guess": "es", "columns": list(df.columns), "sample": json.loads(df.to_json(orient="records", force_ascii=False))}


# ----------------------------------------------------------------------
class HTTPConnector(Connector):
    """REST/HTTP 接口（如 SIEM、探针管理平台的导出 API）。obj = 路径。返回 JSON 或文本。"""
    type = "http"

    def _get(self, obj):
        headers = dict(self.cfg.get("headers") or {})
        if self.cfg.get("token"):
            headers["Authorization"] = f"Bearer {self.cfg['token']}"
        with httpx.Client(base_url=self.cfg["url"].rstrip("/"), headers=headers, timeout=30,
                          verify=self.cfg.get("verify_tls", True), transport=self.cfg.get("_transport")) as c:
            r = c.get("/" + obj.lstrip("/"), params=self.cfg.get("params"))
            r.raise_for_status()
            return r.text

    def list_objects(self):
        return [{"object": o} for o in self.cfg.get("objects", [])]

    def text(self, obj):
        return self._get(obj)

    def binary(self, obj):
        return self._get(obj).encode("latin-1", errors="ignore")

    def lines(self, obj, limit=None):
        ls = self._get(obj).splitlines()
        return ls[:limit] if limit else ls


# ----------------------------------------------------------------------
class KafkaConnector(Connector):
    """Kafka：obj = topic。按行消费一批消息（值作为文本行），再由 parse 的行式格式解析。需安装 kafka-python。"""
    type = "kafka"

    def list_objects(self):
        from kafka import KafkaConsumer
        c = KafkaConsumer(bootstrap_servers=self.cfg["bootstrap_servers"])
        try:
            return [{"object": t} for t in sorted(c.topics()) if not t.startswith("__")]
        finally:
            c.close()

    def lines(self, obj, limit=None):
        from kafka import KafkaConsumer
        c = KafkaConsumer(obj, bootstrap_servers=self.cfg["bootstrap_servers"], auto_offset_reset=self.cfg.get("offset", "earliest"),
                          enable_auto_commit=False, consumer_timeout_ms=int(self.cfg.get("timeout_ms", 5000)),
                          group_id=self.cfg.get("group_id"))
        out = []
        try:
            for m in c:
                out.append(m.value.decode("utf-8", errors="replace"))
                if len(out) >= (limit or int(self.cfg.get("max_messages", 100000))):
                    break
        finally:
            c.close()
        return out


TYPES = {c.type: c for c in (FileConnector, SQLConnector, ESConnector, HTTPConnector, KafkaConnector)}
TYPE_DOC = {
    "file": {"root": "目录路径"},
    "sql": {"url": "SQLAlchemy URL，如 mysql+pymysql://u:p@h/db、postgresql://…、clickhouse+http://…、sqlite:///x.db"},
    "elasticsearch": {"url": "http://es:9200", "username": "可选", "password": "可选", "api_key": "可选", "verify_tls": "true/false"},
    "http": {"url": "http://host/api", "token": "可选", "objects": "可用路径列表"},
    "kafka": {"bootstrap_servers": "k1:9092,k2:9092", "offset": "earliest/latest", "max_messages": "单次最多消费条数"},
}


def make_connector(name: str, cfg: dict) -> Connector:
    t = cfg.get("type")
    if t not in TYPES:
        raise ValueError(f"未知连接器类型 {t}，可用: {list(TYPES)}")
    return TYPES[t](name, **{k: v for k, v in cfg.items() if k != "type"})
