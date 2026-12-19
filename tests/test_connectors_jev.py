"""连接器（ES/HTTP/SQL）+ System One Jev 客户端测试（用 httpx.MockTransport 模拟服务端）。"""
import json, shutil, sys
from pathlib import Path
import httpx
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent))
from _fixtures import C2_HOST, CENTER_SHADOW, SPOOF_HOST  # noqa: E402
from zjg.ops import Catalog, Workspace, call_op
from zjg import jev, recipes  # noqa

TMP = Path("/tmp/zjg_test"); shutil.rmtree(TMP, ignore_errors=True); (TMP / "config").mkdir(parents=True)
shutil.copy(ROOT / "config/catalog.base.yaml", TMP / "config/catalog.yaml")
cat = Catalog(ROOT / "data/raw", TMP / "config/catalog.yaml", ROOT / "recipes")
ws = Workspace(cat)

# ---- Elasticsearch：模拟 _cat/indices + _search(search_after 分页) ----
docs = [{"@timestamp": f"2026-11-23T10:00:{i:02d}", "source": {"ip": C2_HOST}, "destination": {"ip": "45.77.12.9", "port": 8443},
         "network": {"bytes": 700}} for i in range(12)]
def es(req: httpx.Request):
    if req.url.path == "/_cat/indices":
        return httpx.Response(200, json=[{"index": "flow-2026.11.23", "docs.count": "12"}, {"index": ".kibana", "docs.count": "1"}])
    body = json.loads(req.content)
    start = body.get("search_after", [-1])[0] + 1
    hits = [{"_source": d, "sort": [start + i]} for i, d in enumerate(docs[start:start + body["size"]])]
    return httpx.Response(200, json={"hits": {"hits": hits}})
cat.connectors_cfg["siem_es"] = {"type": "elasticsearch", "url": "http://es:9200", "_transport": httpx.MockTransport(es), "max_docs": 100}
cat.connectors_cfg["siem_es"]["_transport"]  # noqa
from zjg.connectors import ESConnector
cat._conns["siem_es"] = ESConnector("siem_es", url="http://es:9200", _transport=httpx.MockTransport(es), max_docs=100)
objs = call_op(ws, "list_objects", {"connector": "siem_es"})["objects"]
assert [o["object"] for o in objs] == ["flow-2026.11.23"], objs
call_op(ws, "register_source", {"name": "es_flow", "connector": "siem_es", "object": "flow-*"})
sn = call_op(ws, "sniff_source", {"source": "es_flow"})
assert sn["format_guess"] == "es" and "source.ip" in sn["columns"], sn
# ES 也走同一套原语：parse(es) → rename → cast → register_view，追加为 session 视图
cat._conns["siem_es"].cfg["max_docs"] = 5  # 测分页：size=5 分 3 页
r = call_op(ws, "parse", {"source": "es_flow", "format": "es", "options": {"query": {"match_all": {}}}, "limit": 12})
assert r["rows"] == 12, r["rows"]
steps = [{"op": "parse", "args": {"source": "es_flow", "format": "es", "options": {"query": {"term": {"destination.port": 8443}}}}, "as": "raw"},
         {"op": "rename", "args": {"input": "$raw", "mapping": {"@timestamp": "ts", "source.ip": "src_ip", "destination.ip": "dst_ip",
                                                               "destination.port": "dst_port", "network.bytes": "bytes_up"}}, "as": "r"},
         {"op": "cast", "args": {"input": "$r", "columns": {"ts": "datetime"}}, "as": "out"}]
call_op(ws, "register_view", {"kind": "session", "source": "es_flow", "steps": steps, "persist": False})
assert len(cat.views["session"]) == 2
n_before = len(cat.views["session"]) and len(Catalog(ROOT / "data/raw", ROOT / "config/catalog.base.yaml", ROOT / "recipes").load_kind("session"))
assert len(cat.load_kind("session")) == n_before + 5, (len(cat.load_kind("session")), n_before)  # max_docs=5 限流生效
print("ES 连接器 ✓（索引发现 / 嗅探 / 分页 / 作为第二个 session 视图合并）")

# ---- HTTP：JSON 接口 ----
def api(req):
    return httpx.Response(200, json={"data": {"items": [{"ip": "10.9.9.9", "mac": "aa:bb"}]}})
from zjg.connectors import HTTPConnector
cat.connectors_cfg["cmdb_api"] = {"type": "http", "url": "http://cmdb", "objects": ["api/assets"]}
cat._conns["cmdb_api"] = HTTPConnector("cmdb_api", url="http://cmdb", objects=["api/assets"], _transport=httpx.MockTransport(api))
call_op(ws, "register_source", {"name": "cmdb_api_assets", "connector": "cmdb_api", "object": "api/assets"})
r = call_op(ws, "parse", {"source": "cmdb_api_assets", "format": "json", "options": {"records_path": "data.items"}})
assert r["rows"] == 1 and r["preview"][0]["ip"] == "10.9.9.9"
print("HTTP 连接器 ✓")

# ---- SQL（sqlite URL，真实环境换 mysql/pg/clickhouse URL）----
import sqlite3
expect = sqlite3.connect(ROOT / "data/raw/asset_cmdb.sqlite").execute("SELECT count(*) FROM t_asset WHERE category='服务器'").fetchone()[0]
r = call_op(ws, "parse", {"source": "cmdb", "format": "sql", "options": {"query": "SELECT asset_ip, category FROM t_asset WHERE category='服务器'"}})
assert r["rows"] == expect, (r["rows"], expect)
try:
    call_op(ws, "parse", {"source": "cmdb", "format": "sql", "options": {"query": "DELETE FROM t_asset"}})
    raise SystemExit("应拒绝写操作")
except ValueError:
    pass
print("SQL 连接器 ✓（含只读保护）")
assert "_transport" not in (TMP / "config/catalog.yaml").read_text()

# ---- System One Jev ----
seen = {}
def s1(req):
    body = json.loads(req.content); seen.update(body)
    assert req.url.path == "/v1/systemone"
    return httpx.Response(200, json={"answers": {
        "asset_type": {"type": "choice", "choice": "服务器", "probabilities": {"服务器": 0.8, "应用系统": 0.15, "用户终端": 0.05}, "confidence": 0.8},
        "c2_beacon": {"type": "noul", "noul": 0.12}}, "usage": {"input_tokens": 50}, "elapsedMs": 90})
jev.JEV_BACKEND = jev.SystemOneJev("http://127.0.0.1:11434", "strands-decider", transport=httpx.MockTransport(s1))
r = call_op(ws, "jev_decide", {"state": "x", "features": {"uniq_src": 30}, "presets": ["asset_type", "c2_beacon"]})
assert seen["questions"]["asset_type"]["type"] == "choice" and "服务器" in seen["questions"]["asset_type"]["criteria"]
assert seen["questions"]["c2_beacon"]["type"] == "noul"
assert r["backend"] == "systemone" and r["decisions"]["asset_type"]["answer"] == "服务器" and r["decisions"]["c2_beacon"]["distribution"]["是"] == 0.12
# 后端不可用 → 回退启发式且注明
jev.JEV_BACKEND = jev.SystemOneJev("http://127.0.0.1:1", "x", timeout=0.5)
r = call_op(ws, "jev_decide", {"state": "x", "features": {}, "presets": ["asset_type"]})
assert r["backend"].startswith("heuristic(回退"), r["backend"]
print("System One Jev ✓（请求契约 / choice+noul 解析 / 不可用时回退）")
