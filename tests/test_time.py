"""时间口径回归：epoch（UTC 绝对时间）、带偏移文本、本地文本，进入视图后必须是同一个本地墙上时间。"""
import sys
from pathlib import Path
import pandas as pd
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from zjg.ops import Catalog, Workspace, call_op  # noqa: E402
cat = Catalog(ROOT / "data/raw", ROOT / "config/catalog.base.yaml", ROOT / "recipes")
ws = Workspace(cat)
local = pd.Timestamp("2026-11-20 09:30:00")                       # 东八区墙上时间
epoch_ms = int(local.tz_localize("Asia/Shanghai").timestamp() * 1000)
df = pd.DataFrame({"a": [epoch_ms], "b": ["2026-11-20T01:30:00Z"], "c": ["2026-11-20T09:30:00+08:00"], "d": ["2026-11-20 09:30:00"]})
h = ws.put(df, "t")
call_op(ws, "cast", {"input": h, "columns": {"a": "epoch_ms", "b": "datetime", "c": "datetime", "d": "datetime"}, "as": "o"})
o = ws.table("o").iloc[0]
assert all(o[k] == local for k in "abcd"), o.to_dict()
print("时间口径 ✓（epoch / Z / +08:00 / 本地文本 → 同一本地时间）")
