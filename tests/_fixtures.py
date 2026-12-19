"""测试夹具：按"场景语义"从 ground truth 取 IP，测试不依赖具体拓扑/网段（换拓扑重新生成数据后测试照样可跑）。"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TRUTH = json.loads((ROOT / "data/raw/_ground_truth.json").read_text())


def ip_of(pred) -> str:
    return next(ip for ip, t in TRUTH.items() if pred(t))


C2_HOST = ip_of(lambda t: "C2" in t["说明"])              # 失陷终端（C2 心跳 + 横向扫描）
CENTER_SHADOW = ip_of(lambda t: "中心" in t["层级"])       # 未登记的中心汇聚节点
SPOOF_HOST = ip_of(lambda t: "伪装" in t["类型"])          # TTL/UA 矛盾 + P2P


def run_dir(name: str) -> Path:
    """真实模型实验的结果目录：experiments/<日期>_<名称>/，并把 stdout 同步写入 run.log（不再只放 /tmp，避免被系统清理）。"""
    import datetime
    import sys
    d = ROOT / "experiments" / f"{datetime.date.today():%Y-%m-%d}_{name}"
    d.mkdir(parents=True, exist_ok=True)
    log = open(d / "run.log", "a", buffering=1)

    class _Tee:
        def __init__(self, *s): self.s = s
        def write(self, x):
            for s in self.s:
                s.write(x)
                s.flush()
        def flush(self):
            for s in self.s:
                s.flush()
    sys.stdout = _Tee(sys.__stdout__, log)
    return d
