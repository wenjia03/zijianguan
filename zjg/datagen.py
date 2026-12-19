"""合成数据生成器：按 config/topology.yaml 模拟"国家局 + 下属单位"内网 28 天的多源日志。

- 拓扑（单位、网段、网段规划、规模、是否有 DHCP）全部来自 topology.yaml；IP 固定绑定在机器上。
- 刻意让各数据源格式与字段命名不统一（模拟不同厂商/探针），用于验证"连接器 + 格式原语"的通用接入。
- 埋入的未知资产场景写入 data/raw/_ground_truth.json，仅用于评估，Agent 看不到。
"""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd
import yaml

RNG = random.Random(20261124)
NP = np.random.default_rng(20261124)

END = datetime(2026, 11, 24, 0, 0, 0)
DAYS = 28
NEW_WINDOW_DAYS = 7  # 新增判定窗口（见 docs/novelty_definition.md）
START = END - timedelta(days=DAYS)

import os
TOPO = yaml.safe_load(Path(os.environ.get("ZJG_TOPOLOGY") or Path(__file__).resolve().parent.parent / "config" / "topology.yaml").read_text())
LV_C, LV_U = TOPO["level_names"]["center"], TOPO["level_names"]["unit"]
CENTER = TOPO["center"]["name"]
CP = ".".join(TOPO["center"]["cidr"].split(".")[:2])                       # 国家局前缀，如 10.1
UNIT_PREFIX = {u["name"]: ".".join(u["cidr"].split(".")[:2]) for u in TOPO["units"]}
UNIT_NAMES = list(UNIT_PREFIX)
A, B, C = (UNIT_PREFIX[n] for n in UNIT_NAMES[:3])                          # 场景分布用前三个单位
UA_, UB_, UC_ = UNIT_NAMES[:3]
EXCEL_UNIT = next((u["name"] for u in TOPO["units"] if u.get("ledger") == "excel"), None)
SIZE = TOPO.get("per_unit", {"terminals": 24, "ops": 3, "servers": 3})
WITH_DHCP = bool(TOPO.get("dhcp", True))
OA, REPORT, DNS, FILES, FW, AUDIT = (f"{CP}.1.10", f"{CP}.1.20", f"{CP}.1.53", f"{CP}.1.30", f"{CP}.2.1", f"{CP}.2.10")


def unit_map_rows():
    rows = [dict(cidr=TOPO["center"]["cidr"], unit=CENTER, unit_code=TOPO["center"]["code"], level=LV_C, parent_unit="",
                 segment_type="", segment_name="", nat=0, valid_from="2024-01-01", valid_to="", note="单位地址块")]
    for x, typ in TOPO["center"]["segments"].items():
        rows.append(dict(cidr=f"{CP}.{x}.0/24", unit=CENTER, unit_code=TOPO["center"]["code"], level=LV_C, parent_unit="",
                         segment_type=typ, segment_name=f"{CENTER}{typ}", nat=0, valid_from="2024-01-01", valid_to="", note="规划网段"))
    for u in TOPO["units"]:
        pre = UNIT_PREFIX[u["name"]]
        rows.append(dict(cidr=u["cidr"], unit=u["name"], unit_code=u["code"], level=LV_U, parent_unit=CENTER,
                         segment_type="", segment_name="", nat=0, valid_from="2024-01-01", valid_to="", note="单位地址块"))
        for x, typ in TOPO["unit_segments"].items():
            rows.append(dict(cidr=f"{pre}.{x}.0/24", unit=u["name"], unit_code=u["code"], level=LV_U, parent_unit=CENTER,
                             segment_type=typ, segment_name=f"{u['name']}{typ}", nat=0, valid_from="2024-01-01", valid_to="", note="规划网段"))
    return rows


WIN_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0 Safari/537.36"
LINUX_UA = "curl/7.81.0"
KYLIN_UA = "Mozilla/5.0 (X11; Kylin V10 SP1; Linux aarch64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0 Safari/537.36"
UOS_UA = "Mozilla/5.0 (X11; UOS 20; Linux x86_64) AppleWebKit/537.36 Chrome/101.0 Safari/537.36"

FP = {
    "windows": dict(ttl=128, win=64240, mss=1460, df=1, opts="MSS,NOP,WS,NOP,NOP,SACK"),
    "linux": dict(ttl=64, win=29200, mss=1460, df=1, opts="MSS,SACK,TS,NOP,WS"),
    "kylin": dict(ttl=64, win=64240, mss=1460, df=1, opts="MSS,SACK,TS,NOP,WS"),
    "netdev": dict(ttl=255, win=4128, mss=536, df=0, opts="MSS"),
}
DHCP = {
    "windows": dict(Opt55="1,3,6,15,31,33,43,44,46,47,119,121,249,252", Opt60="MSFT 5.0"),
    "linux": dict(Opt55="1,28,2,3,15,6,119,12,44,47,26,121,42", Opt60="dhcpcd-9.4.1"),
    "kylin": dict(Opt55="1,28,2,3,15,6,119,12,44,47,26,121,42", Opt60="kylin-nm"),
}


def rand_mac() -> str:
    return "00:" + ":".join(f"{RNG.randint(0, 255):02x}" for _ in range(5))


class Net:
    def __init__(self):
        self.sessions: list[dict] = []
        self.fps: list[dict] = []
        self.ua: list[dict] = []
        self.dhcp: list[dict] = []
        self.dns: list[dict] = []
        self.arp: list[dict] = []
        self.ledger: list[dict] = []
        self.truth: dict[str, dict] = {}

    # ---------- primitive emitters ----------
    def sess(self, ts, sip, dip, dport, up, down, dur=None, proto="TCP", state="SF", sport=None):
        dur = dur if dur is not None else max(0.05, NP.exponential(20))
        self.sessions.append(dict(
            sip=sip, dip=dip, sport=sport or RNG.randint(1025, 65000), dport=dport, proto=proto,
            start_time=ts.strftime("%Y-%m-%d %H:%M:%S"),
            end_time=(ts + timedelta(seconds=float(dur))).strftime("%Y-%m-%d %H:%M:%S"),
            up_bytes=int(max(40, up)), down_bytes=int(max(0, down)),
            pkts=int(max(1, (up + down) / 900)), conn_state=state,
        ))

    def host_meta(self, ip, os_kind, mac, ua=None, hostname=None, ttl_override=None, when=None):
        when = when or START + timedelta(hours=RNG.randint(1, 30))
        fp = dict(FP[os_kind])
        if ttl_override:
            fp["ttl"] = ttl_override
        self.fps.append(dict(ip=ip, seen=when.isoformat(), **fp))
        if ua:
            for _ in range(3):
                t = when + timedelta(hours=RNG.randint(0, 200))
                self.ua.append(dict(client_ip=ip, ts=t.strftime("%Y-%m-%d %H:%M:%S"),
                                    host=RNG.choice(["oa.gov.local", "report.gov.local", "update.local"]), user_agent=ua))
        if WITH_DHCP and os_kind in DHCP:
            self.dhcp.append(dict(ClientMAC=mac, AssignedIP=ip, Hostname=hostname or "", LeaseTime=86400,
                                  EventTime=int(when.timestamp()) * 1000, **DHCP[os_kind]))
        self.arp.append(dict(ts=when.strftime("%Y-%m-%d %H:%M:%S"), ip=ip, mac=mac))

    def dnsq(self, ts, client, qname, qtype="A", rcode="NOERROR"):
        self.dns.append(dict(ts=ts.strftime("%Y-%m-%d %H:%M:%S"), client=client, qname=qname, qtype=qtype, rcode=rcode))


def work_times(day: datetime, n: int, start_h=8, end_h=18):
    out = []
    for _ in range(n):
        h = RNG.uniform(start_h, end_h)
        out.append(day + timedelta(hours=h))
    return out


def any_times(day: datetime, n: int):
    return [day + timedelta(seconds=RNG.uniform(0, 86400)) for _ in range(n)]


def days(skip_weekend=True, from_day=0):
    for d in range(from_day, DAYS):
        day = START + timedelta(days=d)
        if skip_weekend and day.weekday() >= 5:
            continue
        yield d, day


def generate(out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    net = Net()

    # ---------------- 国家局：中心服务器 + 安全设备（已登记） ----------------
    for ip, name in ((OA, "OA系统"), (REPORT, "数据上报平台"), (DNS, "DNS服务器"), (FILES, "文件交换服务器")):
        mac = rand_mac()
        net.ledger.append(dict(ip=ip, mac=mac, name=name, unit=CENTER, asset_type="服务器", os="Linux", owner="信息中心", registered_at="2024-03-01"))
        net.host_meta(ip, "linux", mac)
    for ip, name, typ in ((FW, "互联网边界防火墙", "互联边界"), (AUDIT, "安全审计系统", "安全保密产品")):
        mac = rand_mac()
        net.ledger.append(dict(ip=ip, mac=mac, name=name, unit=CENTER, asset_type=typ, os="专用", owner="安全处", registered_at="2024-03-01"))
        net.host_meta(ip, "netdev", mac)

    # ---------------- 下属单位：终端 / 运维终端 / 业务服务器（已登记） ----------------
    terms_of, servers_of = {}, {}
    for unit, pre in UNIT_PREFIX.items():
        terms = [f"{pre}.8.{i}" for i in range(10, 10 + SIZE["terminals"])]
        ops = [f"{pre}.7.{i}" for i in range(5, 5 + SIZE["ops"])]
        servers = [f"{pre}.5.{i}" for i in range(10, 10 + SIZE["servers"])]
        terms_of[unit], servers_of[unit] = terms, servers
        for ip in terms:
            mac = rand_mac()
            os_kind = "kylin" if RNG.random() < 0.2 else "windows"
            net.ledger.append(dict(ip=ip, mac=mac, name=f"{unit}办公终端", unit=unit, asset_type="用户终端",
                                   os="麒麟V10" if os_kind == "kylin" else "Windows10", owner="业务处", registered_at="2025-01-10"))
            net.host_meta(ip, os_kind, mac, ua=KYLIN_UA if os_kind == "kylin" else WIN_UA, hostname=f"PC-{ip.split('.')[-1]}")
        for ip in ops:
            mac = rand_mac()
            net.ledger.append(dict(ip=ip, mac=mac, name=f"{unit}运维终端", unit=unit, asset_type="运维终端", os="Windows10",
                                   owner="运维组", registered_at="2025-01-10"))
            net.host_meta(ip, "windows", mac, ua=WIN_UA)
        for ip in servers:
            mac = rand_mac()
            net.ledger.append(dict(ip=ip, mac=mac, name=f"{unit}业务服务器", unit=unit, asset_type="服务器", os="Linux",
                                   owner="信息科", registered_at="2025-01-10"))
            net.host_meta(ip, "linux", mac)
        # 终端：5×8，访问本单位服务器与国家局 OA/上报/文件/DNS
        for ip in terms:
            for d, day in days():
                for ts in work_times(day, RNG.randint(15, 30)):
                    r = RNG.random()
                    if r < 0.45:
                        net.sess(ts, ip, OA, 443, NP.normal(3000, 800), NP.normal(40000, 9000))
                    elif r < 0.6:
                        net.sess(ts, ip, REPORT, 443, NP.normal(9000, 3000), NP.normal(5000, 1000))
                    elif r < 0.85:
                        net.sess(ts, ip, RNG.choice(servers), 443, NP.normal(2500, 600), NP.normal(25000, 8000))
                    elif r < 0.92:
                        net.sess(ts, ip, FILES, 445, NP.normal(5000, 1000), NP.normal(80000, 20000))
                    else:
                        net.sess(ts, ip, DNS, 53, 80, 160, dur=0.02, proto="UDP")
                        net.dnsq(ts, ip, RNG.choice(["oa.gov.local", "report.gov.local", "files.gov.local"]))
        # 运维终端：SSH 到本单位服务器
        for ip in ops:
            for d, day in days():
                for ts in work_times(day, RNG.randint(4, 10)):
                    net.sess(ts, ip, RNG.choice(servers), 22, NP.normal(4000, 900), NP.normal(15000, 4000), dur=NP.normal(600, 200))
        # 业务服务器：7×24 每小时向国家局上报（已知业务对端的定时任务，属正常）
        for sv in servers:
            for d in range(DAYS):
                day = START + timedelta(days=d)
                for h in range(24):
                    net.sess(day + timedelta(hours=h, minutes=RNG.uniform(0, 2)), sv, REPORT, 8443,
                             NP.normal(60000, 8000), NP.normal(2000, 300), dur=NP.normal(8, 2))

    # ---------------- 未知 / 异常资产场景 ----------------
    def truth(ip, **kw):
        net.truth[ip] = kw
    UL = f"{LV_U}节点"

    # U1 单位A 服务器区：未登记 Web 服务器（新增）
    u1 = f"{A}.5.20"
    net.host_meta(u1, "linux", rand_mac(), when=START + timedelta(days=23))
    for d, day in days(from_day=23):
        for ts in work_times(day, 120):
            net.sess(ts, RNG.choice(terms_of[UA_]), u1, RNG.choice([80, 443, 443]), NP.normal(1500, 300), NP.normal(30000, 8000))
    for d in range(23, DAYS):
        day = START + timedelta(days=d)
        for ts in any_times(day, 30):
            if RNG.random() < 0.05:
                net.sess(ts, f"{A}.7.5", u1, 22, 2000, 8000, dur=200)
            net.sess(ts, u1, DNS, 53, 80, 160, dur=0.02, proto="UDP")
    truth(u1, 类型="服务器", 层级=UL, 新旧="新增", 风险="中", 说明=f"未登记的 Web 服务器，被{UA_}大量终端访问")

    # U2 单位A 办公终端区：未登记 Windows 终端（新增，行为正常）
    u2 = f"{A}.8.101"
    net.host_meta(u2, "windows", rand_mac(), ua=WIN_UA, hostname="DESKTOP-7Q2K1", when=START + timedelta(days=24))
    for d, day in days(from_day=24):
        for ts in work_times(day, 25):
            net.sess(ts, u2, RNG.choice([OA, REPORT, f"{A}.5.10"]), 443, NP.normal(3000, 600), NP.normal(35000, 7000))
    truth(u2, 类型="用户终端", 层级=UL, 新旧="新增", 风险="低", 说明="新接入未登记的办公终端，行为正常")

    # U3 单位B 办公终端区：失陷终端（C2 心跳 + 凌晨横向扫描）
    u3 = f"{B}.8.66"
    net.host_meta(u3, "windows", rand_mac(), ua=WIN_UA, hostname="PC-FIN-03", when=START + timedelta(days=22))
    c2 = "45.77.12.9"
    for d, day in days(from_day=22):
        for ts in work_times(day, 20):
            net.sess(ts, u3, RNG.choice([OA, f"{B}.5.10"]), 443, NP.normal(3000, 600), NP.normal(30000, 6000))
    t = START + timedelta(days=23)
    while t < END:
        net.sess(t, u3, c2, 8443, NP.normal(420, 15), NP.normal(310, 10), dur=NP.normal(1.2, 0.1))
        t += timedelta(seconds=float(NP.normal(300, 12)))
    net.dnsq(START + timedelta(days=23), u3, "cdn-sync.update-check.top")
    scan_day = START + timedelta(days=26, hours=2)
    targets = [f"{B}.8.{i}" for i in range(2, 60)] + [f"{B}.7.{i}" for i in range(1, 10)]
    for i, tgt in enumerate(targets):
        for port in (445, 3389):
            ok = tgt in terms_of[UB_] and port == 445 and RNG.random() < 0.3
            net.sess(scan_day + timedelta(seconds=i * 3 + (port == 3389)), u3, tgt, port, 120, 60 if ok else 0, dur=0.3,
                     state="SF" if ok else "REJ")
    truth(u3, 类型="用户终端", 层级=UL, 新旧="新增", 风险="高", 说明="C2 周期心跳(300s)到境外稀有 IP + 凌晨横向扫描 445/3389")

    # U4 国家局未规划网段：未登记的汇聚节点（被 3 个单位访问，影子 IT / 数据收集）
    u4 = f"{CP}.9.9"
    net.host_meta(u4, "linux", rand_mac(), when=START + timedelta(days=2))
    for unit in UNIT_NAMES:
        srcs = terms_of[unit][:8] + servers_of[unit]
        for d in range(2, DAYS):
            day = START + timedelta(days=d)
            for ts in any_times(day, 34):
                net.sess(ts, RNG.choice(srcs), u4, 8080, NP.normal(80000, 20000), NP.normal(1500, 300), dur=NP.normal(30, 8))
    truth(u4, 类型="服务器/应用系统", 层级=f"{LV_C}节点", 新旧="存量未登记", 风险="中高",
          说明="位于国家局未规划网段、长期存在但未登记的汇聚节点，3 个单位上行汇聚流量，影子 IT 或数据收集")

    # U5 单位C：未登记的信创（麒麟）终端
    u5 = f"{C}.8.45"
    net.host_meta(u5, "kylin", rand_mac(), ua=KYLIN_UA, hostname="kylin-pc", when=START + timedelta(days=23))
    for d, day in days(from_day=23):
        for ts in work_times(day, 22):
            net.sess(ts, u5, RNG.choice([OA, f"{C}.5.10"]), 443, NP.normal(2800, 500), NP.normal(30000, 6000))
    truth(u5, 类型="用户终端", 层级=UL, 新旧="新增", 风险="低", 说明="信创麒麟终端，未登记")

    # U6/U7 单位C 未规划网段：TTL 与 UA 不一致（伪装） + P2P 致密团簇 + 外联发散
    u6, u7 = f"{C}.9.200", f"{C}.9.201"
    peers = [u6, u7, f"{C}.9.202", f"{C}.9.203"]
    net.host_meta(u6, "windows", rand_mac(), ua=LINUX_UA, when=START + timedelta(days=22))
    net.host_meta(u7, "linux", rand_mac(), when=START + timedelta(days=22))
    for pp in peers[2:]:
        net.host_meta(pp, "linux", rand_mac(), when=START + timedelta(days=22))
    for d in range(22, DAYS):
        day = START + timedelta(days=d)
        for ts in any_times(day, 60):
            a, b = RNG.sample(peers, 2)
            net.sess(ts, a, b, RNG.choice([6881, 6889, 51413]), NP.normal(200000, 50000), NP.normal(200000, 50000), dur=NP.normal(120, 30))
        for ts in any_times(day, 40):
            ext = f"{RNG.choice([91, 103, 185, 213])}.{RNG.randint(1, 254)}.{RNG.randint(1, 254)}.{RNG.randint(1, 254)}"
            net.sess(ts, u6, ext, RNG.choice([6881, 51413, 443]), NP.normal(50000, 20000), NP.normal(80000, 30000))
    truth(u6, 类型="用户终端(伪装)", 层级=UL, 新旧="新增", 风险="中高", 说明="TTL=128(Windows) 与 UA=curl(Linux) 不一致；P2P 团簇 + 外联发散")
    truth(u7, 类型="未知/其他", 层级=UL, 新旧="新增", 风险="中", 说明="P2P 致密团簇成员")

    # U8 单位B 互联边界区：台账遗漏的网络设备（TTL255，整点 Syslog、运维 SNMP 轮询）
    u8 = f"{B}.0.1"
    net.host_meta(u8, "netdev", rand_mac(), when=START)
    for d in range(DAYS):
        day = START + timedelta(days=d)
        for h in range(24):
            net.sess(day + timedelta(hours=h, seconds=RNG.uniform(0, 3)), u8, AUDIT, 514, 1200, 0, dur=0.01, proto="UDP")
        for ts in any_times(day, 10):
            net.sess(ts, f"{B}.7.5", u8, 161, 300, 1500, dur=0.05, proto="UDP")
    truth(u8, 类型="互联边界/网络设备", 层级=UL, 新旧="存量未登记", 风险="低", 说明="台账遗漏的网络设备，整点 Syslog 外送，运维 SNMP 轮询")

    # U9 单位B：台账内终端被替换（MAC 变更 + TTL 指纹突变 + 开始 SSH 同网段）
    u9 = f"{B}.8.20"
    led = next(x for x in net.ledger if x["ip"] == u9)
    new_mac = rand_mac()
    net.host_meta(u9, "linux", new_mac, ua=LINUX_UA, when=START + timedelta(days=24, hours=9))
    for d, day in days(from_day=24):
        for ts in any_times(day, 30):
            net.sess(ts, u9, RNG.choice(terms_of[UB_]), 22, 3000, 9000, dur=NP.normal(30, 5))
    truth(u9, 类型="用户终端(疑似被替换)", 层级=UL, 新旧="存量-疑似替换", 风险="中高",
          说明=f"台账 MAC {led['mac']} → 实际 {new_mac}，TTL 128→64，开始向同网段终端发起 SSH")

    # U10 单位A：台账已报废但仍在线（报废流程只改了台账，设备没有下架）
    u10 = f"{A}.8.15"
    led10 = next(x for x in net.ledger if x["ip"] == u10)
    led10["status"], led10["updated_at"] = "报废", "2026-10-15"
    truth(u10, 类型="用户终端", 层级=UL, 新旧="台账已注销仍活跃", 风险="中", 说明="台账于 2026-10-15 标记报废，但设备仍每天正常上线访问业务系统")

    # U11 单位C 运维管理区：失陷运维终端（凌晨 445/3389 广度扫描，部分服务器被成功建立连接）
    u11 = f"{C}.7.20"
    net.host_meta(u11, "windows", rand_mac(), ua=WIN_UA, hostname="OPS-C-20", when=START + timedelta(days=23))
    for d, day in days(from_day=23):
        for ts in work_times(day, 10):
            net.sess(ts, u11, RNG.choice(servers_of[UC_]), 22, NP.normal(4000, 800), NP.normal(12000, 3000), dur=NP.normal(300, 100))
    for night in (25, 26):
        scan = START + timedelta(days=night, hours=1)
        targets = terms_of[UC_] + servers_of[UC_] + [f"{C}.8.{i}" for i in range(40, 60)]
        for i, tgt in enumerate(targets):
            for port in (445, 3389):
                ok = tgt in servers_of[UC_] and RNG.random() < 0.5
                net.sess(scan + timedelta(seconds=i * 4 + (port == 3389) * 2), u11, tgt, port, 140, 80 if ok else 0, dur=0.3,
                         state="SF" if ok else "REJ")
    truth(u11, 类型="运维终端(失陷)", 层级=UL, 新旧="新增", 风险="高",
          说明="运维终端失陷：凌晨对全单位 445/3389 横向扫描，多台业务服务器被成功建立管理连接")

    # U12 单位A 服务器区：未登记服务器低速 SSH 横向探测（低慢扫描：全天散布、持续一周、每次一台）
    u12 = f"{A}.5.30"
    net.host_meta(u12, "linux", rand_mac(), when=START + timedelta(days=21))
    slow_targets = servers_of[UA_] + servers_of[UB_] + [f"{A}.7.{i}" for i in range(5, 8)] + [f"{B}.7.{i}" for i in range(5, 8)]
    for d in range(21, DAYS):
        day = START + timedelta(days=d)
        for ts in any_times(day, RNG.randint(10, 16)):
            tgt = RNG.choice(slow_targets)
            ok = tgt in servers_of[UA_] + servers_of[UB_] and RNG.random() < 0.2
            net.sess(ts, u12, tgt, 22, 150, 60 if ok else 0, dur=0.2, state="SF" if ok else "REJ")
        net.sess(day + timedelta(hours=RNG.uniform(0, 24)), u12, DNS, 53, 80, 160, dur=0.02, proto="UDP")
    truth(u12, 类型="服务器", 层级=UL, 新旧="新增", 风险="中",
          说明="未登记服务器持续低速 SSH 横向探测（全天少量散布、持续一周），疑慢速凭据收集")

    # U13 国家局未规划网段：未登记终端跨单位 445 扫描（一个下午横扫三个单位办公终端区）
    u13 = f"{CP}.4.30"
    net.host_meta(u13, "windows", rand_mac(), ua=WIN_UA, hostname="GJ-PC-430", when=START + timedelta(days=25))
    for d, day in days(from_day=25):
        for ts in work_times(day, 14):
            net.sess(ts, u13, OA, 443, NP.normal(2800, 600), NP.normal(32000, 7000))
    scan = START + timedelta(days=27, hours=14)
    cross_targets = terms_of[UA_] + terms_of[UB_] + terms_of[UC_]
    for i, tgt in enumerate(cross_targets):
        ok = RNG.random() < 0.1
        net.sess(scan + timedelta(seconds=i * 12), u13, tgt, 445, 130, 70 if ok else 0, dur=0.3, state="SF" if ok else "REJ")
    truth(u13, 类型="用户终端", 层级=f"{LV_C}节点", 新旧="新增", 风险="中高",
          说明="位于未规划网段的未登记终端，一个下午内对三个下属单位办公终端区发起 445 横向扫描（72 台目标）")

    write_all(net, out_dir)
    return {"sessions": len(net.sessions), "ledger": len(net.ledger), "unknown_scenarios": len(net.truth), "dhcp": WITH_DHCP,
            "units": [CENTER] + UNIT_NAMES}


def write_all(net: "Net", out_dir: Path) -> None:
    import sqlite3
    from xml.sax.saxutils import escape

    # 1) 会话日志：CSV
    pd.DataFrame(net.sessions).sort_values("start_time").to_csv(out_dir / "sessions_netflow.csv", index=False)
    # 2) 协议栈指纹：JSONL
    with open(out_dir / "tcp_fingerprint.jsonl", "w") as f:
        for r in net.fps:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    # 3) HTTP UA：嵌套 JSON（需要 records_path + flatten）
    recs = [{"client": {"ip": r["client_ip"]}, "@timestamp": r["ts"], "http": {"host": r["host"], "ua": r["user_agent"]}}
            for r in net.ua]
    (out_dir / "http_ua.json").write_text(json.dumps({"probe": "ua-sensor-01", "count": len(recs), "records": recs},
                                                      ensure_ascii=False))
    # 4) DHCP：XML（无预置视图，需 LLM 自行组装解析链）；拓扑配置 dhcp=false 时不生成
    if not WITH_DHCP:
        (out_dir / "dhcp_events.xml").unlink(missing_ok=True)
    else:
      with open(out_dir / "dhcp_events.xml", "w") as f:
        f.write('<?xml version="1.0" encoding="UTF-8"?>\n<dhcpEvents vendor="xx-ipam">\n')
        for r in net.dhcp:
            f.write("  <event>" + "".join(f"<{k}>{escape(str(v))}</{k}>" for k, v in r.items()) + "</event>\n")
        f.write("</dhcpEvents>\n")
    # 5) DNS：syslog 文本（无预置视图，需 regex 解析）
    with open(out_dir / "dns_syslog.log", "w") as f:
        for r in sorted(net.dns, key=lambda x: x["ts"]):
            ts = r["ts"].replace(" ", "T")
            f.write(f"{ts}+08:00 dns01 named[2211]: client @0x7f3a {r['client']}#{RNG.randint(1025, 65000)} "
                    f"({r['qname']}): query: {r['qname']} IN {r['qtype']} + (10.0.1.53) rcode={r['rcode']}\n")
    # 6) ARP 表采集：key=value 文本
    with open(out_dir / "arp_table.kv", "w") as f:
        for r in net.arp:
            f.write(f"time={r['ts'].replace(' ', 'T')} ip={r['ip']} mac={r['mac']} vlan=10\n")
    # 7a) 资产台账（国家局 + 省局A/B/D）：CMDB 数据库（SQL）
    cmdb = [r for r in net.ledger if r["unit"] != EXCEL_UNIT]
    db = out_dir / "asset_cmdb.sqlite"
    db.unlink(missing_ok=True)
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE t_asset (asset_id TEXT, asset_ip TEXT, asset_mac TEXT, asset_name TEXT, dept TEXT, category TEXT, "
                "os_name TEXT, owner TEXT, reg_date TEXT, status TEXT, updated_at TEXT)")
    con.executemany("INSERT INTO t_asset VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    [(f"ZC-{i:05d}", r["ip"], r["mac"], r["name"], r["unit"], r["asset_type"], r["os"], r["owner"], r["registered_at"],
                      r.get("status", "在用"), r.get("updated_at", r["registered_at"])) for i, r in enumerate(cmdb, 1)])
    con.commit()
    con.close()
    # 7b) 资产台账（EXCEL_UNIT 自管）：Excel，格式"脏"——标题行、MAC 大写横线、一格多 IP、单位/类型写法不同、Excel 日期
    from openpyxl import Workbook
    wb = Workbook()
    ws = wb.active
    ws.title = "资产登记"
    alias = f"{EXCEL_UNIT[-1]}{EXCEL_UNIT[:-1]}" if EXCEL_UNIT else ""   # 单位C → C单位（模拟写法不统一）
    ws.append([f"{EXCEL_UNIT} 信息资产登记表（2025 版）"])
    ws.append(["序号", "设备名称", "IP地址", "MAC地址", "所属单位", "设备类型", "操作系统", "使用状态", "登记日期", "责任人"])
    tmap = {"用户终端": "PC", "运维终端": "运维机", "服务器": "服务器"}
    for i, r in enumerate([r for r in net.ledger if r["unit"] == EXCEL_UNIT], 1):
        ip = r["ip"] + (f"、{C}.5.100" if r["ip"] == f"{C}.5.10" else "")  # 一格多 IP（含 VIP）
        mac = r["mac"].upper().replace(":", "-")
        ws.append([i, r["name"].replace(EXCEL_UNIT, alias), ip, mac, alias, tmap.get(r["asset_type"], r["asset_type"]), r["os"],
                   r.get("status", "在用"), datetime.strptime(r["registered_at"], "%Y-%m-%d"), r["owner"]])
    wb.save(out_dir / f"{EXCEL_UNIT}_资产登记表.xlsx")
    # 8) 单位网段映射：CSV
    pd.DataFrame(unit_map_rows()).to_csv(out_dir / "unit_map.csv", index=False)
    (out_dir / "_ground_truth.json").write_text(json.dumps(net.truth, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    import sys
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "data/raw")
    print(generate(out))
