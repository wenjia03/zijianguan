"""持久化：任务/画像/证据 + 人工研判记录（SQLite）。研判结论回流为标注数据，用于 Jev 微调与阈值标定。"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

REVIEW_STATUS = ["待研判", "研判中", "已确认", "已驳回"]
DISPOSITIONS = ["纳入台账", "转威胁处置", "误报/忽略", "持续观察", "现场核查"]


class Store:
    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.Lock()
        with self._c() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, ip TEXT, question TEXT, mode TEXT, status TEXT, created REAL,
                profile TEXT, answer TEXT, events TEXT, evidence TEXT, features TEXT);
            CREATE TABLE IF NOT EXISTS reviews (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT, job_id TEXT, status TEXT,
                disposition TEXT, corrected TEXT, note TEXT, analyst TEXT, ts REAL);
            CREATE INDEX IF NOT EXISTS idx_jobs_ip ON jobs(ip);
            CREATE INDEX IF NOT EXISTS idx_rev_ip ON reviews(ip);
            """)

    def _c(self):
        return sqlite3.connect(self.path, check_same_thread=False)

    def save_job(self, job: dict, evidence: list[dict], features: dict | None):
        with self.lock, self._c() as c:
            c.execute("INSERT OR REPLACE INTO jobs VALUES (?,?,?,?,?,?,?,?,?,?,?)", (
                job["id"], job.get("ip"), job.get("question"), job["mode"], job["status"], job["t0"],
                json.dumps(job.get("profile"), ensure_ascii=False, default=str), job.get("answer"),
                json.dumps(job["events"], ensure_ascii=False, default=str), json.dumps(evidence, ensure_ascii=False, default=str),
                json.dumps(features, ensure_ascii=False, default=str)))

    def jobs(self, limit=200) -> list[dict]:
        with self._c() as c:
            c.row_factory = sqlite3.Row
            rows = c.execute("SELECT id, ip, question, mode, status, created, profile FROM jobs ORDER BY created DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            p = json.loads(r["profile"]) if r["profile"] else None
            out.append({"id": r["id"], "ip": r["ip"], "question": r["question"], "mode": r["mode"], "status": r["status"],
                        "created": time.strftime("%m-%d %H:%M", time.localtime(r["created"])), "risk": (p or {}).get("risk"),
                        "type": ((p or {}).get("attributes") or {}).get("asset_type", {}).get("value")})
        return out

    def job(self, jid: str) -> dict | None:
        with self._c() as c:
            c.row_factory = sqlite3.Row
            r = c.execute("SELECT * FROM jobs WHERE id=?", (jid,)).fetchone()
        if not r:
            return None
        d = dict(r)
        for k in ("profile", "events", "evidence", "features"):
            d[k] = json.loads(d[k]) if d[k] else None
        return d

    def latest_by_ip(self) -> dict[str, dict]:
        with self._c() as c:
            rows = c.execute("SELECT ip, id, profile FROM jobs WHERE profile != 'null' AND ip IS NOT NULL ORDER BY created").fetchall()
        out = {}
        for ip, jid, prof in rows:
            p = json.loads(prof)
            out[ip] = {"job": jid, "risk": p["risk"], "type": p["attributes"]["asset_type"]["value"],
                       "novelty": p["attributes"]["novelty"]["value"]}
        return out

    def add_review(self, ip, job_id, status, disposition, corrected, note, analyst):
        with self.lock, self._c() as c:
            c.execute("INSERT INTO reviews (ip, job_id, status, disposition, corrected, note, analyst, ts) VALUES (?,?,?,?,?,?,?,?)",
                      (ip, job_id, status, disposition, json.dumps(corrected or {}, ensure_ascii=False), note, analyst, time.time()))

    def reviews(self, ip: str | None = None) -> list[dict]:
        with self._c() as c:
            c.row_factory = sqlite3.Row
            q = "SELECT * FROM reviews" + (" WHERE ip=?" if ip else "") + " ORDER BY ts DESC"
            rows = c.execute(q, (ip,) if ip else ()).fetchall()
        return [{**dict(r), "corrected": json.loads(r["corrected"] or "{}"),
                 "time": time.strftime("%m-%d %H:%M", time.localtime(r["ts"]))} for r in rows]

    def latest_review_by_ip(self) -> dict[str, dict]:
        out = {}
        for r in reversed(self.reviews()):
            out[r["ip"]] = r
        return out

    def labels(self) -> list[dict]:
        """导出标注：每个已确认/已驳回的研判 → {features, model_answers, human_labels}，用于 Jev 微调与阈值标定。"""
        out = []
        for ip, r in self.latest_review_by_ip().items():
            if r["status"] not in ("已确认", "已驳回"):
                continue
            j = self.job(r["job_id"]) or {}
            p = j.get("profile") or {}
            attrs = p.get("attributes") or {}
            model = {k: (attrs.get(k) or {}).get("value") for k in ("asset_type", "level", "os", "novelty")}
            human = {**model, **(r["corrected"] or {})}
            out.append({"ip": ip, "job_id": r["job_id"], "features": j.get("features"), "model": model, "human": human,
                        "disposition": r["disposition"], "status": r["status"], "risk_model": (p.get("risk") or {}).get("level"),
                        "note": r["note"], "analyst": r["analyst"]})
        return out
