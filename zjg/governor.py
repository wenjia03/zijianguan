"""进度治理器（Governor）：代替"固定步数上限"，判断 Agent 是在推进、在发散、还是陷入了循环，并逐级干预。

参考 Claude Code 等 Harness 的做法：不靠轮数硬截断，而是
  1) 循环检测：完全重复调用、A/B 振荡、同一工具连续报错；
  2) 收敛检测：任务清单（1.1–2.7 覆盖 + Jev 判定）完成后的继续探索步数；未完成时的停滞步数；
  3) 预算兜底：token / 时长（而非步数）；
  4) 逐级干预：提醒(system-reminder) → 收窄工具集 → 强制收尾（只开放 submit_profile）→ 兜底生成；
  5) 上下文管理：旧工具结果压缩为占位（由 Provider 执行）。
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path

import yaml

POLICY = Path(__file__).resolve().parent.parent / "config" / "policy.yaml"

DEFAULTS = {
    "budget_tokens": 600_000,       # 累计输入+输出 token 兜底
    "budget_seconds": 900,          # 时长兜底
    "safety_step_cap": 150,         # 极端情况的安全阀（正常不会触发）
    "repeat_limit": 3,              # 同一调用（工具+参数）重复次数
    "error_streak": 3,              # 同一工具连续报错次数
    "stall_steps": 8,               # 清单未完成时，连续无新覆盖的步数
    "explore_after_complete": 6,    # 清单完成后允许的额外探索步数
    "narrow_after": 3,              # 提醒后仍不收敛，再过多少步收窄工具集
    "finalize_attempts": 2,         # 强制收尾时给模型的提交机会
    "retry_delays": [2, 5, 15, 30, 60],  # LLM 临时错误退避（合计约 2 分钟，覆盖网关短时故障）
    "compact_at_tokens": 60_000,    # 单次请求上下文超过该值才压缩（类似 auto-compact）
    "keep_recent_steps": 3,         # 压缩时保留全文的最近轮数
}

# 任务清单：配方名 → 覆盖的刻画项
RECIPE_ITEMS = {"attr_role": "1.1", "attr_level": "1.2", "attr_fingerprint": "1.3", "attr_novelty": "1.4",
                "comm_out_topn": "2.1", "comm_in_topn": "2.2", "comm_peer_dist": "2.3", "comm_breadth": "2.4",
                "comm_new_peers": "2.5", "comm_periodicity": "2.6", "comm_graph": "2.7"}
ALL_ITEMS = sorted(set(RECIPE_ITEMS.values()))
FINAL_TOOLS = {"submit_profile", "profile_update", "jev_decide", "peek", "stats", "group_agg", "filter", "top_n"}


def load_cfg() -> dict:
    c = dict(DEFAULTS)
    if POLICY.exists():
        c.update((yaml.safe_load(POLICY.read_text()) or {}).get("agent", {}) or {})
    return c


def _sig(name: str, args: dict) -> str:
    a = {k: v for k, v in (args or {}).items() if k != "as"}  # 结果命名不同不算不同调用
    return name + ":" + hashlib.md5(json.dumps(a, sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()[:12]


@dataclass
class Decision:
    action: str = "continue"            # continue | remind | narrow | finalize | stop
    reason: str = ""
    reminder: str = ""
    allowed_tools: set | None = None    # None = 全部工具


@dataclass
class Governor:
    question_mode: bool = False
    cfg: dict = field(default_factory=load_cfg)
    t0: float = field(default_factory=time.time)
    step: int = 0
    tokens: int = 0
    sigs: list = field(default_factory=list)
    sig_count: dict = field(default_factory=dict)
    err_streak: dict = field(default_factory=dict)
    covered: set = field(default_factory=set)
    jev_done: bool = False
    last_cover_step: int = 0
    last_progress_step: int = 0
    complete_step: int | None = None
    reminded_at: int | None = None
    phase: str = "explore"              # explore | narrow | finalize
    finalize_left: int = 0
    log: list = field(default_factory=list)
    budget_warned: set = field(default_factory=set)

    # ---------- 记录 ----------
    def record(self, tool_calls: list, results: list[tuple[str, bool, dict | None]], usage: dict):
        self.step += 1
        self.tokens = (usage.get("in", 0) or 0) + (usage.get("out", 0) or 0)
        before = len(self.covered)
        for tc, (name, ok, raw) in zip(tool_calls, results):
            s = _sig(tc.name, tc.input)
            self.sigs.append(s)
            self.sig_count[s] = self.sig_count.get(s, 0) + 1
            if raw is None and not ok:  # 收窄阶段被拒的调用：不计入报错连击
                continue
            self.err_streak[name] = 0 if ok else self.err_streak.get(name, 0) + 1
            if not ok:
                continue
            if name == "run_recipe" and (tc.input or {}).get("name") in RECIPE_ITEMS:
                self.covered.add(RECIPE_ITEMS[tc.input["name"]])
            if name in ("profile_update", "submit_profile"):  # 覆盖也可由"草稿里已写了该项"体现（不依赖配方是否存在）
                patch = (tc.input or {}).get("patch", tc.input) or {}
                attrs = patch.get("attributes") or {}
                for k, item in (("asset_type", "1.1"), ("level", "1.2"), ("os", "1.3"), ("novelty", "1.4")):
                    if k in attrs:
                        self.covered.add(item)
                for c in patch.get("communication") or []:
                    if str(c.get("item")) in ALL_ITEMS:
                        self.covered.add(str(c.get("item")))
            if name == "jev_decide":
                self.jev_done = True
        if len(self.covered) > before:
            self.last_cover_step = self.step
        if any(ok and self.sig_count.get(_sig(tc.name, tc.input), 0) == 1 for tc, (_, ok, _) in zip(tool_calls, results)):
            self.last_progress_step = self.step  # 有"成功的新调用"即视为在推进（与配方是否存在无关）
            if self.question_mode:
                self.last_cover_step = self.step
        if self.complete_step is None and self.checklist_done():
            self.complete_step = self.step

    def checklist_done(self) -> bool:
        # 自由任务（提问/接入）没有固定清单：不走"清单完成后收敛"，只看停滞、循环与预算
        return False if self.question_mode else (set(ALL_ITEMS) <= self.covered and self.jev_done)

    def checklist_text(self) -> str:
        if self.question_mode:
            return ""
        items = " ".join(f"{i}{'✓' if i in self.covered else '✗'}" for i in ALL_ITEMS)
        return f"任务清单：{items} · Jev判定{'✓' if self.jev_done else '✗'} · 提交画像✗"

    # ---------- 判断 ----------
    def decide(self) -> Decision:
        c = self.cfg
        el = time.time() - self.t0
        # 预算 / 安全阀 → 强制收尾
        if self.phase != "finalize":
            hard = None
            if self.tokens >= c["budget_tokens"]:
                hard = f"token 预算用尽（{self.tokens:,} ≥ {c['budget_tokens']:,}）"
            elif el >= c["budget_seconds"]:
                hard = f"时长预算用尽（{el:.0f}s）"
            elif self.step >= c["safety_step_cap"]:
                hard = f"触发安全阀（{self.step} 步）"
            if hard:
                return self._finalize(hard)
        else:
            self.finalize_left -= 1
            if self.finalize_left < 0:
                return Decision("stop", "强制收尾阶段模型仍未提交，转兜底生成")
            return Decision("finalize", "强制收尾中", self._final_reminder(), {"submit_profile", "profile_update"})

        # 预算提醒：让模型知道还剩多少，提前开始写草稿（类似 Claude Code 对上下文/预算的提示）
        if not self.question_mode:
            for frac in (0.6, 0.8):
                if self.tokens >= c["budget_tokens"] * frac and frac not in self.budget_warned:
                    self.budget_warned.add(frac)
                    return Decision("remind", f"预算已用 {self.tokens / c['budget_tokens']:.0%}",
                                    f"<system-reminder>预算已用约 {frac:.0%}（{self.tokens:,}/{c['budget_tokens']:,} token），剩余约 "
                                    f"{max(1, int((c['budget_tokens'] - self.tokens) / max(self.tokens / max(self.step, 1), 1)))} 轮。"
                                    "请立即用 profile_update 写入已完成的结论，之后只补最关键的证据，预算用尽时将强制收尾。"
                                    f"{self.checklist_text()}</system-reminder>")
        # 循环：完全重复 / 振荡 / 连续报错
        loop = None
        if self.sigs and self.sig_count[self.sigs[-1]] >= c["repeat_limit"]:
            loop = f"同一调用已重复 {self.sig_count[self.sigs[-1]]} 次（{self.sigs[-1].split(':')[0]}）"
        elif len(self.sigs) >= 4 and self.sigs[-1] == self.sigs[-3] and self.sigs[-2] == self.sigs[-4] and self.sigs[-1] != self.sigs[-2]:
            loop = "两个调用来回振荡"
        else:
            bad = [k for k, v in self.err_streak.items() if v >= c["error_streak"]]
            if bad:
                loop = f"工具 {bad[0]} 连续报错 {self.err_streak[bad[0]]} 次"
        if loop:
            return self._escalate(f"疑似循环：{loop}",
                                  f"<system-reminder>检测到{loop}。重复同样的调用不会得到新信息：请阅读上次的报错/结果，"
                                  f"换一种方法；如果证据已足够，请进入收尾。{self.checklist_text()}</system-reminder>")

        # 收敛：清单完成后继续探索
        if self.complete_step is not None:
            extra = self.step - self.complete_step
            if extra >= c["explore_after_complete"]:
                return self._escalate(f"清单已完成，额外探索 {extra} 步仍未提交",
                                      "<system-reminder>1.1–2.7 已全部覆盖且已有 Jev 判定，证据足以成文。"
                                      "除非某条结论缺少关键证据，否则不要再扩展调查范围（例如去分析其他主机或全网统计）。"
                                      "请整理证据并调用 submit_profile。</system-reminder>")
        # 停滞：清单未完成但长期无新覆盖
        elif self.step - max(self.last_cover_step, self.last_progress_step) >= c["stall_steps"]:
            missing = [i for i in ALL_ITEMS if i not in self.covered]
            if self.question_mode:
                return self._escalate(f"连续 {self.step - self.last_cover_step} 步没有新的成功调用",
                                      "<system-reminder>最近多步没有取得新进展（调用失败或重复）。请换一种方法；"
                                      "如已有足够结果，请直接用文字汇报。</system-reminder>")
            return self._escalate(f"连续 {self.step - max(self.last_cover_step, self.last_progress_step)} 步无新覆盖也无新进展",
                                  f"<system-reminder>已连续多步未推进任务清单。尚未覆盖：{'、'.join(missing) or '无'}"
                                  f"{'' if self.jev_done else '；尚未调用 jev_decide'}。可用配方（如有）或原语组合补齐缺失项，并用 profile_update 把已完成的项写入草稿。"
                                  f"{self.checklist_text()}</system-reminder>")
        return Decision()

    def _escalate(self, reason: str, reminder: str) -> Decision:
        c = self.cfg
        if self.reminded_at is None:
            self.reminded_at = self.step
            return Decision("remind", reason, reminder)
        if self.phase == "explore" and self.step - self.reminded_at >= c["narrow_after"]:
            self.phase = "narrow"
            self.reminded_at = self.step
            return Decision("narrow", reason + "；收窄工具集",
                            reminder + "\n<system-reminder>已收窄可用工具：只能查看已有结果、做 Jev 判定或提交。</system-reminder>",
                            FINAL_TOOLS)
        if self.phase == "narrow" and self.step - self.reminded_at >= c["narrow_after"]:
            return self._finalize(reason + "；收窄后仍未收敛")
        return Decision("continue", reason, allowed_tools=FINAL_TOOLS if self.phase == "narrow" else None)

    def _finalize(self, reason: str) -> Decision:
        self.phase = "finalize"
        self.finalize_left = self.cfg["finalize_attempts"]
        return Decision("finalize", reason, self._final_reminder(), {"submit_profile", "profile_update"})

    def _final_reminder(self) -> str:
        return ("<system-reminder>进入收尾阶段：现在只能调用 profile_update / submit_profile（画像较长时先分 2–3 次 profile_update 写入，再不带参数 submit_profile）。请基于已经得到的证据（引用已有的 [Dn]）立即提交画像；"
                "证据不足的项写 value='数据不足' 并在 data_gaps 说明，不要再调查。</system-reminder>")
