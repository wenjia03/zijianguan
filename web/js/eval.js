/* 评估 Tab：与埋入的 ground truth 对比 */
import { $, esc } from "./util.js";
import { api } from "./api.js";
import { TAB_HOOKS } from "./ui.js";
import { riskBadge } from "./profile.js";

export async function loadEval() {
  const rows = await api("/api/eval");
  const hit = (t, p) => p && t && (t === p || t.includes(p.replace("未知资产", "").replace("(麒麟/统信)", "")) || p.includes(t.split("(")[0]) || t.split("/").some((x) => p.includes(x)));
  $("#eval-table").innerHTML = `<tr><th>IP</th><th>真值（类型/层级/新旧/风险）</th><th>预测类型</th><th>层级</th><th>OS</th><th>新旧</th><th>风险</th><th>说明</th></tr>` +
    rows.map((r) => { const t = r.truth, p = r.pred; const m = (a, b) => (p ? (hit(a, b) ? '<span class="ok">✓</span> ' : '<span class="bad">✗</span> ') : "");
      return `<tr><td class="mono">${r.ip}</td><td>${esc(t["类型"])} / ${esc(t["层级"])} / ${esc(t["新旧"])} / ${esc(t["风险"])}</td>
      <td>${p ? m(t["类型"], p["类型"]) + esc(p["类型"]) : '<span class="muted">未分析</span>'}</td><td>${p ? m(t["层级"], p["层级"]) + esc(p["层级"]) : ""}</td><td>${p ? esc(p.OS) : ""}</td>
      <td>${p ? m(t["新旧"], p["新旧"]) + esc(p["新旧"]) : ""}</td><td>${p ? m(t["风险"], p["风险"]) + riskBadge({ level: p["风险"], score: p["分数"] }) : ""}</td><td class="muted">${esc(t["说明"])}${p ? ` · ${p.mode}` : ""}</td></tr>`; }).join("");
}

TAB_HOOKS.eval = loadEval;
$("#btn-eval-refresh").addEventListener("click", loadEval);
