/* 证据层：证据表格、证据详情抽屉、指标解释气泡 */
import { $, esc } from "./util.js";
import { api } from "./api.js";
import { S } from "./state.js";

export function renderEvidenceTable(j) {
  $("#ev-badge").textContent = j.evidence.length;
  $("#ev-table tbody").innerHTML = j.evidence.map((e) => `<tr class="click" data-ev="${e.id}">
    <td><span class="ev" data-ev="${e.id}">${e.id}</span></td><td class="mono">${esc(e.op)}</td><td class="muted">${esc(e.step)}</td>
    <td><div class="plainline">${esc(e.summary)}</div><div class="muted" style="font-size:11px">${esc(plainEvidenceNote(e))}</div></td></tr>`).join("");
}
function plainEvidenceNote(e) {
  const op = e.op || "";
  const step = e.step || "";
  const summary = e.summary || "";
  if (!step) return `${op} 产出的原始证据。`;
  return `来自「${step}」中的 ${op}，用于说明${summary}。`;
}

export async function showEvidence(eid) {
  try {
    const e = await api(`/api/jobs/${S.jobId}/evidence/${eid}`);
    $("#drawer-title").textContent = `${e.id} · ${e.op}${e.step ? " · " + e.step : ""}`;
    $("#drawer-body").innerHTML = `<div>${esc(e.summary)}</div>
      <div class="infobox"><b>这条证据说明什么</b><div class="muted">${esc(plainEvidenceNote(e))}</div></div>
      <h4 class="muted">参数</h4><pre>${esc(JSON.stringify(e.args, null, 1))}</pre>
      <h4 class="muted">数据（算子原始输出）</h4><pre>${esc(JSON.stringify(e.data, null, 1))}</pre>`;
    $("#drawer").hidden = false;
  } catch (err) { /* 证据可能来自其它任务 */ }
}

/* 证据编号 chip 点击 → 抽屉详情 */
document.addEventListener("click", (e) => {
  const c = e.target.closest(".ev[data-ev]");
  if (c && S.jobId) showEvidence(c.dataset.ev);
});
/* 指标下划线点击 → 抽屉解释 */
document.addEventListener("click", (e) => {
  const h = e.target.closest(".hint-underline[data-tip]");
  if (!h) return;
  $("#drawer-title").textContent = "指标解释";
  $("#drawer-body").innerHTML = `<div class="infobox"><b>${esc(h.textContent)}</b><div class="muted">${esc(h.dataset.tip)}</div></div>`;
  $("#drawer").hidden = false;
});
$("#drawer-close").addEventListener("click", () => ($("#drawer").hidden = true));
$("#ev-table").addEventListener("click", (e) => { const tr = e.target.closest("tr[data-ev]"); if (tr) showEvidence(tr.dataset.ev); });
