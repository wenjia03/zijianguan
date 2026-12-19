/* 资产侧栏：资产列表、过滤、批量离线分析 */
import { $, esc } from "./util.js";
import { api } from "./api.js";
import { S } from "./state.js";
import { HOOKS } from "./ui.js";
import { riskBadge } from "./profile.js";
import { analyze, openJob, loadJobs } from "./jobs.js";

export async function loadAssets() {
  const r = await api("/api/assets");
  S.assets = r.assets;
  $("#asset-count").textContent = `${r.assets.length} 个（台账 ${r.ledger_size}）`;
  renderAssets();
}

export function renderAssets() {
  const f = $("#asset-filter").value.trim();
  const llm = S.state?.config.provider !== "offline";
  $("#asset-list").innerHTML = S.assets
    .filter((a) => !f || a.ip.includes(f) || a.unit.includes(f))
    .map((a) => `<div class="asset ${a.ip === S.selectedIp ? "active" : ""}" data-ip="${a.ip}">
      <div class="ip">${a.ip} ${riskBadge(a.last?.risk)}</div>
      <div class="meta"><span>${esc(a.unit)}·${esc(a.segment)}</span><span>·</span><span>${esc(a.flag)}</span>${a.events ? `<span>· ${a.events} 事件</span>` : ""}</div>
      ${a.tags?.length ? `<div class="tagrow">${a.tags.slice(0, 3).map((t) => `<span class="tagmini ${esc(t.kind || "info")}" title="${esc(t.title || t.label)}">${esc(t.label)}</span>`).join("")}</div>` : ""}
      ${a.last ? `<div class="meta"><span>${esc(a.last.type)}</span><span>· ${esc(a.last.novelty)}</span>${a.review ? `<span class="tag rv">${esc(a.review.status)}${a.review.disposition ? "·" + esc(a.review.disposition) : ""}</span>` : '<span class="tag">待研判</span>'}</div>` : ""}
      ${a.detail ? `<div class="meta">${esc(a.detail)}</div>` : ""}
      <div class="actions">
        ${llm ? `<button class="btn small primary" data-act="auto">智能分析</button>` : ""}
        <button class="btn small" data-act="offline">离线分析</button>
        ${a.last ? `<button class="btn small ghost" data-act="open" data-job="${a.last.job}">查看</button>` : ""}
      </div></div>`)
    .join("");
}

/* 供其它模块在不引入本模块的情况下刷新列表（避免循环依赖） */
HOOKS.loadAssets = loadAssets;
HOOKS.renderAssets = renderAssets;

$("#asset-filter").addEventListener("input", renderAssets);
$("#asset-list").addEventListener("click", (e) => {
  const b = e.target.closest("button");
  const card = e.target.closest(".asset");
  if (!card) return;
  S.selectedIp = card.dataset.ip;
  if (!b) return renderAssets();
  if (b.dataset.act === "open") return openJob(b.dataset.job, false);
  analyze(card.dataset.ip, b.dataset.act);
});

$("#btn-batch").addEventListener("click", async () => {
  for (const a of S.assets) await api("/api/analyze", { method: "POST", body: JSON.stringify({ ip: a.ip, mode: "offline" }) });
  setTimeout(() => { loadJobs(); loadAssets(); }, 2500);
});
