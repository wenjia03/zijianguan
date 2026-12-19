/* 任务层：发起分析、SSE 推理轨迹流、任务完成后的画像装配、任务历史列表 */
import { $, esc, linkEv } from "./util.js";
import { api } from "./api.js";
import { S, MODE } from "./state.js";
import { showTab, HOOKS } from "./ui.js";
import { renderEvidenceTable } from "./evidence.js";
import { renderProfile, renderAnswer, jevBars, riskBadge } from "./profile.js";

export async function analyze(ip, mode, question) {
  try {
    const r = await api("/api/analyze", { method: "POST", body: JSON.stringify({ ip, mode, question }) });
    openJob(r.job, true);
    showTab("trace");
  } catch (err) { alert(err.message); }
}

export function openJob(jid, live) {
  if (S.es) S.es.close();
  S.jobId = jid;
  $("#trace").innerHTML = "";
  $("#trace-badge").textContent = "";
  S.traceCount = 0;
  S.pendingCalls = [];
  if (live) {
    S.es = new EventSource(`/api/jobs/${jid}/stream`);
    S.es.onmessage = (m) => {
      const ev = JSON.parse(m.data);
      addTrace(ev);
      if (ev.type === "done") { S.es.close(); finishJob(jid); }
    };
    loadJobs();
  } else {
    api(`/api/jobs/${jid}`).then((j) => { j.events.forEach(addTrace); finishJob(jid); });
  }
}

async function finishJob(jid) {
  const j = await api(`/api/jobs/${jid}`);
  S.job = j;
  renderEvidenceTable(j);
  if (j.profile) {
    const viz = await api(`/api/viz/${j.ip}`);
    showTab("profile"); // 先显示再渲染，避免图表在隐藏容器中按 0 宽度布局
    renderProfile(j, viz);
  } else if (j.answer) {
    showTab("profile");
    renderAnswer(j);
  }
  HOOKS.loadAssets?.();
  loadJobs();
}

export async function loadJobs() {
  const js = await api("/api/jobs");
  $("#job-list").innerHTML = js.map((j) => `<div class="job" data-job="${j.id}">
    <span class="mono">${esc(j.ip || "提问")}</span><span>${MODE[j.mode] || j.mode} · ${j.status === "running" ? '<span class="spinner"></span>' : j.status === "done" ? "✓" : "✗"} ${j.created}</span></div>`).join("");
}
$("#job-list").addEventListener("click", (e) => { const j = e.target.closest(".job"); if (j) openJob(j.dataset.job, false); });

/* ---------------- 推理轨迹 ---------------- */
function addTrace(ev) {
  const box = $("#trace");
  const row = (cls, html) => {
    const d = document.createElement("div");
    d.className = "ev-row";
    d.innerHTML = `<div class="t">${ev.t ?? ""}s</div><div class="bubble ${cls}">${html}</div>`;
    box.appendChild(d);
    S.traceCount++;
    $("#trace-badge").textContent = S.traceCount;
    if ($("#tab-trace").classList.contains("active")) d.scrollIntoView({ block: "nearest" });
    return d;
  };
  switch (ev.type) {
    case "start":
      row("plan", `开始任务 · 模式 <b>${MODE[ev.mode] || ev.mode}</b>${ev.provider && ev.mode !== "offline" ? " · " + esc(ev.provider) : ""} · 目标 <span class="mono">${esc(ev.ip || "自由提问")}</span> · Jev 后端 ${esc(ev.jev)}`);
      break;
    case "llm_text":
      row("plan", linkEv(esc(ev.text)).replace(/\n/g, "<br>"));
      break;
    case "thinking":
      row("think", `<details><summary>思考摘要</summary>${esc(ev.text)}</details>`);
      break;
    case "tool_call": {
      const d = row("tool", `<span class="op">${esc(ev.name)}</span><span class="grp">${esc(S.opGroup[ev.name] || "")}</span>
        <details><summary>参数</summary><pre>${esc(JSON.stringify(ev.args, null, 1))}</pre></details><div class="res muted">执行中…</div>`);
      S.pendingCalls.push(d);
      break;
    }
    case "tool_result": {
      const d = S.pendingCalls.shift();
      if (!d) break;
      const b = $(".bubble", d);
      if (!ev.ok) b.classList.add("err");
      const r = ev.result || {};
      let head = ev.ok ? "" : `<span class="bad">${esc(r.error)}</span>`;
      if (ev.ok) {
        if (r.evidence) head += `<span class="ev" data-ev="${r.evidence}">${r.evidence}</span> `;
        if (r.handle) head += `<span class="mono">${esc(r.handle)}</span> ${r.rows} 行 `;
        if (r.results) head += `${esc(r.item || "")} ${esc(r.title || "")} · ${r.results.length} 项结果 ` + r.results.map((x) => `<span class="ev" data-ev="${x.evidence}">${x.evidence}</span>`).join(" ");
        if (r.accepted === true) head += `<span class="ok">✓ 画像通过后端校验</span>`;
        if (r.accepted === false) head += `<span class="bad">✗ 校验未通过</span>`;
      }
      $(".res", b).outerHTML = `<div class="res">${head} <span class="muted">${ev.ms}ms</span>
        <details><summary>返回</summary><pre>${esc(JSON.stringify(r, null, 1)).slice(0, 6000)}</pre></details></div>`;
      break;
    }
    case "jev":
      row("jev", `<b>Jev 决策</b> <span class="ev" data-ev="${ev.evidence}">${ev.evidence}</span> <span class="muted">${esc(ev.backend)}</span>` + jevBars(ev.decisions, true));
      break;
    case "governor": {
      const label = { remind: "提醒", narrow: "收窄工具集", finalize: "强制收尾", stop: "停止", fallback: "兜底生成", compact: "上下文压缩", retry: "重试" }[ev.action] || ev.action;
      row(ev.action === "compact" ? "think" : "gov", `<b>治理器 · ${esc(label)}</b> <span class="muted">${esc(ev.reason || "")}</span>${ev.checklist ? `<div class="muted">${esc(ev.checklist)}</div>` : ""}`);
      break;
    }
    case "validator":
      row("val", `<b>后端校验打回</b><ul class="clean">${(ev.errors || []).map((e) => `<li>${esc(e)}</li>`).join("")}</ul>`);
      break;
    case "usage":
      $("#trace-badge").textContent = `${S.traceCount} · ${(ev.in / 1000).toFixed(1)}k/${(ev.out / 1000).toFixed(1)}k tok`;
      break;
    case "error":
      row("val", `<b>错误</b> ${esc(ev.text)}${ev.trace ? `<details><summary>trace</summary><pre>${esc(ev.trace)}</pre></details>` : ""}`);
      break;
    case "profile":
      row("done", `画像已提交 · 风险 ${riskBadge(ev.risk)}`);
      break;
    case "done":
      row("done", `任务结束：${ev.status === "done" ? "成功" : "失败"}`);
      break;
  }
}
