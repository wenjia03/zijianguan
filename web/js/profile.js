/* 画像页渲染：结论摘要、处置建议、按危险性排序的关键发现、时间线、人工研判面板 */
import { $, esc, linkEv } from "./util.js";
import { api } from "./api.js";
import { S, MODE } from "./state.js";
import { HOOKS } from "./ui.js";
import { drawHeat, drawEgoTimeline, drawTopDuplex, levelLegend } from "./charts.js";

const SEV = { high: ["高危", "▲"], medium: ["中危", "◆"], low: ["低危", "●"], info: ["无危", "○"] };
const RISK_COLOR = { 高: "--critical", 中: "--serious", 低: "--good" };

export function riskBadge(risk) {
  if (!risk) return "";
  return `<span class="sev ${risk.level === "高" ? "high" : risk.level === "中" ? "medium" : "info"}"><i class="dot" style="background:var(${RISK_COLOR[risk.level]})"></i>${risk.level} ${risk.score}</span>`;
}

export function jevBars(decisions, compact) {
  return Object.entries(decisions || {}).map(([q, d]) => {
    const dist = Object.entries(d.distribution || {}).sort((a, b) => b[1] - a[1]).slice(0, compact ? 3 : 5);
    return `<div class="jev-q"><div class="q"><span class="mono">${esc(q)}</span>${d.low_confidence ? '<span class="sev low">● 低置信度</span>' : ""}</div>
      ${dist.map(([k, v], i) => `<div class="bar-row ${i === 0 ? "top" : ""}"><span>${esc(k)}</span><span class="track"><i style="width:${(v * 100).toFixed(1)}%"></i></span><span class="v">${(v * 100).toFixed(0)}%</span></div>`).join("")}</div>`;
  }).join("");
}

export function renderAnswer(j) {
  $("#profile-empty").hidden = true;
  const el = $("#profile");
  el.hidden = false;
  el.innerHTML = `<div class="card"><h4>问题</h4><div>${esc(j.question)}</div></div><div style="height:12px"></div>
    <div class="card"><h4>回答 <span class="muted">${j.evidence.length} 条证据</span></h4><div class="answer">${linkEv(esc(j.answer))}</div></div>`;
  renderTimeline(null);
}

/* 分组证据：多个 Dn 合并为一个自然语言描述（一条 D 只是一个算子） */
function groupsHtml(groups) {
  return (groups || []).map((g) => `<div class="evgroup"><div class="evgroup-desc">${esc(g.text)}</div><div class="evs">${g.ids.map((e) => `<span class="ev" data-ev="${e}">${e}</span>`).join("")}</div></div>`).join("");
}
function opsLine(x) {
  return x.chain_ops ? `<div class="opsline"><span class="muted">算子视图：</span>${esc(x.chain_ops)}</div>` : "";
}

/* 关键结论时间线（独立 Tab）：作为整条自然语言证据链 */
export function renderTimeline(p) {
  const empty = $("#timeline-empty"), box = $("#timeline");
  if (!p || !(p.timeline || []).length) {
    empty.hidden = false;
    box.hidden = true;
    box.innerHTML = "";
    return;
  }
  empty.hidden = true;
  box.hidden = false;
  box.innerHTML = `<div class="card paper">
    <h4>关键结论时间线 <span class="muted">自然语言证据链；逐条算子见"证据链"标签页</span></h4>
    <div class="tline">${p.timeline.map((n) => `
      <div class="tl-node"><span class="tl-dot ${n.severity}"></span>
        <div class="tl-time">${esc(n.time ? n.time.slice(0, 16) : "第 " + n.seq + " 步")}</div>
        <div class="tl-body">
          <div class="tl-head"><span class="item mono">${esc(n.item)}</span><b>${esc(n.title)}</b><span class="sev ${n.severity}">${SEV[n.severity]?.[1] || ""} ${esc(n.severity_label)}</span></div>
          <div class="plain">${esc(n.plain)}</div>
          ${groupsHtml(n.groups)}
        </div>
      </div>`).join("")}</div>
  </div>`;
}

export function renderProfile(j, viz) {
  const p = j.profile;
  $("#profile-empty").hidden = true;
  const el = $("#profile");
  el.hidden = false;
  S.charts.forEach((c) => c.dispose());
  S.charts = [];
  const jevEv = j.events.filter((e) => e.type === "jev").pop();
  const r = p.risk;
  const heroTags = (p.tags || []).map((t) => `<span class="tagmini ${esc(t.kind || "info")}" title="${esc(t.title || t.label)}">${esc(t.label)}</span>`).join("");
  const { key: findings, rest } = rankFindings(p);
  const attrFacts = p.attributes.map((a) => `<span class="fact"><span class="muted">${esc(a.title)}</span> ${esc(a.value || "-")}</span>`).join("");
  el.innerHTML = `
  <div class="grid g-hero">
    <div class="card paper">
      <div class="kicker">结论摘要</div>
      <div class="hero-ip">${esc(p.ip)}</div>
      <div class="hero-sum">${linkEv(esc(p.summary))}</div>${p.provenance ? `<div class="sev low" style="margin-top:6px">⚠ ${esc(p.provenance)}</div>` : ""}
      <div class="hero-facts">${attrFacts}</div>
      <div class="hero-tags">${heroTags}<span class="tag">${MODE[j.mode] || j.mode}</span><span class="tag">${esc(viz.ipinfo.unit)} · ${esc(viz.ipinfo.segment_type)}${viz.ipinfo.segment_type === "未规划网段" ? " ⚠" : ""}</span><span class="tag">${j.evidence.length} 条证据</span>
        <span class="tag">首见 ${esc((viz.time.first_seen || "").slice(0, 16))}</span><span class="tag">末见 ${esc((viz.time.last_seen || "").slice(0, 16))}</span></div>
    </div>
    <div class="card risk-tile">
      <div class="muted">综合风险（RBA，后端计算）</div>
      <div class="risk-num">${r.score}</div>
      <div class="risk-lbl"><i class="dot" style="background:var(${RISK_COLOR[r.level]})"></i>${r.level}风险 <span class="muted">× 关键性 ${r.factor}</span></div>
    </div>
  </div>

  <div class="grid g-action">
    <div class="card paper action-card risk-${RISK_CLS[r.level] || "info"}">
      <div class="row-between"><h4>处置建议</h4><button class="btn small primary" id="go-review">去人工研判 ↓</button></div>
      <ul class="clean action-list">${(p.recommendations || []).map((x) => `<li>${esc(x)}</li>`).join("") || "<li class='muted'>无特别处置建议，按常规纳入台账观察</li>"}</ul>
      ${(p.data_gaps || []).length ? `<div class="gaps"><span class="muted">数据不足：</span>${p.data_gaps.map(esc).join("；")}</div>` : ""}
    </div>
    <div class="card paper"><h4>风险构成（RBA）</h4>
      <table class="tbl">${[...(r.parts || [])].sort((a, b) => b.score - a.score).map((x) => `<tr><td>${esc(x.src)}</td><td class="mono">+${x.score}</td></tr>`).join("") || "<tr><td class='muted'>无风险项</td></tr>"}
      <tr><td>资产关键性修正</td><td class="mono">× ${r.factor}</td></tr></table></div>
  </div>

  <div class="card paper">
    <h4>关键发现 <span class="muted">仅列出对风险有贡献的结论，按危险性排序</span></h4>
    ${findings.map(findingHtml).join("") || "<div class='muted'>未发现异常结论</div>"}
    ${rest.length ? `<details class="detailfold restfold"><summary>其余 ${rest.length} 项无异常 / 数据不足的结论</summary>${rest.map(findingHtml).join("")}</details>` : ""}
  </div>
  <div id="review-slot"></div>

  <div class="grid g2">
    <div class="card paper"><h4>活跃时间分布（星期 × 小时，会话数）<span class="muted">工作时段 ${(viz.time.worktime_ratio * 100).toFixed(0)}% · 夜间 ${(viz.time.night_ratio * 100).toFixed(0)}% · 小时覆盖 ${(viz.time.hour_coverage * 100).toFixed(0)}%</span></h4><div id="c-heat" class="chart"></div></div>
    <div class="card paper"><h4>通联 Ego 图 <span class="muted">${esc(viz.ego.shape || "")} · 入度 ${viz.ego.in_degree ?? "-"} / 出度 ${viz.ego.out_degree ?? "-"}</span></h4>
      <div class="legend">${levelLegend(viz.levels)}</div>
      <div class="ego-controls"><button class="btn small" id="ego-play">播放联通关系建立过程</button><input class="input" id="ego-range" type="range" min="0" max="0" value="0"><span class="muted" id="ego-time"></span><button class="btn small ghost" id="ego-zoom">⤢ 放大</button></div>
      <div id="c-ego" class="chart"></div>
      <div id="ego-meta" class="muted" style="font-size:12px;margin-top:6px"></div></div>
  </div>
  <div class="grid g2">
    <div class="card paper"><h4>双向 Top10（出向 / 入向，会话数）</h4><div id="c-top" class="chart"></div></div>
    <div class="card paper"><h4>Jev 决策分布 <span class="muted">${esc(jevEv?.backend || "")}</span></h4><div style="max-height:300px;overflow:auto">${jevBars(jevEv?.decisions, false)}</div></div>
  </div>
  <div class="card paper"><h4>关键数值（后端已核对与证据一致）</h4>
    <table class="tbl"><tr><th>指标</th><th>值</th><th>证据</th><th></th></tr>
    ${(p.metrics || []).map((m) => `<tr><td><span class="hint-underline" data-tip="${esc(m.explain)}">${esc(m.plain_name)}</span></td><td class="mono">${esc(m.value)}</td><td><span class="ev" data-ev="${m.evidence}">${m.evidence}</span></td><td class="ok">✓</td></tr>`).join("")}</table></div>`;
  $("#review-slot").outerHTML = reviewPanel(j);
  $("#go-review").onclick = () => $("#review").scrollIntoView({ behavior: "smooth", block: "start" });
  bindReview(j);
  renderTimeline(p);
  drawHeat(viz.heatmap);
  S.ego = { frames: viz.ego_frames || [{ time: "", ego: viz.ego }], levels: viz.levels };
  drawEgoTimeline(S.ego.frames, S.ego.levels);
  drawTopDuplex(viz.out_top, viz.in_top);
}

/* ---------------- 关键发现：属性 + 通联合并，按危险性排序 ---------------- */
const RISK_CLS = { 高: "high", 中: "medium", 低: "low" };
const SEV_RANK = { high: 0, medium: 1, low: 2, info: 3 };
const ATTR_ITEM = { asset_type: "1.1", level: "1.2", os: "1.3", novelty: "1.4" };
const scoreSev = (s) => (s >= 30 ? "high" : s >= 15 ? "medium" : s > 0 ? "low" : "info");
const isGap = (x) => /数据不足|证据不足/.test(`${x.value || ""}${x.plain || ""}`);

/* 用后端 RBA 的逐项得分（含 Jev 下限、新旧/网段等确定性因子）衡量每条结论对风险的贡献 */
function rankFindings(p) {
  const score = {}, why = {};
  (p.risk?.parts || []).forEach((x) => {
    const [item, ...label] = String(x.src || "").split(" ");
    score[item] = (score[item] || 0) + (Number(x.score) || 0);
    (why[item] ||= []).push({ label: label.join(" "), score: Number(x.score) || 0 });
  });
  const all = [
    ...p.attributes.map((a) => {
      const item = ATTR_ITEM[a.key] || "", s = score[item] || 0;
      return { ...a, kind: "attr", item, score: s, why: why[item] || [], severity: scoreSev(s), severity_label: SEV[scoreSev(s)][0] };
    }),
    ...p.communication.map((c) => {
      const s = score[c.item] || 0;
      const sev = SEV_RANK[scoreSev(s)] < SEV_RANK[c.severity] ? scoreSev(s) : c.severity;  // Jev 下限可能抬高严重度
      return { ...c, kind: "comm", score: s, why: why[c.item] || [], severity: sev, severity_label: SEV[sev]?.[0] || c.severity_label };
    }),
  ];
  const meaningful = (x) => !isGap(x) && (x.score > 0 || (x.kind === "comm" && x.severity !== "info"));
  const order = (a, b) => (SEV_RANK[a.severity] - SEV_RANK[b.severity]) || (b.score - a.score) || String(a.item).localeCompare(String(b.item));
  return { key: all.filter(meaningful).sort(order), rest: all.filter((x) => !meaningful(x)).sort(order) };
}

/* 加分原因：风险构成里的标签与卡片标题不同（如 1.2 因"位于未规划网段"加分）时注明，避免正文与分值对不上 */
function whyLine(x) {
  const extra = x.why.filter((w) => w.label && w.label !== x.title && w.label !== x.value);
  if (!extra.length) return "";
  return `<div class="whyline"><span class="muted">风险加分原因：</span>${extra.map((w) => `<span class="whychip">${esc(w.label)} <b class="mono">+${Math.round(w.score * 10) / 10}</b></span>`).join("")}</div>`;
}

function findingHtml(x) {
  return `<div class="commpaper finding ${x.severity}">
    <div class="commhead"><span class="sev ${x.severity}">${SEV[x.severity]?.[1] || ""} ${esc(x.severity_label)}</span><span class="item">${esc(x.item)}</span>
      <b>${esc(x.title)}${x.kind === "attr" ? `：${esc(x.value)}` : ""}</b>
      ${x.score > 0 ? `<span class="muted mono" title="对综合风险的贡献（RBA）">+${Math.round(x.score * 10) / 10}</span>` : ""}
      ${x.confidence != null ? `<span class="muted" style="margin-left:auto;font-size:11px">置信度 ${x.confidence}%</span>` : ""}</div>
    <div class="commbody">
      <div class="plain">${esc(x.plain)}</div>
      ${whyLine(x)}
      <div class="explainline"><span class="hint-underline" data-tip="${esc(x.detail || x.plain)}">查看技术说明</span></div>
      <details class="detailfold"><summary>证据链与详情</summary>${groupsHtml(x.groups)}${opsLine(x)}</details>
    </div>
  </div>`;
}

/* ---------------- 人工研判 ---------------- */
const ATTR_LABEL = { asset_type: "类型", level: "层级", os: "OS", novelty: "新旧" };
function reviewPanel(j) {
  const R = S.state.review, p = j.profile;
  const sel = (name, opts, cur, blank) => `<select class="input" name="${name}">${blank ? `<option value="">${blank}</option>` : ""}${opts.map((o) => `<option ${o === cur ? "selected" : ""}>${esc(o)}</option>`).join("")}</select>`;
  return `<div class="card review-card" id="review"><h4>人工研判 <span class="muted">结论只作建议，处置由人工决定；研判结果会回流为标注数据（<a href="/api/labels.jsonl" target="_blank" style="color:var(--accent)">导出 labels.jsonl</a> · <a href="/api/ledger/pending.csv" target="_blank" style="color:var(--accent)">导出待登记台账 CSV</a>）</span></h4>
    <div class="grid g4">${Object.entries(ATTR_LABEL).map(([k, t]) => `<label>${t}（模型：${esc(p.attributes.find((a) => a.key === k)?.value)}）${sel("c_" + k, R.options[k], "", "认可模型结论")}</label>`).join("")}</div>
    <div class="grid" style="grid-template-columns: 160px 180px 160px 1fr auto; align-items:end">
      <label>研判状态 ${sel("status", R.status, "已确认")}</label>
      <label>处置结论 ${sel("disposition", R.dispositions, p.risk.level === "高" ? "转威胁处置" : "纳入台账")}</label>
      <label>研判人 <input class="input" name="analyst" placeholder="姓名/工号"></label>
      <label>备注 <input class="input" name="note" placeholder="依据、现场核查结果等"></label>
      <button class="btn primary" id="rv-submit">提交研判</button>
    </div>
    <table class="tbl" id="rv-hist">${reviewRows(j.reviews || [])}</table></div>`;
}
function reviewRows(rs) {
  if (!rs.length) return `<tr><td class="muted">暂无研判记录</td></tr>`;
  return `<tr><th>时间</th><th>状态</th><th>处置</th><th>修正</th><th>研判人</th><th>备注</th></tr>` + rs.map((r) => `<tr><td>${r.time}</td><td>${esc(r.status)}</td><td>${esc(r.disposition)}</td>
    <td>${Object.entries(r.corrected || {}).map(([k, v]) => `${ATTR_LABEL[k] || k}→${esc(v)}`).join("；") || "<span class='muted'>认可</span>"}</td><td>${esc(r.analyst)}</td><td>${esc(r.note)}</td></tr>`).join("");
}
function bindReview(j) {
  $("#rv-submit").onclick = async () => {
    const box = $("#review"), v = (n) => box.querySelector(`[name="${n}"]`).value;
    const corrected = {};
    Object.keys(ATTR_LABEL).forEach((k) => { if (v("c_" + k)) corrected[k] = v("c_" + k); });
    const r = await api("/api/reviews", { method: "POST", body: JSON.stringify({ ip: j.ip, job_id: j.id, status: v("status"),
      disposition: v("disposition"), corrected, note: v("note"), analyst: v("analyst") }) });
    $("#rv-hist").innerHTML = reviewRows(r.reviews);
    HOOKS.loadAssets?.();
  };
}
