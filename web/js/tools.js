/* 数据源 & Tools Tab：数据源/视图/连接器/配方/原语管理 */
import { $, esc } from "./util.js";
import { api } from "./api.js";
import { S, loadState } from "./state.js";
import { TAB_HOOKS } from "./ui.js";

function chain(steps) {
  return `<div class="chain">${steps.map((s) => `<span class="c" title="${esc(JSON.stringify(s.args))}">${esc(s.op)}${s.args?.format ? ":" + esc(s.args.format) : ""}</span>`).join('<span class="arrow">→</span>')}</div>`;
}

export async function renderTools() {
  await loadState();
  const st = S.state;
  const base = new Set(["session", "fingerprint", "http_ua", "arp", "ledger", "unit_map"]);
  const viewOf = {};
  Object.entries(st.views).forEach(([k, defs]) => defs.forEach((d) => (viewOf[d.source] = { kind: k, steps: d.steps })));
  $("#tools").innerHTML = `
    <div class="row-between"><h3 class="sec">数据源与视图 <span class="muted">（视图 = 原语组成的解析链，把异构格式变成规范 kind 表）</span></h3>
      <button class="btn small" id="btn-reset">重置为初始视图（删除 Agent 组装的视图与配方）</button></div>
    <table class="tbl"><tr><th>数据源</th><th>连接器:对象</th><th>说明</th><th>视图(kind)</th><th>解析链</th></tr>
    ${Object.entries(st.sources).map(([n, s]) => { const v = viewOf[n]; return `<tr><td class="mono">${esc(n)}</td><td class="mono muted">${esc(s.connector)}:${esc(s.object)}</td><td>${esc(s.desc || "")}</td>
      <td>${v ? `<b>${v.kind}</b> ${base.has(v.kind) ? '<span class="tag">预置</span>' : '<span class="sev medium">Agent 自组装</span>'}` : '<span class="muted">未注册</span>'}</td>
      <td>${v ? chain(v.steps) : ""}</td></tr>`; }).join("")}</table>
    <h3 class="sec">连接器 Connectors <span class="muted">（只负责"在哪、怎么连"；格式由 parse 原语处理，二者正交）</span></h3>
    <table class="tbl"><tr><th>名称</th><th>类型</th><th>配置</th><th></th></tr>
    ${st.connectors.map((c) => `<tr><td class="mono">${esc(c.name)}</td><td>${esc(c.type)}</td><td class="mono muted">${esc(JSON.stringify(Object.fromEntries(Object.entries(c).filter(([k]) => !["name", "type"].includes(k)))))}</td>
      <td><button class="btn small" data-objs="${esc(c.name)}">浏览对象</button></td></tr>`).join("")}</table>
    <div class="card" style="margin-top:10px"><h4>接入新数据源</h4>
      <div class="grid" style="grid-template-columns: 160px 160px 1fr auto auto; align-items:end">
        <label>连接器名 <input class="input" id="cn-name" placeholder="如 siem_es"></label>
        <label>类型 <select class="input" id="cn-type">${Object.keys(st.connector_types).map((t) => `<option>${t}</option>`).join("")}</select></label>
        <label>配置(JSON) <input class="input mono" id="cn-cfg"></label>
        <button class="btn" id="cn-test">测试连接</button><button class="btn primary" id="cn-save">保存连接器</button>
      </div>
      <div id="cn-out" class="muted" style="margin-top:8px"></div>
    </div>
    <h3 class="sec">配方 Recipes <span class="muted">（原语的可复用组合；Agent 可 save_recipe 沉淀新配方）</span></h3>
    <div class="opgrid">${st.recipes.map((r) => `<div class="opcard"><div><span class="mono">${esc(r.item || "")}</span> <b>${esc(r.title)}</b> <span class="muted mono">${esc(r.name)}</span> ${r.custom ? '<span class="sev medium">自定义</span>' : ""}</div>
      <div class="desc">${esc(r.description || "")}</div>${chain(r.steps)}</div>`).join("")}</div>
    <h3 class="sec">原语 Tools（${Object.values(st.ops).flat().length} 个）</h3>
    ${Object.entries(st.ops).map(([g, ops]) => `<h4 class="muted">${esc(g)}</h4><div class="opgrid">${ops.map((o) => `<div class="opcard"><span class="op">${esc(o.name)}</span><span class="grp">(${o.params.join(", ")})</span><div class="desc">${esc(o.description)}</div></div>`).join("")}</div>`).join("")}`;
  $("#btn-reset").onclick = async () => { await api("/api/reset_views", { method: "POST" }); renderTools(); };
  const tpl = () => { $("#cn-cfg").value = JSON.stringify(Object.fromEntries(Object.keys(st.connector_types[$("#cn-type").value]).map((k) => [k, ""]))); };
  $("#cn-type").onchange = tpl; tpl();
  const cfg = () => ({ type: $("#cn-type").value, ...JSON.parse($("#cn-cfg").value || "{}") });
  const showObjs = (name, objs) => {
    $("#cn-out").innerHTML = `<b>${esc(name)}</b> 上的对象（点"登记"成为数据源，之后 Agent 即可嗅探/解析）：<table class="tbl">${objs.map((o) => `<tr><td class="mono">${esc(o.object)}</td>
      <td class="muted">${esc(o.size ?? o.docs ?? (o.columns || []).slice(0, 8).join(","))}</td><td>${o.registered ? "已登记" : `<button class="btn small" data-reg="${esc(o.object)}" data-conn="${esc(name)}">登记</button>`}</td></tr>`).join("")}</table>`;
  };
  $("#cn-test").onclick = async () => {
    const r = await api("/api/connectors/test", { method: "POST", body: JSON.stringify({ name: $("#cn-name").value || "test", config: cfg() }) });
    if (r.ok) showObjs($("#cn-name").value || "test", r.objects); else $("#cn-out").innerHTML = `<span class="bad">${esc(r.error)}</span>`;
  };
  $("#cn-save").onclick = async () => {
    try { await api("/api/connectors", { method: "POST", body: JSON.stringify({ name: $("#cn-name").value, config: cfg() }) }); renderTools(); }
    catch (e) { $("#cn-out").innerHTML = `<span class="bad">${esc(e.message)}</span>`; }
  };
  $("#tools").onclick = async (e) => {
    const b = e.target.closest("button");
    if (!b) return;
    if (b.dataset.objs) { const r = await api(`/api/connectors/${b.dataset.objs}/objects`); showObjs(b.dataset.objs, r.objects.map((o) => ({ ...o, registered: Object.values(st.sources).some((s) => s.connector === b.dataset.objs && s.object === o.object) }))); }
    if (b.dataset.reg) {
      const name = prompt("数据源名称（英文）", b.dataset.reg.replace(/\W+/g, "_").toLowerCase());
      if (!name) return;
      const r = await api("/api/sources", { method: "POST", body: JSON.stringify({ name, connector: b.dataset.conn, object: b.dataset.reg, desc: "" }) });
      await renderTools();
      $("#cn-out").innerHTML = `已登记 <b>${esc(name)}</b>，嗅探结果：<pre>${esc(JSON.stringify(r.sniff, null, 1)).slice(0, 3000)}</pre>`;
    }
  };
}

TAB_HOOKS.tools = renderTools;
