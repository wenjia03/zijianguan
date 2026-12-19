/* 图表层：ECharts 公共配置、热力图、EGO 图（含时序播放与放大弹窗）、Top10、结论旁迷你图 */
import { $, esc, css } from "./util.js";
import { S } from "./state.js";

const AX = () => ({ axisLine: { lineStyle: { color: css("--border") } }, axisLabel: { color: css("--text-secondary"), fontSize: 11 }, splitLine: { lineStyle: { color: "#2a2a28" } }, axisTick: { show: false } });
const TT = () => ({ backgroundColor: css("--surface-2"), borderColor: css("--border"), textStyle: { color: css("--text-primary"), fontSize: 12 } });

export function drawHeat(m) {
  const c = echarts.init($("#c-heat"));
  S.charts.push(c);
  const days = ["周一", "周二", "周三", "周四", "周五", "周六", "周日"];
  const data = [];
  let mx = 1;
  (m || []).forEach((row, d) => row.forEach((v, h) => { data.push([h, d, v]); mx = Math.max(mx, v); }));
  c.setOption({
    grid: { left: 44, right: 12, top: 8, bottom: 56 },
    tooltip: { ...TT(), formatter: (p) => `${days[p.value[1]]} ${p.value[0]}:00–${p.value[0] + 1}:00<br><b>${p.value[2]}</b> 个会话` },
    xAxis: { type: "category", data: [...Array(24).keys()].map((h) => h), ...AX(), splitArea: { show: false } },
    yAxis: { type: "category", data: days, inverse: true, ...AX() },
    visualMap: { min: 0, max: mx, calculable: false, orient: "horizontal", left: "center", bottom: 4, itemHeight: 120, textStyle: { color: css("--text-secondary") },
      inRange: { color: ["#202631", "#184f95", "#2a78d6", "#6da7ec", "#cde2fb"] }, text: ["多", "少"] },
    series: [{ type: "heatmap", data, itemStyle: { borderColor: css("--surface-1"), borderWidth: 2, borderRadius: 2 }, emphasis: { itemStyle: { borderColor: "#fff" } } }],
  });
}

// 层级颜色：中心层级 → slot1，外部 → slot2，其余层级依次 slot3+（层级来自单位-网段表，不写死名称）
const LEVEL_SLOTS = ["--series-3", "--series-4", "--series-5"];
function levelColors(levels) {
  const col = { 外部: css("--series-2") };
  (levels?.levels || []).forEach((lv, i) => (col[lv] = css(i === 0 ? "--series-1" : LEVEL_SLOTS[(i - 1) % LEVEL_SLOTS.length])));
  return col;
}
export function levelLegend(levels) {
  const col = levelColors(levels);
  return [...(levels?.levels || []), "外部"].map((lv) => `<span><i class="dot" style="background:${col[lv]}"></i>${esc(lv === "外部" ? "外部/境外" : lv)}</span>`).join("")
    + `<span><i class="dot" style="background:var(--text-muted)"></i>未归属</span>`;
}

function drawEgo(ego, levels, metaLabel = "", chartEl = $("#c-ego"), metaEl = $("#ego-meta")) {
  let c = echarts.getInstanceByDom(chartEl);
  if (!c) { c = echarts.init(chartEl); S.charts.push(c); }  // 复用实例：播放时每帧不新建
  const col = levelColors(levels);
  const deg = {};
  (ego.edges || []).forEach((e) => { deg[e.s] = (deg[e.s] || 0) + e.w; deg[e.t] = (deg[e.t] || 0) + e.w; });
  const mx = Math.max(1, ...Object.values(deg));
  c.setOption({
    tooltip: { ...TT(), formatter: (p) => p.dataType === "edge" ? `${p.data.source} → ${p.data.target}<br>${p.data.value} 个会话` : `${p.data.name}<br>${p.data.unit}${p.data.asset_type ? " · " + p.data.asset_type : ""}` },
    series: [{
      type: "graph", layout: "force", roam: true, force: { repulsion: 140, edgeLength: [40, 110] },
      edgeSymbol: ["none", "arrow"], edgeSymbolSize: 5,
      data: (ego.nodes || []).map((n) => ({
        name: n.id, unit: n.unit, asset_type: n.asset_type, symbolSize: n.id === ego.center ? 26 : 8 + 14 * Math.sqrt((deg[n.id] || 1) / mx),
        itemStyle: { color: col[n.level] || css("--text-muted"), borderColor: n.id === ego.center ? "#fff" : css("--surface-1"), borderWidth: 2 },
        label: { show: n.id === ego.center, color: css("--text-primary"), fontSize: 11, position: "right" },
      })),
      links: (ego.edges || []).map((e) => ({ source: e.s, target: e.t, value: e.w, lineStyle: { width: 1 + 3 * Math.sqrt(e.w / mx), color: "#55544f", opacity: 0.8 } })),
      emphasis: { focus: "adjacency", label: { show: true } },
    }],
  });
  const meta = (ego.nodes || []).map((n) => `${n.id}（${n.unit}${n.asset_type ? "·" + n.asset_type : ""}）`).join("、");
  metaEl.textContent = `${metaLabel}${metaLabel ? "：" : ""}${meta}`;
  return c;
}

const EGO_MAIN = { chart: "#c-ego", range: "#ego-range", time: "#ego-time", play: "#ego-play", meta: "#ego-meta" };
const EGO_MODAL = { chart: "#m-ego", range: "#m-ego-range", time: "#m-ego-time", play: "#m-ego-play", meta: "#m-ego-meta" };
export function drawEgoTimeline(frames, levels, ids = EGO_MAIN) {
  const chartEl = $(ids.chart), slider = $(ids.range), timeEl = $(ids.time), playBtn = $(ids.play), metaEl = $(ids.meta);
  if (!frames.length) { drawEgo({ nodes: [], edges: [] }, levels, "", chartEl, metaEl); return; }
  slider.max = Math.max(0, frames.length - 1);
  slider.value = Math.max(0, frames.length - 1);
  const renderAt = (idx) => {
    const f = frames[Math.max(0, Math.min(idx, frames.length - 1))];
    drawEgo(f.ego, levels, `截至 ${String(f.time || "").slice(0, 16)}`, chartEl, metaEl);
    timeEl.textContent = `${String(f.time || "").slice(0, 16)}（第 ${idx + 1}/${frames.length} 帧）`;
  };
  renderAt(frames.length - 1);
  slider.oninput = () => renderAt(parseInt(slider.value, 10));
  let timer = null;
  playBtn.onclick = () => {
    if (timer) { clearInterval(timer); timer = null; playBtn.textContent = "播放联通关系建立过程"; return; }
    let idx = 0;
    renderAt(idx);
    playBtn.textContent = "暂停";
    timer = setInterval(() => {
      renderAt(idx);
      idx += 1;
      if (idx >= frames.length) { clearInterval(timer); timer = null; playBtn.textContent = "播放联通关系建立过程"; }
    }, 500);
  };
}

function openEgoModal() {
  if (!S.ego) return;
  $("#m-ego-legend").innerHTML = levelLegend(S.ego.levels);
  $("#ego-modal").showModal();
  drawEgoTimeline(S.ego.frames, S.ego.levels, EGO_MODAL);  // showModal 后再画图，容器才有真实尺寸
}
function closeEgoModal() {
  const el = $("#m-ego");
  const c = el && echarts.getInstanceByDom(el);
  if (c) { c.dispose(); S.charts = S.charts.filter((x) => x !== c); }
  $("#ego-modal").close();
}
document.addEventListener("click", (e) => {
  if (e.target.closest("#ego-zoom")) openEgoModal();
  if (e.target.closest("#ego-modal-close")) closeEgoModal();
});

/* 双向 Top10：把"主动外联 TopN"与"被动入联 TopN"合并成一张图（出向/入向两根条形） */
export function drawTopDuplex(outRows, inRows) {
  const el = $("#c-top");
  const out = (outRows || []).map((r) => ({ ip: r.dst_ip, unit: r.peer_unit, n: r.sessions }));
  const inn = (inRows || []).map((r) => ({ ip: r.src_ip, unit: r.peer_unit, n: r.sessions }));
  if (!out.length && !inn.length) { el.innerHTML = '<div class="muted" style="padding:20px">无通联</div>'; return; }
  const map = {};
  out.forEach((r) => (map[r.ip] = { ip: r.ip, unit: r.unit, out: r.n, in: 0 }));
  inn.forEach((r) => {
    const m = map[r.ip] || (map[r.ip] = { ip: r.ip, unit: r.unit, out: 0, in: 0 });
    m.in = r.n;
    m.unit = m.unit || r.unit;
  });
  const rows = Object.values(map).sort((a, b) => b.out + b.in - (a.out + a.in)).slice(0, 12).reverse();
  const c = echarts.init(el);
  S.charts.push(c);
  c.setOption({
    legend: { top: 0, textStyle: { color: css("--text-secondary"), fontSize: 11 }, itemWidth: 14 },
    grid: { left: 100, right: 40, top: 30, bottom: 20 },
    tooltip: { ...TT(), trigger: "item", formatter: (p) => { const r = rows[p.dataIndex]; return `${r.ip}（${esc(r.unit)}）<br>出向 <b>${r.out}</b> · 入向 <b>${r.in}</b> 个会话`; } },
    xAxis: { type: "value", ...AX() },
    yAxis: { type: "category", data: rows.map((r) => r.ip), ...AX(), axisLabel: { color: css("--text-secondary"), fontSize: 11, fontFamily: "Menlo" } },
    series: [
      { name: "出向（本机发起）", type: "bar", data: rows.map((r) => r.out), barMaxWidth: 10, itemStyle: { color: css("--series-1"), borderRadius: [0, 4, 4, 0] } },
      { name: "入向（对端发起）", type: "bar", data: rows.map((r) => r.in), barMaxWidth: 10, itemStyle: { color: css("--series-3"), borderRadius: [0, 4, 4, 0] } },
    ],
  });
}
