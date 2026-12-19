/* 入口：全局接线（Tab、提问栏、窗口缩放）与启动 */
import { $, $$ } from "./util.js";
import { S, loadState } from "./state.js";
import { showTab } from "./ui.js";
import { analyze, loadJobs } from "./jobs.js";
import { loadAssets } from "./assets.js";

/* 有顶层监听器/钩子注册的模块，import 即完成接线 */
import "./evidence.js";
import "./charts.js";
import "./tools.js";
import "./eval.js";
import "./settings.js";

$$(".tab").forEach((t) => t.addEventListener("click", () => showTab(t.dataset.tab)));

$("#askbar").addEventListener("submit", (e) => {
  e.preventDefault();
  const q = $("#ask-input").value.trim();
  if (q) analyze(null, "autonomous", q);
});

window.addEventListener("resize", () => S.charts.forEach((c) => c.resize()));

(async () => {
  await loadState();
  await loadAssets();
  loadJobs();
})();
