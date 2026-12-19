/* Tab 切换与跨模块钩子（用于解耦模块间调用，避免循环依赖） */
import { $$ } from "./util.js";
import { S } from "./state.js";

export const TAB_HOOKS = {};  // Tab 打开时的惰性加载钩子（eval/tools 各自注册）
export const HOOKS = {};      // 跨模块钩子（assets 注册 loadAssets/renderAssets）

export function showTab(name) {
  $$(".tab").forEach((t) => t.classList.toggle("active", t.dataset.tab === name));
  $$(".tabpane").forEach((p) => p.classList.toggle("active", p.id === "tab-" + name));
  TAB_HOOKS[name]?.();
  S.charts.forEach((c) => c.resize());
}
