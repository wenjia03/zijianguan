/* 通用工具：DOM 选择、转义、CSS 变量读取、证据编号链接化 */
export const $ = (s, el = document) => el.querySelector(s);
export const $$ = (s, el = document) => [...el.querySelectorAll(s)];
export const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
export const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();

/* 把文本中的 D1/D2 证据编号渲染成可点击 chip */
export function linkEv(html) {
  return html.replace(/\[?\b(D\d+)\b\]?/g, (m, id) => `<span class="ev" data-ev="${id}">${id}</span>`);
}
