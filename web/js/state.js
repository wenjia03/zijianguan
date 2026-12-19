/* 全局状态与引擎信息 */
import { $ } from "./util.js";
import { api } from "./api.js";

export const MODE = { offline: "离线脚本", autonomous: "LLM 自主", hybrid: "混合(配方+LLM复核)", auto: "自动" };
export const S = { state: null, assets: [], jobId: null, job: null, es: null, charts: [], opGroup: {}, selectedIp: null, ego: null };

export async function loadState() {
  S.state = await api("/api/state");
  S.opGroup = {};
  Object.entries(S.state.ops).forEach(([g, ops]) => ops.forEach((o) => (S.opGroup[o.name] = g)));
  const c = S.state.config;
  const p = { offline: "离线脚本 Agent", anthropic: `Claude · ${c.anthropic?.model || ""}`, deepseek: `DeepSeek · ${c.deepseek?.model || ""}`,
    openai: `OpenAI兼容 · ${c.openai?.model || ""}` }[c.provider] || c.provider;
  const j = { heuristic: "Jev: 启发式", llm: "Jev: LLM-as-Jev", systemone: `Jev: System One · ${c.jev?.systemone?.model || ""}` }[c.jev?.backend || "heuristic"];
  $("#engine").textContent = `规划: ${p}${c.provider !== "offline" ? " · " + MODE[S.state.default_mode] : ""}  ·  ${j}`;
}
