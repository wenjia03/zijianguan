/* 引擎设置对话框 */
import { $, esc } from "./util.js";
import { api } from "./api.js";
import { S, loadState } from "./state.js";
import { HOOKS } from "./ui.js";

$("#btn-settings").addEventListener("click", () => {
  const c = S.state.config, f = $("#settings-form");
  f.provider.value = c.provider;
  f.agent_mode.value = c.agent_mode || "";
  f.d_model.value = c.deepseek?.model || "deepseek-v3";
  f.d_base.value = c.deepseek?.base_url || "";
  f.d_rc.checked = !!c.deepseek?.pass_reasoning_content;
  f.a_model.value = c.anthropic?.model || "claude-opus-5-5";
  f.a_effort.value = c.anthropic?.effort || "medium";
  f.a_base.value = c.anthropic?.base_url || "";
  f.a_fb.checked = c.anthropic?.fallbacks !== false;
  f.o_model.value = c.openai?.model || "";
  f.o_base.value = c.openai?.base_url || "";
  f.o_ctx.value = c.openai?.context_window || "";
  f.jev.value = c.jev?.backend || "heuristic";
  f.j_base.value = c.jev?.systemone?.base_url || "http://127.0.0.1:11434";
  f.j_model.value = c.jev?.systemone?.model || "";
  f.j_floor.value = c.jev?.confidence_floor ?? 0.55;
  $("#jev-test-out").textContent = "";
  $("#settings").showModal();
});
function settingsBody() {
  const f = $("#settings-form");
  return {
    provider: f.provider.value, agent_mode: f.agent_mode.value,
    deepseek: { model: f.d_model.value, base_url: f.d_base.value, pass_reasoning_content: f.d_rc.checked },
    anthropic: { model: f.a_model.value, effort: f.a_effort.value, base_url: f.a_base.value, fallbacks: f.a_fb.checked },
    openai: { model: f.o_model.value, base_url: f.o_base.value, context_window: f.o_ctx.value ? parseInt(f.o_ctx.value) : null },
    jev: { backend: f.jev.value, confidence_floor: parseFloat(f.j_floor.value), systemone: { base_url: f.j_base.value, model: f.j_model.value } },
    secrets: { anthropic: f.a_key.value, openai: f.o_key.value, deepseek: f.d_key.value, jev: f.j_key.value },
  };
}
$("#settings-save").addEventListener("click", async (e) => {
  e.preventDefault();
  await api("/api/config", { method: "POST", body: JSON.stringify(settingsBody()) });
  $("#settings").close();
  await loadState();
  HOOKS.renderAssets?.();
});
$("#d-models").addEventListener("click", async (e) => {
  e.preventDefault();
  await api("/api/config", { method: "POST", body: JSON.stringify(settingsBody()) });
  $("#d-models-out").textContent = "查询中…";
  try {
    const r = await api("/api/llm/models?provider=deepseek");
    $("#d-models-out").innerHTML = `当前配置 <b>${esc(r.configured)}</b> ${r.configured_available ? '<span class="ok">✓ 可用</span>' : '<span class="bad">✗ 不在列表中</span>'}<br>` +
      r.models.map((m) => `<a href="#" class="mono" data-model="${esc(m)}" style="color:var(--accent)">${esc(m)}</a>`).join("<br>");
  } catch (err) { $("#d-models-out").innerHTML = `<span class="bad">${esc(err.message)}</span>`; }
});
$("#d-models-out").addEventListener("click", (e) => {
  const a = e.target.closest("[data-model]");
  if (a) { e.preventDefault(); $("#settings-form").d_model.value = a.dataset.model; }
});
$("#jev-test").addEventListener("click", async (e) => {
  e.preventDefault();
  await api("/api/config", { method: "POST", body: JSON.stringify(settingsBody()) });
  $("#jev-test-out").textContent = "测试中…";
  const r = await api("/api/jev/test", { method: "POST" });
  $("#jev-test-out").textContent = `后端 ${r.backend} · ${r.ms}ms · asset_type=${r.decisions.asset_type?.answer}(${((r.decisions.asset_type?.confidence || 0) * 100).toFixed(0)}%)`;
  await loadState();
});
