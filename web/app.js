"use strict";

const API = "/api";
const POLL_MS = 3000;
const app = {
  state: null,
  connected: false,
  paused: false,
  token: sessionStorage.getItem("kova-token") || "",
  current: "overview",
  lastRefresh: 0,
};

const byId = (id) => document.getElementById(id);
const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[char]));
const asNumber = (value) => Number(value || 0);
const plural = (value, noun) => `${value} ${noun}${value === 1 ? "" : "s"}`;
const fmt = new Intl.NumberFormat();
const time = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });

function since(value) {
  const then = new Date(value).getTime();
  if (!Number.isFinite(then)) return "Unknown";
  const seconds = Math.round((then - Date.now()) / 1000);
  if (Math.abs(seconds) < 60) return time.format(seconds, "second");
  if (Math.abs(seconds) < 3600) return time.format(Math.round(seconds / 60), "minute");
  if (Math.abs(seconds) < 86400) return time.format(Math.round(seconds / 3600), "hour");
  return time.format(Math.round(seconds / 86400), "day");
}

function duration(value) {
  const seconds = asNumber(value);
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m`;
  return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`;
}

function apiHeaders() {
  const headers = { Accept: "application/json" };
  if (app.token) headers.Authorization = `Bearer ${app.token}`;
  return headers;
}

async function request(path, options = {}) {
  const response = await fetch(`${API}${path}`, {
    ...options,
    headers: { ...apiHeaders(), ...(options.headers || {}) },
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(body.error || `Request failed with ${response.status}`);
    error.status = response.status;
    throw error;
  }
  return body;
}

function status(message, connected) {
  const node = byId("connection-status");
  node.textContent = message;
  node.classList.toggle("online", connected === true);
  node.classList.toggle("offline", connected === false);
  app.connected = connected === true;
  byId("system-health").textContent = connected ? "Engine connected" : "Engine unavailable";
}

function services() { return app.state?.services || []; }
function events() { return app.state?.events || []; }
function selectedLearningService() {
  const name = byId("learning-service")?.value;
  return services().find((service) => service.name === name);
}

function metric(label, value, note, warning = false) {
  return `<article class="metric"><p>${esc(label)}</p><strong>${esc(value)}</strong>${note ? `<span class="delta${warning ? " bad" : ""}">${esc(note)}</span>` : ""}</article>`;
}

function renderOverview() {
  const state = app.state;
  const allEvents = events();
  const serviceList = services();
  const requests = serviceList.reduce((total, service) => total + asNumber(service.requests), 0);
  const flagged = serviceList.reduce((total, service) => total + asNumber(service.flagged), 0);
  const limited = serviceList.reduce((total, service) => total + asNumber(service.limited), 0);
  const blocked = serviceList.reduce((total, service) => total + asNumber(service.blocked), 0);
  byId("metrics").innerHTML = [
    metric("Requests observed", fmt.format(requests), `${serviceList.length} services`),
    metric("Flagged windows", fmt.format(flagged), `${allEvents.filter((event) => event.action === "flag").length} recent`),
    metric("Limited requests", fmt.format(limited), limited ? "Service-scoped" : "None"),
    metric("Blocked requests", fmt.format(blocked), blocked ? "Review recommended" : "None", blocked > 0),
  ].join("");
  byId("overview-subtitle").textContent = state
    ? `${serviceList.length} protected ${serviceList.length === 1 ? "service" : "services"}. ${state.dropped ? `${state.dropped} telemetry events were dropped.` : "Telemetry queue is healthy."}`
    : "Kova is checking the local engine.";
  byId("last-updated").textContent = state ? `Updated ${new Date(app.lastRefresh).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}` : "Waiting for data";
  renderVolumeChart(allEvents);
  renderRecentDecisions(allEvents);
  renderOverviewServices(serviceList);
  renderQwen();
}

function renderVolumeChart(allEvents) {
  const svg = byId("volume-chart");
  const buckets = Array.from({ length: 12 }, (_, index) => ({ label: index, count: 0 }));
  const now = Date.now();
  allEvents.forEach((event) => {
    const age = now - new Date(event.time).getTime();
    const index = 11 - Math.floor(age / 300000);
    if (index >= 0 && index < buckets.length) buckets[index].count += 1;
  });
  const max = Math.max(1, ...buckets.map((bucket) => bucket.count));
  const points = buckets.map((bucket, index) => {
    const x = 8 + index * (684 / (buckets.length - 1));
    const y = 190 - (bucket.count / max) * 160;
    return [x, y];
  });
  const path = points.map(([x, y], index) => `${index ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const area = `${path} L692,202 L8,202 Z`;
  svg.innerHTML = `<defs><linearGradient id="fill" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="#7ee4ad" stop-opacity=".23"/><stop offset="1" stop-color="#7ee4ad" stop-opacity="0"/></linearGradient></defs>${[40, 90, 140, 190].map((y) => `<line class="gridline" x1="8" x2="692" y1="${y}" y2="${y}"/>`).join("")}<path class="chart-fill" d="${area}"/><path class="chart-line" d="${path}"/>`;
  byId("volume-caption").textContent = `${fmt.format(allEvents.length)} requests in the current console window`;
}

function renderRecentDecisions(allEvents) {
  const decisions = allEvents.filter((event) => event.action !== "allow").slice(0, 5);
  byId("recent-decisions").innerHTML = decisions.length ? decisions.map((event) => `
    <button class="compact-row decision-open" data-id="${esc(event.id)}">
      <i class="risk-dot ${esc(event.action)}"></i><span class="compact-main"><strong>${esc(event.service)}</strong><span>${esc(event.reason || event.action)}</span></span><span class="compact-time">${esc(since(event.time))}</span>
    </button>`).join("") : `<p class="empty">No decisions require attention.</p>`;
}

function renderOverviewServices(list) {
  byId("overview-services").innerHTML = list.length ? list.slice(0, 5).map((service) => `<div class="service-row"><div><div class="service-name">${esc(service.name)}</div><span>${esc(service.mode)} mode</span></div><span>${fmt.format(asNumber(service.rpm))} req/min</span><span>${fmt.format(asNumber(service.clients))} clients</span><span class="tag">${esc(service.version || "Learning")}</span></div>`).join("") : `<p class="empty">Add a protected route to see it here.</p>`;
}

function renderQwen() {
  const enabled = app.state?.qwen_enabled === true;
  byId("qwen-card").hidden = !enabled;
  if (!enabled) return;
  byId("qwen-status").textContent = enabled ? "Connected" : "Optional";
  byId("qwen-summary").textContent = enabled
    ? (app.state.qwen_summary || "Qwen is available for private summaries of sanitised decision evidence.")
    : "Connect a local OpenAI-compatible Qwen endpoint to receive private summaries of sanitised decision evidence.";
}

function actionClass(action) { return action === "flag" ? "observe" : action; }
function actionLabel(action) { return action === "flag" ? "flagged" : action; }

function trainingReason(event) {
  return ({error_burst: "Error burst", probe: "Probe", crowdsec: "CrowdSec", incomplete: "Incomplete", flagged: "Flagged", threat: "Threat", unavailable: "Outside history"})[event.exclusion] || "Eligible";
}
function eventRow(event) {
  const statusClass = asNumber(event.status) >= 400 ? "error" : "";
  return `<tr><td>${esc(since(event.time))}</td><td>${esc(event.service)}</td><td class="request">${esc(event.method)} ${esc(event.route)}</td><td class="outcome ${statusClass}">${esc(event.status)}</td><td>${esc(event.ms)} ms</td><td class="risk">${esc(event.score)}/100</td><td><button class="details-button decision-open" data-id="${esc(event.id)}">${esc(trainingReason(event))}</button></td></tr>`;
}

function renderTraffic() {
  const filter = byId("traffic-filter").value.trim().toLowerCase();
  const selected = byId("traffic-service").value;
  const rows = events().filter((event) => !selected || event.service === selected).filter((event) => !filter || [event.service, event.method, event.route, trainingReason(event),event.exclusion].join(" ").toLowerCase().includes(filter));
  byId("traffic-table").innerHTML = rows.length ? rows.slice(0, 200).map(eventRow).join("") : `<tr><td colspan="7" class="empty">No requests match this filter.</td></tr>`;
}

function decisionRow(event) {
  return `<tr><td>${esc(since(event.time))}</td><td>${esc(event.service)}</td><td><span class="action ${actionClass(event.action)}">${esc(actionLabel(event.action))}</span></td><td>${esc(event.score)}/100</td><td>${esc(event.reason || "No reason supplied")}</td><td><button class="details-button decision-open" data-id="${esc(event.id)}">Inspect</button></td></tr>`;
}

function renderDecisions() {
  const selectedAction = byId("decision-action").value;
  const selectedService = byId("decision-service").value;
  const rows = events().filter((event) => event.action !== "allow").filter((event) => !selectedAction || event.action === selectedAction || (selectedAction === "observe" && event.action === "flag")).filter((event) => !selectedService || event.service === selectedService);
  byId("decision-table").innerHTML = rows.length ? rows.map(decisionRow).join("") : `<tr><td colspan="6" class="empty">No decisions match this filter.</td></tr>`;
}

function renderServices() {
  const rows = services();
  byId("service-cards").innerHTML = rows.length ? rows.map((service) => `<article class="service-card"><header><div><h2>${esc(service.name)}</h2><p>${esc(service.mode)} mode · ${esc(service.version || "No active model")}</p></div><span class="tag">${fmt.format(asNumber(service.rpm))} rpm</span></header><div class="service-stats"><div><span>Training samples</span><strong>${fmt.format(asNumber(service.samples))}</strong></div><div><span>Unique clients</span><strong>${fmt.format(asNumber(service.clients))}</strong></div><div><span>Flagged</span><strong>${fmt.format(asNumber(service.flagged))}</strong></div><div><span>Enforced</span><strong>${fmt.format(asNumber(service.limited) + asNumber(service.blocked))}</strong></div></div><footer><span>${service.candidate ? `Candidate ${esc(service.candidate.version)}` : "No candidate"}</span><button class="text-button mode-service" data-service="${esc(service.name)}">Change mode</button></footer></article>`).join("") : `<article class="card"><p class="empty">No services are configured. Add routes through Kova and reload its configuration.</p></article>`;
}

function renderLearning() {
  const list = services();
  const active = selectedLearningService();
  const crowdsec = app.state?.crowdsec || {};
  const crowdsecStatus = byId("crowdsec-status");
  crowdsecStatus.textContent = crowdsec.configured ? (crowdsec.healthy ? "CrowdSec feed healthy" : "CrowdSec feed unavailable") : "Built-in filters";
  crowdsecStatus.classList.toggle("warning", Boolean(crowdsec.configured && !crowdsec.healthy));
  if (!active) {
    byId("model-name").textContent = "No active model";
    byId("model-details").innerHTML = "";
    byId("coverage").innerHTML = `<p class="empty">Training data appears when Kova observes a configured service.</p>`;
    byId("eligibility-summary").textContent = "Choose a service to review which observations are eligible for training. Excluded observations remain available for review and replay.";
    byId("eligibility").innerHTML = "";
    byId("replay-button").disabled = true;
    byId("promote-button").disabled = true;
    byId("rollback-button").disabled = true;
    return;
  }
  byId("model-name").textContent = active.version || "Baseline only";
  byId("model-status").textContent = active.mode;
  byId("model-details").innerHTML = [`<div><dt>Service</dt><dd>${esc(active.name)}</dd></div>`, `<div><dt>Samples</dt><dd>${fmt.format(asNumber(active.samples))}</dd></div>`, `<div><dt>Candidate</dt><dd>${esc(active.candidate?.version || "None")}</dd></div>`, `<div><dt>Previous model</dt><dd>${active.previous ? "Available" : "Unavailable"}</dd></div>`].join("");
  const coverage = [["Observed samples", fmt.format(asNumber(active.samples))], ["Unique clients", fmt.format(asNumber(active.clients))], ["Held-out windows", active.candidate ? fmt.format(asNumber(active.candidate.test)) : "No candidate"]];
  byId("coverage").innerHTML = coverage.map(([label, value]) => `<div class="coverage-row"><span>${label}</span><strong>${esc(value)}</strong></div>`).join("");
  renderEligibility(active, crowdsec);
  const candidate = active.candidate;
  byId("replay-button").disabled = !candidate;
  byId("promote-button").disabled = !candidate;
  byId("rollback-button").disabled = !active.previous;
  byId("replay-status").textContent = candidate ? "Candidate ready" : "No replay";
  byId("replay-results").innerHTML = candidate ? [`<div class="replay-stat"><strong>${fmt.format(asNumber(candidate.train))}</strong><span>Training windows</span></div>`, `<div class="replay-stat"><strong>${fmt.format(asNumber(candidate.test))}</strong><span>Held-out windows</span></div>`, `<div class="replay-stat"><strong>${fmt.format(asNumber(candidate.flagged))}</strong><span>ML flags</span></div>`, `<div class="replay-stat"><strong>${fmt.format(asNumber(candidate.baseline))}</strong><span>Quantile flags</span></div>`, `<div class="replay-stat"><strong>${fmt.format(asNumber(candidate.rate))}</strong><span>Rate baseline flags</span></div>`].join("") : `<p class="empty">Train a candidate, then inspect it before promotion.</p>`;
}

function renderEligibility(service, crowdsec) {
  const training = service.training || {};
  const reasons = training.reasons || {};
  const labels = {
    crowdsec: "CrowdSec decision",
    probe: "Probe-like traffic",
    error_burst: "Error burst",
    threat: "Reviewed threat",
    flagged: "Unreviewed anomaly",
    incomplete: "Incomplete outcome",
  };
  const eligible = asNumber(training.eligible);
  const excluded = asNumber(training.excluded);
  const rows = Object.keys(labels).filter((key) => asNumber(reasons[key]) > 0);
  const feed = crowdsec.configured
    ? (crowdsec.healthy ? `CrowdSec decisions are included${crowdsec.last_success ? `, last refreshed ${since(crowdsec.last_success)}` : ""}.` : "CrowdSec is configured but its feed is unavailable. Built-in filters remain active.")
    : "Built-in filters work without CrowdSec. A compatible decision feed can add another exclusion signal.";
  byId("eligibility-summary").textContent = `${feed} Exclusions do not block requests or erase replay records.`;
  byId("eligibility").innerHTML = [
    `<div class="eligibility-total"><span>Eligible for fitting</span><strong>${fmt.format(eligible)}</strong></div>`,
    `<div class="eligibility-total muted"><span>Excluded from fitting</span><strong>${fmt.format(excluded)}</strong></div>`,
    ...rows.map((key) => `<div class="eligibility-reason"><span>${esc(labels[key])}</span><strong>${fmt.format(asNumber(reasons[key]))}</strong></div>`),
  ].join("");
}

function syncServiceSelects() {
  const names = services().map((service) => service.name);
  ["traffic-service", "decision-service"].forEach((id) => {
    const select = byId(id); const value = select.value;
    select.innerHTML = `<option value="">All services</option>${names.map((name) => `<option value="${esc(name)}">${esc(name)}</option>`).join("")}`;
    select.value = names.includes(value) ? value : "";
  });
  const learning = byId("learning-service");
  const current = learning.value;
  learning.innerHTML = `<option value="">Choose a service</option>${names.map((name) => `<option value="${esc(name)}">${esc(name)}</option>`).join("")}`;
  learning.value = names.includes(current) ? current : (names[0] || "");
}

function render() {
  syncServiceSelects();
  renderOverview(); renderTraffic(); renderDecisions(); renderServices(); renderLearning();
  byId("traffic-count").textContent = String(events().length);
  byId("decision-count").textContent = String(events().filter((event) => event.action !== "allow").length);
  const modes = [...new Set(services().map((service) => service.mode).filter(Boolean))];
  byId("mode-label").textContent = modes.length === 1 ? `${modes[0]} mode` : modes.length > 1 ? "Mixed modes" : "No services";
}

function switchView(view) {
  if (!byId(`${view}-view`)) return;
  app.current = view;
  document.querySelectorAll("[data-view-panel]").forEach((panel) => panel.classList.toggle("active", panel.dataset.viewPanel === view));
  document.querySelectorAll(".nav-link").forEach((link) => link.classList.toggle("active", link.dataset.view === view));
  byId("breadcrumb").textContent = view.replace(/(^|-)\w/g, (match) => match.toUpperCase()).replace("-", " ");
  document.querySelector(".sidebar").classList.remove("open");
  byId("menu-button").setAttribute("aria-expanded", "false");
}

function getEvent(id) { return events().find((event) => String(event.id) === String(id)); }

async function openDecision(id) {
  const event = getEvent(id); if (!event) return;
  const dialog = byId("decision-dialog");
  byId("decision-detail").innerHTML = `<h2>${esc(event.service)} decision</h2><p>${esc(event.reason || "No reason was supplied.")}</p><div class="evidence"><div><span>Training</span><strong>${esc(trainingReason(event))}</strong></div><div><span>Action</span><strong>${esc(actionLabel(event.action))}</strong></div><div><span>Score</span><strong>${esc(event.score)}/100</strong></div><div><span>Route category</span><strong>${esc(event.method)} ${esc(event.route)}</strong></div><div><span>Model version</span><strong>${esc(event.version || "Baseline")}</strong></div><div><span>Observed</span><strong>${esc(since(event.time))}</strong></div></div><div class="dialog-actions"><button class="button secondary feedback" data-label="benign" data-id="${esc(event.id)}">Mark benign</button><button class="button secondary feedback" data-label="threat" data-id="${esc(event.id)}">Mark threat</button><button class="button primary explain" data-id="${esc(event.id)}">Ask Qwen</button></div>`;
  dialog.showModal();
}

async function explainDecision(button) {
  const item = getEvent(button.dataset.id);
  const target = byId("decision-detail");
  if (!item) return;
  button.disabled = true;
  const output = document.createElement("p");
  output.className = "explanation-output";
  output.textContent = "Asking the local analyst for a sanitised explanation…";
  target.append(output);
  try {
    const result = await post("/explain", { service: item.service, id: item.id });
    output.textContent = result.message || "The local analyst accepted this explanation request.";
    flash("Explanation received");
  } catch (error) {
    output.classList.add("error");
    output.textContent = `Explanation unavailable: ${error.message}`;
    button.disabled = false;
    flash(error.message, true);
  }
}

async function post(path, payload) {
  return request(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
}

async function act(path, payload, success) {
  try { const result = await post(path, payload); flash(result.message || success); await refresh(); }
  catch (error) { flash(error.message, true); }
}

function flash(message, isError = false) {
  const settings = byId("settings-message");
  settings.textContent = message;
  settings.classList.toggle("error", isError);
  const toast = byId("toast");
  toast.textContent = message;
  toast.classList.toggle("error", isError);
  toast.classList.add("show");
  window.setTimeout(() => { if (settings.textContent === message) settings.textContent = ""; if (toast.textContent === message) toast.classList.remove("show"); }, 6000);
}

function exportData(kind) {
  const rows = kind === "decisions" ? events().filter((event) => event.action !== "allow") : events();
  const headers = ["time", "service", "method", "route", "status", "ms", "action", "reason", "score", "version", "label", "exclusion"];
  const csv = [headers.join(","), ...rows.map((row) => headers.map((key) => `"${String(row[key] ?? "").replace(/"/g, '""')}"`).join(","))].join("\n");
  const blob = new Blob([csv], { type: "text/csv;charset=utf-8" }); const link = document.createElement("a");
  link.href = URL.createObjectURL(blob); link.download = `kova-${kind}-${new Date().toISOString().slice(0, 10)}.csv`; link.click(); URL.revokeObjectURL(link.href);
}

async function refresh() {
  if (app.paused) return;
  try {
    app.state = await request("/state"); app.lastRefresh = Date.now(); status("Engine connected", true); render();
  } catch (error) {
    status(error.status === 401 ? "Sign in required" : "Engine unavailable", false);
    if (error.status === 401) requestToken(Boolean(app.token));
  }
}

function requestToken(retry = false) {
  if (byId("token-dialog")) return;
  if (retry) { app.token = ""; sessionStorage.removeItem("kova-token"); byId("logout-button").hidden = true; }
  const dialog = document.createElement("dialog"); dialog.id = "token-dialog";
  dialog.innerHTML = `<form method="dialog"><h2>${retry ? "Token rejected" : "Connect to Kova"}</h2><p>${retry ? "The management listener did not accept the saved token. Enter another one to retry." : "Enter the bearer token configured for this management listener. It is kept only in this browser tab."}</p><label>Bearer token<input id="token-input" type="password" autocomplete="off"></label><div class="dialog-actions"><button class="button secondary" value="cancel">Cancel</button><button class="button primary" value="confirm">Connect</button></div></form>`;
  document.body.append(dialog); dialog.addEventListener("close", () => { if (dialog.returnValue === "confirm") { app.token = byId("token-input").value.trim(); sessionStorage.setItem("kova-token", app.token); byId("logout-button").hidden = !app.token; refresh(); } dialog.remove(); }); dialog.showModal();
}

function bind() {
  window.addEventListener("hashchange", () => switchView(location.hash.slice(1) || "overview"));
  document.addEventListener("click", (event) => {
    const view = event.target.closest("[data-view]"); if (view) { event.preventDefault(); switchView(view.dataset.view); }
    const open = event.target.closest(".decision-open"); if (open) openDecision(open.dataset.id);
    if (event.target.closest(".dialog-close")) event.target.closest("dialog").close();
    const feedback = event.target.closest(".feedback"); if (feedback) { const item = getEvent(feedback.dataset.id); act("/feedback", { service: item?.service, id: feedback.dataset.id, label: feedback.dataset.label }, "Feedback saved"); }
    const explain = event.target.closest(".explain"); if (explain) explainDecision(explain);
    const serviceMode = event.target.closest(".mode-service"); if (serviceMode) openMode(serviceMode.dataset.service);
  });
  ["traffic-filter", "traffic-service"].forEach((id) => byId(id).addEventListener("input", renderTraffic));
  ["decision-action", "decision-service"].forEach((id) => byId(id).addEventListener("input", renderDecisions));
  byId("menu-button").addEventListener("click", () => { const side = document.querySelector(".sidebar"); side.classList.toggle("open"); byId("menu-button").setAttribute("aria-expanded", String(side.classList.contains("open"))); });
  byId("mode-button").addEventListener("click", () => openMode());
  byId("mode-confirm").addEventListener("click", () => { const service = byId("mode-dialog").dataset.service; const mode = byId("mode-select").value; if (!service) { flash("Choose a service from Services to change its mode.", true); return; } act("/mode", { service, mode }, `Requested ${mode} mode`); });
  byId("train-button").addEventListener("click", () => { const service = selectedLearningService(); if (service) act("/train", { service: service.name }, "Training started"); else flash("Choose a service before starting training.", true); });
  byId("replay-button").addEventListener("click", () => { const service = selectedLearningService(); if (service?.candidate) act("/replay", { service: service.name }, "Replay requested"); else flash("Train a candidate before running a replay.", true); });
  byId("promote-button").addEventListener("click", () => { const service = selectedLearningService(); if (service?.candidate) act("/promote", { service: service.name }, `Promotion requested for ${service.name}`); else flash("No candidate is ready for promotion.", true); });
  byId("rollback-button").addEventListener("click", () => { const service = selectedLearningService(); if (service?.previous) act("/rollback", { service: service.name }, "Rollback requested"); else flash("No previous model is available for this service.", true); });
  byId("export-button").addEventListener("click", () => exportData("traffic")); byId("decisions-export").addEventListener("click", () => exportData("decisions"));
  byId("traffic-pause").addEventListener("click", (event) => { app.paused = !app.paused; event.target.textContent = app.paused ? "Resume stream" : "Pause stream"; if (!app.paused) refresh(); });
  byId("learning-service").addEventListener("change", renderLearning);
  byId("logout-button").addEventListener("click", () => { sessionStorage.removeItem("kova-token"); app.token = ""; byId("logout-button").hidden = true; status("Sign in required", false); requestToken(); });
  byId("settings-form").addEventListener("submit", (event) => { event.preventDefault(); flash("Configuration is managed through Kova's configuration file. Only service modes are changed from the console."); });
  byId("add-service").addEventListener("click", () => flash("Add a route to Kova's configuration, then reload Kova."));
}

function openMode(service) {
  if (!service) { switchView("services"); flash("Choose a service to change its mode."); return; }
  byId("mode-dialog").dataset.service = service;
  byId("mode-select").value = services().find((item) => item.name === service)?.mode || "observe";
  byId("mode-dialog").showModal();
}

byId("logout-button").hidden = !app.token;
bind(); switchView(location.hash.slice(1) || "overview"); refresh(); window.setInterval(refresh, POLL_MS);
