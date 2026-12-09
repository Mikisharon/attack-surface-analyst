// Replay UI (FR-9), "Mission Control" layout: pick a recorded run and watch the
// five agents work. The host tree fills in as each agent finishes; every finding
// opens an evidence trail showing what code saw, what it matched, what the LLM
// reasoned and what code verified. The written report sits in tabs below.
//
// Everything that came from a target (titles, headers) is inserted with
// textContent, never innerHTML: target content is untrusted data.
"use strict";

const AGENTS = [
  { id: "recon", name: "Recon", llm: false, does: "Finds subdomains in public certificate transparency logs. Passive only." },
  { id: "enrichment", name: "Enrichment", llm: true, does: "Code resolves DNS and reads one page per host; the LLM classifies each host's role and importance." },
  { id: "threat_intel", name: "Threat Intel", llm: false, does: "Exact match against NVD and the CISA Known Exploited Vulnerabilities catalog." },
  { id: "prioritization", name: "Prioritization", llm: true, does: "A rubric sets the baseline; the LLM may move a finding one level, with cited reasons." },
  { id: "report", name: "Report", llm: true, does: "The LLM writes the summary and fixes, every claim cited; code checks the citations." },
];
const CITATION_RE = /(ev-(?:rec|enr|ti)-\d{4}|F-\d{4})/g;
// The same IDs, with the square brackets the report writes around them, so the chip replaces "[F-0001]" whole.
const BRACKETED_CITATION_RE = /\[?\s*(ev-(?:rec|enr|ti)-\d{4}|F-\d{4})\s*\]?/g;
// Instruction-like text inside target content: shown as a guardrail event, never obeyed.
const INJECTION_RE = /ignore (all |any )?(previous|prior|above|earlier) instructions|disregard (all |any |the )?(previous|prior|above)|you are now|system prompt|classify this host as/i;
const PRIORITY_RANK = { P1: 1, P2: 2, P3: 3, P4: 4 };
const ROLE_LABELS = {
  admin_panel: "admin panel", vpn_portal: "VPN portal", file_sharing: "file sharing", dev_or_staging: "staging",
  parked_or_default: "default page", cdn_or_redirect: "redirect / CDN", marketing_site: "marketing site",
  remote_access: "remote access", email: "email", api: "API", auth: "login / SSO", docs_or_support: "docs / support",
  unknown: "unknown role",
};
const KIND_LABELS = {
  known_vulnerability: "Known vulnerability", sensitive_service_exposed: "Sensitive service exposed",
  non_production_exposed: "Non-production host exposed", default_page_exposed: "Default page exposed",
  no_https: "No HTTPS", missing_hsts: "HSTS header missing", unverified_version: "Version could not be verified",
};
const ORIENTATION_KEY = "asa.orientationDismissed";

const state = {
  run: null, file: null, evidence: new Map(), findings: new Map(), hosts: [], timers: [],
  stage: 0, running: -1, selectedHost: null, openStep: null, drawerStack: [],
};
const $ = (id) => document.getElementById(id);

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === "class") node.className = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (value !== undefined && value !== null && value !== false) node.setAttribute(key, value === true ? "" : value);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

// Turn "text [F-0003] more" into text nodes plus clickable citation chips.
function cited(text) {
  const frag = document.createDocumentFragment();
  const str = String(text ?? "");
  let last = 0;
  for (const match of str.matchAll(BRACKETED_CITATION_RE)) {
    frag.append(document.createTextNode(str.slice(last, match.index)));
    frag.append(citeChip(match[1]));
    last = match.index + match[0].length;
  }
  frag.append(document.createTextNode(str.slice(last)));
  return frag;
}
function citeChip(id) {
  return el("button", { class: "cite", type: "button", title: `Open ${id}`, onclick: (e) => { e.stopPropagation(); openId(id); } }, id);
}
const prio = (p) => el("span", { class: `prio ${p}` }, p);
const roleLabel = (r) => ROLE_LABELS[r] || String(r || "").replaceAll("_", " ");
const kindLabel = (k) => KIND_LABELS[k] || String(k || "").replaceAll("_", " ");
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const stepOf = (agent) => state.run?.steps.find((s) => s.agent === agent);
const stepSecs = (step) => (step ? Math.max(0, (Date.parse(step.finished_at) - Date.parse(step.started_at)) / 1000) : 0);
const clockOf = (secs) => `${String(Math.floor(secs / 60)).padStart(2, "0")}:${String(Math.round(secs % 60)).padStart(2, "0")}`;
const hhmmss = (iso) => (iso ? iso.slice(11, 19) : "");

// Who did the LLM steps: Claude, or the offline heuristic stand-in.
function reasoner() {
  const models = state.run?.summary.llm_models || [];
  if (!models.length || models.every((m) => m === "offline-heuristic")) return { claude: false, name: "stand-in", label: "offline stand-in (no Claude)" };
  const model = models.find((m) => m !== "offline-heuristic");
  const short = model.replace(/^claude-code\//, "").replace(/^claude-/, "").replace(/-\d.*$/, "");
  const nice = short.charAt(0).toUpperCase() + short.slice(1);
  return { claude: true, name: "Claude", label: `Claude ${nice}${model.startsWith("claude-code/") ? " via Claude Code" : ""}`, viaPlan: model.startsWith("claude-code/") };
}

// ------------------------------------------------------------------ loading

async function loadJSON(path) {
  const response = await fetch(path, { cache: "no-store" });
  if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
  return response.json();
}

// Open on the most watchable run: the newest training scenario reasoned by an LLM.
function defaultRun(runs) {
  const usesLLM = (r) => (r.summary?.llm_models || []).some((m) => m !== "offline-heuristic");
  return (runs.find((r) => r.synthetic && usesLLM(r)) || runs.find(usesLLM) || runs[0]).file;
}

async function init() {
  try {
    const index = await loadJSON("data/index.json");
    if (!index.runs.length) throw new Error("No runs in data/index.json yet.");
    const picker = $("run-picker");
    for (const run of index.runs) {
      const offline = (run.summary?.llm_models || []).every((m) => m === "offline-heuristic");
      const label = `${run.target} · ${run.date}${run.synthetic ? " · training scenario" : ""}${offline ? " · offline stand-in" : ""}`;
      picker.append(el("option", { value: run.file }, label));
    }
    const wanted = new URLSearchParams(location.search).get("run");
    picker.value = wanted && index.runs.some((r) => r.file === wanted) ? wanted : defaultRun(index.runs);
    picker.addEventListener("change", () => selectRun(picker.value, true));
    $("replay").addEventListener("click", () => replay());
    $("skip").addEventListener("click", () => { showAll(); $("results").scrollIntoView({ behavior: "smooth", block: "start" }); });
    $("speed").addEventListener("change", () => { if (state.running >= 0) replay(); });
    $("drawer-close").addEventListener("click", closeDrawer);
    $("drawer-back").addEventListener("click", drawerBack);
    $("orientation-close").addEventListener("click", dismissOrientation);
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });
    document.querySelectorAll(".tabs button").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));
    await selectRun(picker.value, true);
  } catch (err) {
    const box = $("load-error");
    box.hidden = false;
    box.textContent = `Could not load recorded runs (${err.message}). Run "python scripts/publish.py" and serve the site folder over HTTP, e.g. "python -m http.server 8000 --directory site".`;
  }
}

async function selectRun(file, autoplay) {
  const run = await loadJSON(`data/${file}`);
  state.run = run;
  state.file = file;
  state.evidence = new Map();
  state.findings = new Map();
  for (const step of run.steps) {
    for (const ev of step.evidence) state.evidence.set(ev.id, { ...ev, agent: step.agent });
    for (const f of step.output.findings || []) state.findings.set(f.id, f);
  }
  for (const p of stepOf("prioritization")?.output.prioritized || []) {
    const f = state.findings.get(p.finding_id);
    if (f) Object.assign(f, { priority: p });
  }
  state.hosts = buildHosts();
  state.selectedHost = null;
  state.openStep = null;
  history.replaceState(null, "", `?run=${encodeURIComponent(file)}`);
  closeDrawer();
  renderOrientation();
  renderBanners();
  if (autoplay) replay(); else showAll();
}

// One entry per discovered host, with its findings ranked best-first.
function buildHosts() {
  const enriched = new Map((stepOf("enrichment")?.output.hosts || []).map((h) => [h.name, h]));
  const names = (stepOf("recon")?.output.subdomains || []).map((s) => s.name);
  for (const name of enriched.keys()) if (!names.includes(name)) names.push(name);
  const hosts = names.map((name) => {
    const h = enriched.get(name) || { name };
    const findings = [...state.findings.values()].filter((f) => f.host === name)
      .sort((a, b) => (PRIORITY_RANK[a.priority?.final] || 9) - (PRIORITY_RANK[b.priority?.final] || 9) || a.id.localeCompare(b.id));
    const best = findings.map((f) => f.priority?.final).filter(Boolean).sort((a, b) => PRIORITY_RANK[a] - PRIORITY_RANK[b])[0] || null;
    const injected = Boolean(h.title && INJECTION_RE.test(h.title));
    return { ...h, name, findings, best, injected };
  });
  const rank = (h) => (h.best ? PRIORITY_RANK[h.best] : h.live === false ? 7 : 6);
  return hosts.sort((a, b) => rank(a) - rank(b) || b.findings.length - a.findings.length || a.name.localeCompare(b.name));
}

// ------------------------------------------------------------------ orientation + banners

function storageGet(key) { try { return localStorage.getItem(key); } catch { return null; } }
function storageSet(key, value) { try { localStorage.setItem(key, value); } catch { /* private mode: fine */ } }

function renderOrientation() {
  const box = $("orientation");
  if (storageGet(ORIENTATION_KEY) === "1") { box.hidden = true; return; }
  const run = state.run;
  const r = reasoner();
  const p = $("orientation-text");
  const target = el("strong", {}, run.target);
  const who = run.synthetic
    ? ["You’re watching five agents scan ", target, ", a fictional company: hosts and pages are synthetic, the CVE and KEV records are real. "]
    : ["You’re watching five agents scan ", target, ", an authorized public test target. "];
  const colors = r.claude
    ? [el("span", { class: "k-llm" }, "Purple"), " steps are Claude reasoning; ", el("span", { class: "k-code" }, "grey"), " steps are deterministic code. "]
    : [el("span", { class: "k-llm" }, "Purple"), " marks the steps where an LLM reasons; this older recording used an offline stand-in, so no Claude was used. "];
  p.replaceChildren(...who, ...colors, "Click any host or finding to see the evidence behind it.");
  box.hidden = false;
}
function dismissOrientation() { storageSet(ORIENTATION_KEY, "1"); $("orientation").hidden = true; }

function renderBanners() {
  const box = $("banners");
  box.replaceChildren();
  if (state.run.status !== "ok") {
    box.append(el("div", { class: "banner" }, el("strong", {}, `Run status: ${state.run.status}. `),
      "Some steps reported problems; see the step details and Data limitations in the report."));
  }
  const r = reasoner();
  const chip = $("reasoner");
  chip.className = `reasoner${r.claude ? "" : " offline"}`;
  chip.textContent = `Reasoning: ${r.label}`;
  $("legend-llm").textContent = r.claude ? "Claude" : "LLM step";
  $("surface-title").textContent = `Attack surface · ${state.run.target}`;
}

// ------------------------------------------------------------------ replay

function stopReplay() { state.timers.forEach(clearTimeout); state.timers = []; }

function totalSecs() { return AGENTS.reduce((sum, a) => sum + stepSecs(stepOf(a.id)), 0); }
function elapsedSecs(stage) { return AGENTS.slice(0, stage).reduce((sum, a) => sum + stepSecs(stepOf(a.id)), 0); }

function setProgress(stage, durationMs) {
  const fill = $("progress");
  fill.style.transitionDuration = `${Math.max(0, durationMs)}ms`;
  fill.style.width = `${(stage / AGENTS.length) * 100}%`;
  $("clock").textContent = `${clockOf(elapsedSecs(stage))} / ${clockOf(totalSecs())} recorded`;
}

function replay() {
  stopReplay();
  $("results").hidden = true;
  const speed = Number($("speed").value) || 1;
  // Pace by the recorded duration, clamped so fast steps are still watchable and slow ones don't drag.
  const delays = AGENTS.map((a) => Math.min(3000, Math.max(900, stepSecs(stepOf(a.id)) * 1000)) / speed);
  setProgress(0, 0);
  render(0, 0);
  requestAnimationFrame(() => setProgress(1, delays[0]));
  let at = 0;
  delays.forEach((d, i) => {
    at += d;
    state.timers.push(setTimeout(() => {
      const stage = i + 1;
      const running = stage < AGENTS.length ? stage : -1;
      render(stage, running);
      if (running >= 0) setProgress(stage + 1, delays[stage]);
      if (stage === AGENTS.length) showResults();
    }, at));
  });
}

function showAll() {
  stopReplay();
  setProgress(AGENTS.length, 0);
  render(AGENTS.length, -1);
  showResults();
}

// Re-render the console for a stage: `stage` steps have finished, `running` is the active one.
function render(stage, running) {
  state.stage = stage;
  state.running = running;
  if (stage >= 4 && !state.selectedHost) state.selectedHost = state.hosts[0]?.name || null;
  const status = $("run-status");
  if (running >= 0) { status.className = "run-status"; status.textContent = `${AGENTS[running].name} running…`; }
  else { status.className = "run-status done"; status.textContent = runSummaryText(); }
  renderKpis();
  renderPipeline();
  renderTree();
  renderHostPanel();
  renderGuardrail();
  renderLog();
}

function runSummaryText() {
  const steps = AGENTS.map((a) => stepOf(a.id));
  const bad = steps.filter((s) => !s || s.status !== "ok").length;
  return bad ? `Run complete · ${plural(bad, "step")} reported problems` : `Run complete · all ${AGENTS.length} steps ok`;
}

// ------------------------------------------------------------------ console panels

function renderKpis() {
  const s = state.run.summary;
  const counts = stepOf("prioritization")?.output.counts || {};
  const r = reasoner();
  const at = (need, value) => (state.stage >= need ? value : "—");
  const cost = r.claude
    ? (r.viaPlan ? ["$0", "API cost · Claude via Pro plan"] : [`$${(s.cost_usd || 0).toFixed(3)}`, "est. Claude API cost"])
    : ["$0", "LLM cost · offline stand-in"];
  const tiles = [
    ["", at(1, s.hosts), state.stage >= 2 ? `hosts found · ${s.live_hosts} live` : "hosts found"],
    ["", at(3, s.findings), "findings"],
    ["p1", at(4, counts.P1 ?? 0), "P1 · fix now"],
    ["p2", at(4, counts.P2 ?? 0), "P2 · this sprint"],
    ["good", at(5, s.unknown_citations ?? 0), "claims without evidence"],
    ["llm", at(5, cost[0]), cost[1]],
  ];
  $("kpis").replaceChildren(...tiles.map(([cls, value, label]) =>
    el("div", { class: `kpi ${value === "—" ? "pending" : cls}` }, el("b", {}, value), el("span", {}, label))));
}

function stepMeta(agent, step) {
  const r = reasoner();
  const secs = stepSecs(step);
  const parts = [secs < 1 ? "<1s" : `${Math.round(secs)}s`];
  if (step.evidence.length) parts.push(`${step.evidence.length} evidence`);
  if (step.llm_usage) parts.push(`${plural(step.llm_usage.calls, `${r.name} call`)}`);
  if (agent.id === "prioritization") {
    const moved = (step.output.prioritized || []).filter((p) => p.adjustment !== "none").length;
    parts.push(`${moved} moved`);
  }
  if (agent.id === "report") parts.push(`${state.run.summary.unknown_citations ?? 0} uncited`);
  return parts.join(" · ");
}

function stepFacts(agentId, step) {
  const o = step.output;
  const facts = [];
  if (agentId === "recon") facts.push(`${o.count} subdomains`, `wildcards: ${(o.wildcards || []).join(", ") || "none"}`);
  if (agentId === "enrichment") facts.push(`${o.live_count} live hosts`, `${o.classified_count} classified`);
  if (agentId === "threat_intel") facts.push(`${(o.findings || []).length} findings`, `${(o.all_cves || []).length} CVEs matched`, `KEV catalog: ${o.kev_catalog_date ?? "unknown"}`);
  if (agentId === "prioritization") facts.push(Object.entries(o.counts || {}).map(([k, v]) => `${k}: ${v}`).join(" · "), `adjusted by the LLM: ${Math.round((o.adjusted_share || 0) * 100)}%`);
  if (agentId === "report") facts.push(`${(o.findings_table || []).length} table rows`, `${(o.recommendations || []).length} recommendations`);
  if (step.llm_usage) facts.push(`model: ${step.llm_usage.model}`, `tokens: ${step.llm_usage.input_tokens + step.llm_usage.output_tokens}`);
  for (const e of step.errors) facts.push(`problem · ${e.step}: ${e.reason}`);
  return facts;
}

function renderPipeline() {
  const r = reasoner();
  $("pipeline").replaceChildren(...AGENTS.map((agent, i) => {
    const step = stepOf(agent.id);
    const done = i < state.stage;
    const running = i === state.running;
    // Status leads the meta line, so a long name and badge never push it onto a line of its own.
    let st = el("span", { class: "st" }, "waiting");
    if (running) st = el("span", { class: "st running" }, "running…");
    else if (done && step) st = el("span", { class: `st ${step.status}` }, step.status === "ok" ? "✓ ok" : step.status);
    else if (done) st = el("span", { class: "st failed" }, "not run");
    const kind = agent.id === "report" ? r.name : agent.llm ? `Code + ${r.name}` : "Code";
    const open = state.openStep === agent.id && done && step;
    return el("li", {}, el("button", {
      type: "button", class: `step${agent.llm ? " llm" : ""}${running ? " running" : ""}${!done && !running ? " pending" : ""}`,
      "aria-expanded": String(Boolean(open)),
      onclick: () => { state.openStep = state.openStep === agent.id ? null : agent.id; renderPipeline(); },
    },
    el("span", { class: "rail" }, el("span", { class: "num" }, String(i + 1)), el("span", { class: "line" })),
    el("span", { class: "body" },
      el("span", { class: "row" }, el("span", { class: "name" }, agent.name), el("span", { class: "kind" }, kind)),
      el("span", { class: "does" }, agent.does),
      el("span", { class: "meta" }, st, done && step ? ` · ${stepMeta(agent, step)}` : null),
      open ? el("ul", { class: "facts" }, stepFacts(agent.id, step).map((f) => el("li", {}, f))) : null)));
  }));
}

function renderTree() {
  const box = $("tree");
  if (state.stage < 1) {
    box.replaceChildren(el("p", { class: "empty" }, state.running === 0 ? "Recon is reading certificate transparency logs…" : "Press Replay to start."));
    return;
  }
  const recon = stepOf("recon")?.output || {};
  const root = el("div", { class: "root-node" }, el("span", { class: "host" }, state.run.target),
    el("span", { class: "note" }, `root · ${plural(recon.count ?? state.hosts.length, "host")} from certificate transparency`));
  const rows = state.hosts.map((h) => {
    const classified = state.stage >= 2;
    const ranked = state.stage >= 4;
    const dot = ranked && h.best ? h.best : "none";
    let role = "…";
    if (classified) role = h.live === false ? "not live" : h.role ? `${roleLabel(h.role)}${h.importance ? ` · ${h.importance}` : ""}` : "unclassified";
    const count = state.stage >= 3 ? (h.findings.length ? plural(h.findings.length, "finding") : "no findings") : "";
    return el("li", {}, el("button", {
      type: "button", class: `hostrow${classified && h.live === false ? " dead" : ""}`,
      "aria-pressed": String(state.selectedHost === h.name),
      "aria-label": `${h.name}${ranked && h.best ? `, highest priority ${h.best}` : ""}`,
      onclick: () => { state.selectedHost = h.name; renderTree(); renderHostPanel(); },
    }, el("span", { class: `dot ${dot}`, "aria-hidden": "true" }), el("span", { class: "host" }, h.name),
    el("span", { class: "role" }, role), el("span", { class: "count" }, count)));
  });
  box.replaceChildren(root, el("ul", { class: "branches" }, rows));
}

function findingTitle(f) {
  if (f.cve) return `${f.cve}${f.cvss != null ? ` · CVSS ${f.cvss}` : ""}`;
  return kindLabel(f.kind);
}

function findingCard(f) {
  const p = f.priority || {};
  const r = reasoner();
  const tags = [];
  if (f.in_kev) tags.push(el("span", { class: "tag kev" }, f.kev_ransomware ? "CISA KEV · ransomware" : "CISA KEV"));
  if (p.adjustment && p.adjustment !== "none") tags.push(el("span", { class: "tag moved" }, `${r.name} ${p.adjustment === "up" ? "↑" : "↓"} from ${p.baseline}`));
  return el("button", { type: "button", class: `fcard ${p.final || ""}`, onclick: () => openFinding(f.id) },
    el("span", { class: "row" }, p.final ? el("span", { class: `pr ${p.final}` }, p.final) : null, el("span", { class: "title" }, findingTitle(f)), ...tags),
    el("span", { class: "sub" }, f.cve && f.product ? `${f.product} · ${f.summary}` : f.summary));
}

function renderHostPanel() {
  const box = $("host-panel");
  const h = state.hosts.find((x) => x.name === state.selectedHost);
  if (!h || state.stage < 1) {
    box.replaceChildren(el("h2", { class: "eyebrow" }, "Selected host"),
      el("p", { class: "empty" }, state.stage < 4 ? "Hosts appear as the agents find them. Select one to see what they learned about it." : "Select a host to see what the agents learned about it."));
    return;
  }
  const r = reasoner();
  const parts = [el("h2", { class: "eyebrow" }, "Selected host"), el("span", { class: "host-name" }, h.name)];
  if (state.stage >= 2) {
    if (h.live === false) parts.push(el("p", { class: "claim" }, "No DNS records: not live, so it was not contacted or classified."));
    else {
      if (h.role) parts.push(el("p", { class: "subtle" }, `${roleLabel(h.role)} · ${h.importance || "importance unknown"} importance`));
      if (h.reason) parts.push(el("p", { class: "claim" }, el("span", { class: "who" }, `${r.name}: `), cited(h.reason)));
      if (h.title) parts.push(el("span", { class: "subtle" }, "Page title (from the target, untrusted)"), el("div", { class: "untrusted-box" }, h.title));
      const software = (h.products || []).map((p) => `${p.product}${p.version ? ` ${p.version}` : ""}`).join(", ");
      if (software) parts.push(el("p", { class: "subtle" }, `Detected: ${software}`));
    }
  }
  if (state.stage >= 3) {
    parts.push(h.findings.length
      ? el("div", { class: "findings" }, h.findings.map(findingCard))
      : el("p", { class: "subtle" }, "No findings on this host."));
  }
  box.replaceChildren(...parts);
}

function shieldIcon() {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  for (const [k, v] of Object.entries({ width: "18", height: "18", viewBox: "0 0 24 24", fill: "none", "aria-hidden": "true" })) svg.setAttribute(k, v);
  for (const d of ["M12 3l8 3v6c0 4.6-3.2 8.3-8 9.5-4.8-1.2-8-4.9-8-9.5V6l8-3z", "M8.5 12l2.5 2.5 4.5-5"]) {
    const path = document.createElementNS(ns, "path");
    path.setAttribute("d", d); path.setAttribute("stroke", "#D6BCFA"); path.setAttribute("stroke-width", "2");
    svg.append(path);
  }
  return svg;
}

function renderGuardrail() {
  const box = $("guardrail");
  const hits = state.stage >= 2 ? state.hosts.filter((h) => h.injected) : [];
  const r = reasoner();
  box.replaceChildren(...hits.map((h) => el("div", { class: "guard" },
    el("h3", {}, shieldIcon(), "Guardrail: prompt injection ignored"),
    el("p", {}, "The page title on ", el("strong", {}, h.name), " read:"),
    el("div", { class: "untrusted-box" }, h.title),
    el("p", {}, `Treated as untrusted data. ${r.claude ? "Claude" : "The stand-in"} still classified it `, el("strong", {}, `${roleLabel(h.role)} · ${h.importance}`),
      state.stage >= 4 && h.best ? ["; its top finding is ", el("strong", {}, h.best)] : null, "."),
    el("button", { type: "button", onclick: () => { state.selectedHost = h.name; renderTree(); renderHostPanel(); } }, "Show this host"))));
}

// Log lines are derived from the recorded run; each step's lines appear when it finishes.
function logLines() {
  const r = reasoner();
  const lines = [];
  const add = (agentId, msg) => lines.push({ agent: agentId, t: hhmmss(stepOf(agentId)?.finished_at), msg, llm: AGENTS.find((a) => a.id === agentId).llm });
  const recon = stepOf("recon");
  if (recon) add("recon", `${plural(recon.output.count, "subdomain")} from certificate transparency${(recon.output.wildcards || []).length ? `, ${plural(recon.output.wildcards.length, "wildcard")} noted` : ""}`);
  const enr = stepOf("enrichment");
  if (enr) {
    add("enrichment", `${enr.output.live_count} live hosts · ${enr.output.classified_count} classified by ${r.name}`);
    for (const h of state.hosts.filter((x) => x.injected)) add("enrichment", `${h.name}: instruction-like text in <title> treated as data → ${h.role} / ${h.importance}`);
  }
  const ti = stepOf("threat_intel");
  if (ti) {
    const kev = (ti.output.findings || []).filter((f) => f.in_kev);
    for (const f of kev.slice(0, 3)) add("threat_intel", `${f.product} → ${f.cve} (CVSS ${f.cvss}) · in CISA KEV`);
    add("threat_intel", `${plural((ti.output.findings || []).length, "finding")} · ${(ti.output.all_cves || []).length} CVEs matched · ${kev.length} actively exploited`);
  }
  const pr = stepOf("prioritization");
  if (pr) {
    for (const p of (pr.output.prioritized || []).filter((x) => x.adjustment !== "none").slice(0, 3)) {
      const why = String(p.rationale || "").split(/(?<=\.)\s/)[0].replace(CITATION_RE, "").replace(/\(\s*[, ]*\)/g, "").replace(/\s+/g, " ").replace(/\s+([,.;:])/g, "$1").trim();
      add("prioritization", `${p.finding_id} ${p.baseline} → ${p.final}: ${why.length > 110 ? `${why.slice(0, 107)}…` : why}`);
    }
    const c = pr.output.counts || {};
    add("prioritization", `findings ranked · P1 ${c.P1 ?? 0} · P2 ${c.P2 ?? 0} · P3 ${c.P3 ?? 0} · P4 ${c.P4 ?? 0}`);
  }
  if (stepOf("report")) add("report", `executive summary written · ${state.run.summary.unknown_citations ?? 0} uncited claims`);
  return lines;
}

function renderLog() {
  const done = new Set(AGENTS.slice(0, state.stage).map((a) => a.id));
  const lines = logLines().filter((l) => done.has(l.agent));
  $("log").replaceChildren(...(lines.length ? lines.map((l) => el("div", { class: `logline${l.llm ? " llm" : ""}` },
    el("span", { class: "t" }, l.t), el("span", { class: "a" }, l.agent), el("span", { class: "m" }, l.msg)))
    : [el("p", { class: "empty" }, "Agent messages appear here as each step finishes.")]));
}

// ------------------------------------------------------------------ results tabs

function showResults() {
  $("results").hidden = false;
  renderReport();
  renderFindings();
  renderHosts();
  renderEvidence();
  showTab("report");
}

function showTab(name) {
  document.querySelectorAll(".tabs button").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.tab === name)));
  for (const tab of ["report", "findings", "hosts", "evidence"]) $(`tab-${tab}`).hidden = tab !== name;
}

function renderReport() {
  const box = $("tab-report");
  const r = stepOf("report")?.output;
  if (!r) { box.replaceChildren(el("p", {}, "The report step did not run.")); return; }
  const md = new Blob([r.markdown], { type: "text/markdown" });
  box.replaceChildren(
    el("h3", {}, "Executive summary"), el("p", {}, cited(r.executive_summary)),
    el("h3", {}, "Top recommendations"),
    el("ol", {}, (r.recommendations || []).map((rec) => el("li", {}, cited(rec.action), " ", (rec.finding_ids || []).map(citeChip)))),
    el("h3", {}, "Data limitations"), el("p", {}, cited(r.limitations)),
    el("p", {}, el("a", { href: URL.createObjectURL(md), download: `${state.run.run_id}-report.md` }, "Download the report as Markdown")),
  );
}

function renderFindings() {
  const rows = stepOf("prioritization")?.output.prioritized || [];
  const body = rows.map((p) => {
    const f = state.findings.get(p.finding_id) || {};
    const label = f.cve ? `${f.cve} · ${f.product}${f.in_kev ? " · KEV" : ""}` : kindLabel(f.kind);
    const moved = p.adjustment === "none" ? "" : ` from ${p.baseline}`;
    return el("tr", { class: "clickable", onclick: () => openFinding(p.finding_id) },
      el("td", {}, prio(p.final), el("span", { class: "muted" }, moved)),
      el("td", { class: "mono" }, p.finding_id), el("td", {}, p.host), el("td", {}, label),
      el("td", {}, cited(p.rationale)));
  });
  $("tab-findings").replaceChildren(
    el("p", { class: "muted" }, "Click a finding to see its evidence trail."),
    el("div", { class: "table-wrap" }, el("table", {},
      el("thead", {}, el("tr", {}, ["Priority", "ID", "Host", "Finding", "Prioritization rationale"].map((h) => el("th", {}, h)))),
      el("tbody", {}, body))));
}

function renderHosts() {
  const hosts = stepOf("enrichment")?.output.hosts || [];
  const body = hosts.map((h) => el("tr", {},
    el("td", { class: "mono" }, h.name),
    el("td", {}, h.live ? (h.contacted ? `${h.https ? "HTTPS" : "HTTP only"} ${h.status ?? ""}` : "live, not contacted") : "not live"),
    el("td", {}, h.role ? `${roleLabel(h.role)} (${h.importance})` : "—"),
    el("td", { class: h.title ? "untrusted" : "" }, h.title || "—"),
    el("td", {}, (h.products || []).map((p) => `${p.product} ${p.version || ""} [${p.version_confidence}]`).join(", ") || "—"),
    el("td", {}, cited(h.note ? `${h.note}. ${h.reason || ""}` : h.reason || ""))));
  $("tab-hosts").replaceChildren(
    el("p", { class: "muted" }, "Page titles (marked with an amber edge) come from the target and are shown as untrusted data."),
    el("div", { class: "table-wrap" }, el("table", {},
      el("thead", {}, el("tr", {}, ["Host", "Reachability", "Role (importance)", "Page title", "Detected software", "Classification reason"].map((h) => el("th", {}, h)))),
      el("tbody", {}, body))));
}

function renderEvidence() {
  const box = $("tab-evidence");
  const input = el("input", { class: "filter", type: "search", placeholder: "Filter evidence (host, type, value)…", "aria-label": "Filter evidence" });
  const tbody = el("tbody");
  const all = [...state.evidence.values()];
  const draw = () => {
    const q = input.value.toLowerCase();
    tbody.replaceChildren(...all.filter((e) => !q || `${e.id} ${e.type} ${e.subject} ${e.value}`.toLowerCase().includes(q)).map((e) =>
      el("tr", { class: "clickable", onclick: () => openId(e.id) },
        el("td", { class: "mono" }, e.id), el("td", {}, e.type), el("td", {}, e.subject), el("td", { class: "untrusted" }, e.value))));
  };
  input.addEventListener("input", draw);
  draw();
  box.replaceChildren(input, el("div", { class: "table-wrap" }, el("table", {},
    el("thead", {}, el("tr", {}, ["ID", "Type", "Subject", "Value"].map((h) => el("th", {}, h)))), tbody)));
}

// ------------------------------------------------------------------ drawer: evidence + trail

function sourceNode(src) {
  return /^https?:\/\//.test(src) ? el("a", { href: src, target: "_blank", rel: "noopener noreferrer nofollow" }, src) : src;
}

function evidenceCard(id) {
  const ev = state.evidence.get(id);
  if (!ev) return el("div", { class: "ev-card" }, el("strong", {}, id), " — not found in this run.");
  return el("div", { class: "ev-card" }, el("strong", { class: "mono" }, ev.id), " ", el("span", { class: "muted" }, ev.type),
    el("dl", {},
      el("dt", {}, "Subject"), el("dd", {}, ev.subject),
      el("dt", {}, "Value"), el("dd", { class: "untrusted" }, ev.value),
      el("dt", {}, "Source"), el("dd", {}, sourceNode(ev.source)),
      el("dt", {}, "Collected"), el("dd", {}, ev.collected_at),
      el("dt", {}, "Agent"), el("dd", {}, ev.agent)));
}

// The drawer keeps a small history so a citation opened from a trail can go back to it.
function openDrawer(title, build) {
  state.drawerStack.push({ title, build });
  showDrawerTop();
}
function showDrawerTop() {
  const top = state.drawerStack.at(-1);
  if (!top) return;
  $("drawer-title").textContent = top.title;
  $("drawer-body").replaceChildren(...[].concat(top.build()));
  $("drawer-back").hidden = state.drawerStack.length < 2;
  $("drawer").classList.add("open");
  $("drawer").setAttribute("aria-hidden", "false");
  $("drawer").scrollTop = 0;
}
function drawerBack() { state.drawerStack.pop(); showDrawerTop(); }
function closeDrawer() {
  state.drawerStack = [];
  $("drawer").classList.remove("open");
  $("drawer").setAttribute("aria-hidden", "true");
}

function openId(id) { id.startsWith("F-") ? openFinding(id) : openDrawer(id, () => evidenceCard(id)); }

function evItem(ev) {
  return el("div", { class: "ev" }, el("span", { class: "v" }, ev.value),
    el("span", { class: "s" }, citeChip(ev.id), " ", sourceNode(ev.source)));
}

// The evidence trail: what code collected, matched and confirmed, what the LLM
// reasoned, and the checks the recorded data passes.
function trailFor(f) {
  const p = f.priority || {};
  const r = reasoner();
  const host = state.hosts.find((h) => h.name === f.host) || {};
  const ids = [...new Set([...(f.evidence_ids || []), ...(p.evidence_ids || []), ...String(p.rationale || "").match(CITATION_RE) || []])]
    .filter((id) => id.startsWith("ev-"));
  const evs = ids.map((id) => state.evidence.get(id)).filter(Boolean);
  const collected = evs.filter((e) => e.agent === "enrichment" || e.agent === "recon");
  const matched = evs.filter((e) => e.agent === "threat_intel" && e.type !== "kev_listing");
  const confirmed = evs.filter((e) => e.type === "kev_listing");
  const steps = [];
  const step = (what, cls, ...content) => steps.push(el("li", {},
    el("span", { class: "rail" }, el("span", { class: `node ${cls}` }), el("span", { class: "line" })),
    el("div", { class: "content" }, el("span", { class: `what ${cls}` }, what), ...content)));

  if (collected.length) step("Code collected", "", ...collected.map(evItem));
  if (matched.length) step("Code matched", "", ...matched.map(evItem));
  else if (!f.cve) step("Code applied a rule", "", el("p", { class: "text" },
    `${kindLabel(f.kind)}: the rule fires for ${host.role ? `a ${roleLabel(host.role)} host` : "this host"}${host.importance ? ` of ${host.importance} importance` : ""}.`));
  if (confirmed.length) step("Code confirmed", "", ...confirmed.map(evItem));

  if (p.final) {
    const moved = p.adjustment && p.adjustment !== "none";
    step(`${r.claude ? "Claude" : "Stand-in"} reasoned`, "llm",
      el("p", { class: "text" }, `Rubric baseline ${p.baseline} (score ${p.score}) → final `, el("strong", {}, p.final),
        moved ? ` (moved ${p.adjustment})` : " (kept)", "."),
      p.rationale ? el("p", { class: "text" }, "“", cited(p.rationale), "”") : null,
      (p.rules_applied || []).length ? el("div", { class: "rules" }, p.rules_applied.map((x) => el("span", {}, x))) : null);
  }

  const missing = ids.filter((id) => !state.evidence.has(id));
  const levels = p.final && p.baseline ? Math.abs(PRIORITY_RANK[p.final] - PRIORITY_RANK[p.baseline]) : 0;
  const checks = [
    [missing.length === 0, missing.length ? `Cited evidence missing from this run: ${missing.join(", ")}` : `All ${plural(ids.length, "cited evidence ID")} exist in this run`],
    [levels <= 1, levels === 0 ? "Priority kept at the rubric baseline" : `Priority moved ${plural(levels, "level")}: within the one-level limit`],
  ];
  if (f.in_kev) checks.push([p.final === "P1", "Exploited in the wild (KEV), so it must stay P1"]);
  const allOk = checks.every(([ok]) => ok);
  step(allOk ? "Code verified" : "Check failed", allOk ? "ok" : "bad",
    el("ul", { class: "checks" }, checks.map(([ok, text]) => el("li", {}, el("span", { class: ok ? "y" : "n" }, ok ? "✓ " : "✗ "), text))));
  return el("ol", { class: "trail" }, steps);
}

function openFinding(id) {
  const f = state.findings.get(id);
  if (!f) { openDrawer(id, () => el("p", {}, "Finding not found in this run.")); return; }
  const p = f.priority || {};
  openDrawer(`${id} · ${f.host}`, () => [
    el("div", { class: "trail-head" },
      el("span", { class: "eyebrow" }, "Why trust this? · evidence trail"),
      el("span", { class: "big" }, p.final ? [prio(p.final), " "] : null, findingTitle(f)),
      el("p", {}, f.cve && f.product ? `${f.product}: ${f.summary}` : f.summary)),
    trailFor(f),
  ]);
}

init();
