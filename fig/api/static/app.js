/* Fraud Intelligence Graph: investigator workbench client.
   No external dependencies: the graph renderer is a small force-directed
   layout on canvas, so the whole application works offline. */

const BAND_MARK = { CRITICAL: "◆", HIGH: "▲", ELEVATED: "●",
                    MODERATE: "○", LOW: "·" };
const BAND_COLOR = { CRITICAL: "#dc2626", HIGH: "#ea580c", ELEVATED: "#d97706",
                     MODERATE: "#2563eb", LOW: "#94a3b8" };

const $ = (s, r = document) => r.querySelector(s);
const el = (t, c, h) => { const n = document.createElement(t);
  if (c) n.className = c; if (h !== undefined) n.innerHTML = h; return n; };
const esc = (s) => String(s ?? "").replace(/[&<>"]/g,
  c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

function rs(paise) {
  if (paise === null || paise === undefined) return '<span class="nodata">no data</span>';
  const r = paise / 100;
  if (r >= 1e7) return "Rs. " + (r / 1e7).toFixed(2) + " cr";
  if (r >= 1e5) return "Rs. " + (r / 1e5).toFixed(2) + " L";
  return "Rs. " + r.toLocaleString("en-IN", { maximumFractionDigits: 0 });
}
function dur(sec) {
  if (sec === null || sec === undefined) return '<span class="nodata">no data</span>';
  if (sec < 90) return Math.round(sec) + " s";
  if (sec < 5400) return (sec / 60).toFixed(0) + " min";
  if (sec < 172800) return (sec / 3600).toFixed(1) + " h";
  return (sec / 86400).toFixed(1) + " d";
}
const band = (b) => b ? `<span class="band ${b}" data-mark="${BAND_MARK[b] || ""}">${b}</span>` : "";
const truthTag = (t) => {
  if (!t) return '<span class="truth benign">benign</span>';
  return `<span class="truth">${esc(t.role)} &middot; ${esc(t.network || "")}</span>`;
};

/* --------------------------------------------------------------- session
   The workbench answers questions about identifiable people, so it requires a
   signed-in investigator and the token travels in an Authorization header.

   It is kept in sessionStorage rather than localStorage on purpose: a token in
   localStorage outlives the tab, the browser restart and the person who walked
   away from the machine. sessionStorage dies with the tab, which is the right
   lifetime for a credential that can release somebody's held payment. The cost
   is signing in again after a restart, which is the correct trade for this. */
const TOKEN_KEY = "fig-workbench-token";
let token = null;
try { token = sessionStorage.getItem(TOKEN_KEY); } catch (_) { token = null; }

function setToken(value, who) {
  token = value;
  try {
    if (value) sessionStorage.setItem(TOKEN_KEY, value);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch (_) { /* private mode: the token simply lives in memory */ }
  const label = $("#whoami"), out = $("#signout");
  if (label) label.textContent = who ? `${who.display_name} (${who.role.toLowerCase()})` : "";
  if (out) out.hidden = !value;
}

class Unauthenticated extends Error {}

async function api(path) {
  const headers = token ? { Authorization: "Bearer " + token } : {};
  const r = await fetch(path, { headers: headers, cache: "no-store" });
  const body = await r.json().catch(() => ({}));
  if (r.status === 401) {
    /* The session went away -- expired, revoked, or the server restarted with
       a different database. Ask for it again over the top of the current view
       rather than throwing the investigator back to the dashboard. */
    setToken(null, null);
    openGate(body.bootstrap_needed
      ? "No workbench accounts exist yet. Create one with: "
        + "python -m fig.cli investigator add --username <name>"
      : "Your session has ended. Sign in to continue.");
    throw new Unauthenticated("not signed in");
  }
  if (!r.ok) throw new Error(body.detail || r.statusText);
  if (body.as_of) $("#asof").textContent = "data as of " + body.as_of;
  return body;
}
const fail = (node, e) => { node.innerHTML = `<div class="err">${esc(e.message)}</div>`; };

/* ------------------------------------------------------------ navigation
   Views are addressable as #view/argument so an investigator can share a link
   to a specific case, trace or network rather than describing how to reach it. */
let currentView = "dashboard";
document.querySelectorAll("nav button").forEach(b =>
  b.onclick = () => { location.hash = b.dataset.view; });

function show(name) {
  currentView = name;
  document.querySelectorAll("nav button").forEach(b =>
    b.classList.toggle("active", b.dataset.view === name));
  document.querySelectorAll(".view").forEach(v =>
    v.classList.toggle("active", v.id === "view-" + name));
  if (name === "dashboard") loadDashboard();
  if (name === "queue") loadQueue();
  if (name === "intel") loadIntel();
  if (name === "evaluation") loadEvaluation();
}

function route() {
  const [name, arg] = (location.hash.replace(/^#/, "") || "dashboard").split("/");
  const known = ["dashboard", "queue", "case", "trace", "network", "intel", "evaluation"];
  const view = known.includes(name) ? name : "dashboard";
  show(view);
  if (view === "case" && arg) { $("#case-input").value = arg; loadCase(arg); }
  if (view === "trace" && arg) { $("#tr-seed").value = arg; runTrace(); }
  if (view === "network" && arg) { $("#net-seed").value = arg; runNetwork(); }
}
window.addEventListener("hashchange", route);

/* ------------------------------------------------------------- dashboard */
async function loadDashboard() {
  try {
    const { data } = await api("/api/summary");
    const c = data.counts;
    $("#dash-stats").innerHTML = [
      ["Accounts", c.accounts.toLocaleString()],
      ["Transactions", c.transactions.toLocaleString()],
      ["Sessions", c.sessions.toLocaleString()],
      ["Scored", (c.risk_scores || 0).toLocaleString()],
    ].map(([k, v]) => `<div class="card"><div class="stat">${v}</div>
        <div class="stat-label">${k}</div></div>`).join("");

    const order = ["CRITICAL", "HIGH", "ELEVATED", "MODERATE", "LOW"];
    const max = Math.max(1, ...order.map(b => data.bands[b] || 0));
    $("#dash-bands").innerHTML = order.map(b => {
      const n = data.bands[b] || 0;
      return `<div class="compo"><span>${band(b)}</span>
        <span class="bar"><span style="width:${n / max * 100}%;
          background:${BAND_COLOR[b]}"></span></span>
        <span class="right mono">${n}</span></div>`;
    }).join("");

    const rmax = Math.max(1, ...data.top_rules.map(r => r.fires));
    $("#dash-rules").innerHTML = data.top_rules.length
      ? data.top_rules.map(r => `<div class="compo">
          <span class="mono">${esc(r.rule_id)}</span>
          <span class="bar"><span style="width:${r.fires / rmax * 100}%"></span></span>
          <span class="right mono">${r.fires}</span></div>`).join("")
        + `<p class="dim" style="font-size:12px;margin-top:10px">
           ruleset ${esc(data.ruleset_version || "n/a")}</p>`
      : '<div class="nodata">no rule hits; run analyse</div>';

    const q = await api("/api/queue?limit=8");
    $("#dash-top").innerHTML = queueTable(q.data);
  } catch (e) { fail($("#dash-stats"), e); }
}

/* ----------------------------------------------------------------- queue */
function queueTable(rows) {
  if (!rows.length) return '<div class="empty">Queue is empty. Run <code>analyse</code>.</div>';
  return `<table><thead><tr>
      <th>Account</th><th>Priority</th><th>Band</th><th>Corr</th>
      <th>Top signal</th><th>Ground truth</th></tr></thead><tbody>` +
    rows.map(r => `<tr onclick="openCase('${esc(r.account)}')">
      <td class="mono">${esc(r.account)}</td>
      <td><span class="pri" style="color:${BAND_COLOR[r.band]}">${r.priority}</span></td>
      <td>${band(r.band)}</td>
      <td class="mono dim">${r.corroboration ? "x" + (1 + 0.35 * r.corroboration).toFixed(2) : "-"}</td>
      <td>${esc(r.top_signal || "")}<span class="dim"> [${esc(r.top_source || "")}]</span></td>
      <td>${truthTag(r.truth)}</td></tr>`).join("") + "</tbody></table>";
}

async function loadQueue() {
  const box = $("#queue-table");
  box.innerHTML = '<div class="spin">Loading...</div>';
  try {
    const p = new URLSearchParams({ limit: $("#q-limit").value });
    if ($("#q-band").value) p.set("band", $("#q-band").value);
    if ($("#q-search").value.trim()) p.set("q", $("#q-search").value.trim());
    const { data } = await api("/api/queue?" + p);
    box.innerHTML = queueTable(data);
    $("#q-count").textContent = data.length + " accounts";
  } catch (e) { fail(box, e); }
}
$("#q-refresh").onclick = loadQueue;
$("#q-band").onchange = loadQueue;
$("#q-limit").onchange = loadQueue;
$("#q-search").onkeydown = (e) => { if (e.key === "Enter") loadQueue(); };

/* ------------------------------------------------------------------ case */
window.openCase = (id) => { location.hash = "case/" + id; };

async function loadCase(id) {
  const box = $("#case-body");
  box.innerHTML = '<div class="spin">Loading...</div>';
  try {
    const { data: d } = await api("/api/accounts/" + encodeURIComponent(id));
    const live = d.signals.filter(s => !s.suppressed_by);
    const supp = d.signals.filter(s => s.suppressed_by);

    // Answer first: the ranked reasons come before the score, because the
    // reasons are what an analyst can act on.
    const reasons = live.length ? live.map((s, i) => `
      <div class="signal"><span class="rank">${i + 1}</span><div class="body">
        <span class="src">${esc(s.source)}</span>
        <span class="contrib">+${s.contribution.toFixed(0)}</span>
        <div class="text">${esc(s.text)}</div></div></div>`).join("")
      : '<div class="nodata">No contributing signal.</div>';

    const suppressed = supp.length ? `<h3>Suppressed signals</h3>` + supp.map(s => `
      <div class="signal supp"><span class="rank">-</span><div class="body">
        <span class="src">${esc(s.source)}</span>
        <span class="supp-tag">suppressed: ${esc(s.suppressed_by)}</span>
        <div class="text">${esc(s.text)}</div></div></div>`).join("") : "";

    const comps = Object.entries(d.components).map(([k, c]) => c.available
      ? `<div class="compo"><span>${esc(k)}</span>
         <span class="bar"><span style="width:${c.score}%"></span></span>
         <span class="right mono">${c.score.toFixed(0)}
         <span class="dim">&times;${c.weight}</span></span></div>`
      : `<div class="compo"><span class="muted">${esc(k)}</span>
         <span class="nodata">no data &mdash; absence, not zero</span>
         <span></span></div>`).join("");

    const p = d.profile || {};
    const pf = (k, fmt) => {
      const v = p[k], z = p[k + "_z"];
      if (v === undefined || v === null) return '<span class="nodata">no data</span>';
      const zs = (z !== undefined && z !== null)
        ? ` <span class="dim">(peer z ${z > 0 ? "+" : ""}${z.toFixed(1)})</span>` : "";
      return (fmt ? fmt(v) : v) + zs;
    };

    box.innerHTML = `
      <div class="split">
        <div>
          <div class="card">
            <h2>Why this is prioritised</h2>
            ${reasons}${suppressed}
          </div>
          <div class="card" style="margin-top:14px">
            <h2>Assessment</h2>
            <div style="display:flex;align-items:baseline;gap:12px">
              <span class="stat" style="color:${BAND_COLOR[d.band]}">${d.priority ?? "-"}</span>
              ${band(d.band)}
              <span class="dim mono">corroboration &times;${(1 + 0.35 * d.corroboration).toFixed(2)}</span>
            </div>
            <h3>Components</h3>${comps}
            <p class="dim" style="font-size:11px;margin-top:12px">
              ruleset ${esc(d.ruleset_version || "n/a")}</p>
          </div>
        </div>

        <div>
          <div class="card">
            <h2>Account ${esc(d.account)}</h2>
            <div class="grid g4">
              <div><div class="stat small">${esc(d.meta.account_type)}</div>
                   <div class="stat-label">type</div></div>
              <div><div class="stat small">${p.account_age_days !== undefined
                    ? Math.round(p.account_age_days) + " d" : "-"}</div>
                   <div class="stat-label">age at assessment</div></div>
              <div><div class="stat small">${rs(d.flows.in.value_paise)}</div>
                   <div class="stat-label">total inflow</div></div>
              <div><div class="stat small">${rs(d.flows.out.value_paise)}</div>
                   <div class="stat-label">total outflow</div></div>
            </div>
            <div class="notice">Evaluation overlay &mdash; ground truth:
              ${truthTag(d.truth)}. Never available to any detector, rule or score.</div>
          </div>

          <div class="card" style="margin-top:14px">
            <h2>Behavioural profile</h2>
            <table><tbody>
              <tr><td>senders / receivers</td><td class="mono">
                ${pf("unique_senders")} / ${pf("unique_receivers")}</td></tr>
              <tr><td>new counterparty ratio</td><td class="mono">
                ${pf("new_counterparty_ratio", v => (v * 100).toFixed(0) + "%")}</td></tr>
              <tr><td>forward ratio</td><td class="mono">
                ${pf("forward_ratio", v => (v * 100).toFixed(0) + "%")}</td></tr>
              <tr><td>median retention</td><td class="mono">
                ${pf("median_retention_s", dur)}</td></tr>
              <tr><td>shared device peers</td><td class="mono">
                ${pf("shared_device_peers")}</td></tr>
              <tr><td>addresses used</td><td class="mono">${pf("ip_count")}</td></tr>
              <tr><td>community size</td><td class="mono">${pf("community_size")}</td></tr>
              <tr><td>telemetry</td><td class="mono">${p.has_telemetry
                ? "available" : '<span class="nodata">NOT AVAILABLE</span>'}</td></tr>
            </tbody></table>
          </div>

          <div class="card" style="margin-top:14px">
            <h2>Recent movement</h2>
            <div class="scroll" style="max-height:260px">
            <table><thead><tr><th></th><th>Counterparty</th><th>Amount</th>
              <th>When</th><th>Channel</th></tr></thead><tbody>
              ${d.flows.recent.map(t => `<tr onclick="traceFrom('${esc(t.txn)}')">
                <td class="mono ${t.direction === "IN" ? "" : "dim"}">${t.direction}</td>
                <td class="mono">${esc(t.counterparty)}</td>
                <td class="mono">${rs(t.amount_paise)}</td>
                <td class="dim mono">${esc(t.ts)}</td>
                <td class="dim">${esc(t.channel)}</td></tr>`).join("")}
            </tbody></table></div>
          </div>

          <div class="toolbar" style="margin-top:14px">
            <button class="btn ghost" onclick="traceFrom('${esc(d.account)}')">Trace funds</button>
            <button class="btn ghost" onclick="expandNetwork('${esc(d.account)}')">Expand network</button>
          </div>
        </div>
      </div>
      <p class="dim" style="font-size:12px;margin-top:14px">${esc(d.disclaimer)}</p>`;
  } catch (e) { fail(box, e); }
}
$("#case-go").onclick = () => loadCase($("#case-input").value.trim());
$("#case-input").onkeydown = (e) => { if (e.key === "Enter") $("#case-go").click(); };

/* ----------------------------------------------------------------- trace */
window.traceFrom = (seed) => { location.hash = "trace/" + seed; };

async function runTrace() {
  const box = $("#trace-body");
  const seed = $("#tr-seed").value.trim();
  if (!seed) return;
  box.innerHTML = '<div class="spin">Tracing...</div>';
  try {
    const p = new URLSearchParams({
      seed, depth: $("#tr-depth").value, window: $("#tr-window").value,
      policy: $("#tr-policy").value, direction: $("#tr-dir").value,
    });
    const { data: d } = await api("/api/trace?" + p);
    const s = d.summary;
    const c = d.completeness;
    box.innerHTML = `
      <div class="grid g4">
        <div class="card"><div class="stat small">${s.accounts_touched}</div>
          <div class="stat-label">accounts touched</div></div>
        <div class="card"><div class="stat small">${s.hops}</div>
          <div class="stat-label">hops</div></div>
        <div class="card"><div class="stat small">${rs(s.seed_amount_paise)}</div>
          <div class="stat-label">seed amount</div></div>
        <div class="card"><div class="stat small">${dur(s.median_retention_seconds)}</div>
          <div class="stat-label">median hop retention</div></div>
      </div>
      <div class="grid g2" style="margin-top:14px">
        <div class="card">
          <h2>Flow</h2>
          ${d.edges.length ? d.edges.map(e => `<div class="hop">
            <span class="mono">${esc(e.from)}</span>
            <span class="arrow">&rarr;</span>
            <span class="mono">${esc(e.to)}</span>
            <span class="dim"><b class="amt">${rs(e.carried_paise)}</b>
              &nbsp;${esc(e.ts)} &nbsp;${esc(e.channel)}</span></div>`).join("")
            : '<div class="nodata">No onward flow within these bounds.</div>'}
        </div>
        <div class="card">
          <h2>Result</h2>
          <table><tbody>
            <tr><td>attribution policy</td><td class="mono">${esc(d.policy)}</td></tr>
            <tr><td>direction</td><td class="mono">${esc(d.direction)}</td></tr>
            <tr><td>traced to rest</td><td class="mono">${rs(s.total_traced_paise)}
              (${(s.traced_fraction * 100).toFixed(0)}%)</td></tr>
            <tr><td>terminal cash-out</td><td class="mono">
              ${(s.terminal_cashout_fraction * 100).toFixed(0)}%</td></tr>
            <tr><td>why branches ended</td><td class="mono">
              ${esc(JSON.stringify(s.terminal_reasons))}</td></tr>
          </tbody></table>
          <div class="notice">
            Completeness: ${c.complete ? "complete within the stated bounds"
              : `<b>truncated</b> &mdash; ${c.branches_truncated} branches cut,
                 ${c.hubs_suppressed} hubs suppressed`}.
            A trace without a stated attribution policy is meaningless; this one
            used <b>${esc(d.policy)}</b>.
          </div>
        </div>
      </div>`;
  } catch (e) { fail(box, e); }
}
$("#tr-go").onclick = runTrace;
$("#tr-seed").onkeydown = (e) => { if (e.key === "Enter") runTrace(); };

/* --------------------------------------------------------------- network */
window.expandNetwork = (id) => { location.hash = "network/" + id; };

let netState = { nodes: [], edges: [], tx: 0, ty: 0, scale: 1, raf: null };

async function runNetwork() {
  const seed = $("#net-seed").value.trim();
  if (!seed) return;
  $("#net-note").innerHTML = '<div class="spin">Expanding...</div>';
  try {
    const p = new URLSearchParams({ money_hops: $("#net-hops").value, limit: 60 });
    const { data: d, completeness } = await api(
      "/api/network/" + encodeURIComponent(seed) + "?" + p);

    $("#net-counts").textContent =
      `${d.counts.infrastructure_only} infrastructure-only, ` +
      `${d.counts.money_only} money-linked, ${d.counts.total_reached} reached`;

    layout(d.nodes, d.edges);
    draw();

    const infra = d.nodes.filter(n => n.via === "INFRASTRUCTURE");
    const same = infra.filter(n => n.truth && n.truth.network &&
      d.nodes.find(x => x.via === "SEED")?.truth?.network === n.truth.network);

    $("#net-note").innerHTML = `<div class="notice">
      ${completeness.complete ? "" :
        `<b>${completeness.nodes_truncated} nodes not shown.</b> `}
      Accounts reached only through shared infrastructure are the discovery the
      financial graph structurally cannot make: two accounts operated by the
      same actor that deliberately never transact with each other.
      ${infra.length ? `<br>Here: <b>${infra.length}</b> such accounts,
        <b>${same.length}</b> of which are in the seed's true network
        (evaluation overlay).` : ""}</div>`;

    $("#net-detail").innerHTML = infra.length ? `<div class="card" style="margin-top:14px">
      <h2>Infrastructure-only discoveries</h2>
      <table><thead><tr><th>Account</th><th>Priority</th><th>Band</th>
        <th>Shared via</th><th>Ground truth</th></tr></thead><tbody>
      ${infra.map(n => `<tr onclick="openCase('${esc(n.id)}')">
        <td class="mono">${esc(n.id)}</td>
        <td class="mono">${n.priority ?? "-"}</td>
        <td>${band(n.band)}</td>
        <td class="dim mono">${esc((n.links || []).slice(0, 3).join(", "))}</td>
        <td>${truthTag(n.truth)}</td></tr>`).join("")}
      </tbody></table></div>` : "";
  } catch (e) { fail($("#net-note"), e); }
}
$("#net-go").onclick = runNetwork;
$("#net-seed").onkeydown = (e) => { if (e.key === "Enter") runNetwork(); };
$("#net-fit").onclick = () => { fit(); draw(); };

/* Force-directed layout: repulsion between all nodes, springs along edges,
   gravity toward the centre. Deterministic seeding keeps the picture stable
   between runs so an investigator is not re-orienting every time. */
function layout(nodes, edges) {
  const W = 900, H = 560;
  nodes.forEach((n, i) => {
    const a = (i / nodes.length) * Math.PI * 2;
    n.x = n.via === "SEED" ? W / 2 : W / 2 + Math.cos(a) * (140 + (i % 5) * 40);
    n.y = n.via === "SEED" ? H / 2 : H / 2 + Math.sin(a) * (140 + (i % 5) * 40);
    n.vx = n.vy = 0;
    n.r = 5 + Math.min(11, (n.priority || 0) / 9);
  });
  const idx = new Map(nodes.map(n => [n.id, n]));
  const links = edges.map(e => ({ s: idx.get(e.source), t: idx.get(e.target), type: e.type }))
                     .filter(l => l.s && l.t);

  for (let step = 0; step < 320; step++) {
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const a = nodes[i], b = nodes[j];
        let dx = b.x - a.x, dy = b.y - a.y;
        let d2 = dx * dx + dy * dy || 0.01;
        const f = 2600 / d2;
        const d = Math.sqrt(d2);
        const fx = (dx / d) * f, fy = (dy / d) * f;
        a.vx -= fx; a.vy -= fy; b.vx += fx; b.vy += fy;
      }
    }
    links.forEach(l => {
      const dx = l.t.x - l.s.x, dy = l.t.y - l.s.y;
      const d = Math.sqrt(dx * dx + dy * dy) || 0.01;
      const f = (d - 90) * 0.012;
      const fx = (dx / d) * f, fy = (dy / d) * f;
      l.s.vx += fx; l.s.vy += fy; l.t.vx -= fx; l.t.vy -= fy;
    });
    nodes.forEach(n => {
      n.vx += (W / 2 - n.x) * 0.0016;
      n.vy += (H / 2 - n.y) * 0.0016;
      if (n.via === "SEED") { n.vx *= 0.2; n.vy *= 0.2; }
      n.x += Math.max(-14, Math.min(14, n.vx));
      n.y += Math.max(-14, Math.min(14, n.vy));
      n.vx *= 0.82; n.vy *= 0.82;
    });
  }
  netState.nodes = nodes; netState.edges = links;
  fit();
}

function fit() {
  const { nodes } = netState;
  if (!nodes.length) return;
  const cv = $("#net-canvas");
  const xs = nodes.map(n => n.x), ys = nodes.map(n => n.y);
  const minX = Math.min(...xs), maxX = Math.max(...xs);
  const minY = Math.min(...ys), maxY = Math.max(...ys);
  const w = cv.clientWidth, h = cv.clientHeight;
  const s = Math.min(w / (maxX - minX + 120), h / (maxY - minY + 120), 2.2);
  netState.scale = s;
  netState.tx = w / 2 - ((minX + maxX) / 2) * s;
  netState.ty = h / 2 - ((minY + maxY) / 2) * s;
}

function draw() {
  const cv = $("#net-canvas");
  const dpr = window.devicePixelRatio || 1;
  cv.width = cv.clientWidth * dpr; cv.height = cv.clientHeight * dpr;
  const g = cv.getContext("2d");
  g.setTransform(dpr, 0, 0, dpr, 0, 0);
  g.clearRect(0, 0, cv.clientWidth, cv.clientHeight);
  const { nodes, edges, tx, ty, scale } = netState;
  const P = (n) => [n.x * scale + tx, n.y * scale + ty];

  edges.forEach(l => {
    const [x1, y1] = P(l.s), [x2, y2] = P(l.t);
    g.beginPath(); g.moveTo(x1, y1); g.lineTo(x2, y2);
    if (l.type === "MONEY") { g.strokeStyle = "#2563eb"; g.setLineDash([]); g.lineWidth = 1.4; }
    else if (l.type === "DEVICE") { g.strokeStyle = "#ea580c"; g.setLineDash([5, 4]); g.lineWidth = 1.6; }
    else { g.strokeStyle = "#7c3aed"; g.setLineDash([2, 4]); g.lineWidth = 1.4; }
    g.globalAlpha = 0.75; g.stroke(); g.globalAlpha = 1; g.setLineDash([]);
  });

  nodes.forEach(n => {
    const [x, y] = P(n);
    g.beginPath(); g.arc(x, y, n.r, 0, Math.PI * 2);
    g.fillStyle = n.via === "SEED" ? "#0f172a" : (BAND_COLOR[n.band] || "#94a3b8");
    g.fill();
    if (n.via === "INFRASTRUCTURE") {
      g.lineWidth = 2; g.strokeStyle = "#ea580c"; g.stroke();
    } else if (n.via === "SEED") {
      g.lineWidth = 2.5; g.strokeStyle = "#2563eb"; g.stroke();
    }
    if (n.r > 8 || n.via === "SEED") {
      g.fillStyle = "#64748b"; g.font = "10px 'JetBrains Mono', ui-monospace, monospace";
      g.textAlign = "center";
      g.fillText(n.id, x, y - n.r - 4);
    }
  });
}

(function panzoom() {
  const cv = $("#net-canvas");
  let drag = null;
  cv.addEventListener("mousedown", e => drag = { x: e.offsetX, y: e.offsetY });
  window.addEventListener("mouseup", () => drag = null);
  cv.addEventListener("mousemove", e => {
    if (!drag) return;
    netState.tx += e.offsetX - drag.x; netState.ty += e.offsetY - drag.y;
    drag = { x: e.offsetX, y: e.offsetY }; draw();
  });
  cv.addEventListener("wheel", e => {
    e.preventDefault();
    const k = e.deltaY < 0 ? 1.12 : 0.89;
    netState.scale *= k;
    netState.tx = e.offsetX - (e.offsetX - netState.tx) * k;
    netState.ty = e.offsetY - (e.offsetY - netState.ty) * k;
    draw();
  }, { passive: false });
  cv.addEventListener("click", e => {
    const hit = netState.nodes.find(n => {
      const x = n.x * netState.scale + netState.tx, y = n.y * netState.scale + netState.ty;
      return (e.offsetX - x) ** 2 + (e.offsetY - y) ** 2 < (n.r + 4) ** 2;
    });
    if (hit) openCase(hit.id);
  });
  window.addEventListener("resize", () => { if (netState.nodes.length) { fit(); draw(); } });
})();

/* ----------------------------------------------------------------- intel */
async function loadIntel() {
  const box = $("#intel-body");
  box.innerHTML = '<div class="spin">Loading telemetry analysis...</div>';
  try {
    const { data: d, completeness } = await api("/api/intel");
    const accounts = Object.entries(d.accounts)
      .sort((a, b) => b[1].distinct_ips - a[1].distinct_ips);

    const header = completeness.complete ? "" : `<div class="notice">
      Showing the <b>${d.shown}</b> accounts with the most distinct addresses,
      of ${d.total_accounts} with telemetry.</div>`;

    box.innerHTML = header + accounts.map(([id, a]) => `
      <div class="card" style="margin-bottom:14px">
        <h2>${esc(id)}</h2>
        <div class="grid g4">
          <div><div class="stat small">${a.sessions}</div><div class="stat-label">sessions</div></div>
          <div><div class="stat small">${a.distinct_ips}</div><div class="stat-label">addresses</div></div>
          <div><div class="stat small">${a.ip_churn_per_day}</div><div class="stat-label">addresses / day</div></div>
          <div><div class="stat small">${a.distinct_asns}</div><div class="stat-label">networks (ASN)</div></div>
        </div>
        <h3>Observations</h3>
        <ul style="margin:0;padding-left:18px">
          ${a.observations.map(o => `<li>${esc(o)}</li>`).join("")}
        </ul>
        <p class="dim" style="font-size:12px;margin-top:10px">
          ${esc(a.first_seen)} &rarr; ${esc(a.last_seen)} &middot;
          geography ${esc(JSON.stringify(a.countries))}</p>
      </div>`).join("") +
      (d.proxy_pools.length ? `<div class="card">
        <h2>Contiguous address blocks in use</h2>
        <p class="muted" style="font-size:12px;margin-top:0">Sequential addresses
        inside one prefix indicate pool rotation. A user moving between networks
        does not produce consecutive addresses.</p>
        <table><thead><tr><th>Prefix</th><th>Addresses</th><th>Range</th>
          <th>Density</th><th>Operator</th><th>Country</th></tr></thead><tbody>
        ${d.proxy_pools.map(p => `<tr>
          <td class="mono">${esc(p.prefix)}</td>
          <td class="mono">${p.addresses_used}</td>
          <td class="mono dim">.${esc(p.octet_range)}</td>
          <td class="mono">${p.density}</td>
          <td>${esc(p.asn || "-")} ${esc((p.isp || "").slice(0, 28))}</td>
          <td>${esc(p.country || "-")}</td></tr>`).join("")}
        </tbody></table></div>` : "") +
      `<div class="notice">These are observations computed from recorded
        telemetry, not findings about any person. Intelligence-list membership is
        a Tier-2 signal requiring corroboration.</div>`;
  } catch (e) {
    box.innerHTML = `<div class="empty">No session telemetry in this database.<br>
      <span class="mono">python -m fig.cli --db data/intel.db load-intel "&lt;dir&gt;"</span>
      then serve that database.</div>`;
  }
}

/* ------------------------------------------------------------ evaluation */
async function loadEvaluation() {
  const box = $("#eval-body");
  box.innerHTML = '<div class="spin">Loading evaluation...</div>';
  try {
    const { data: d } = await api("/api/evaluate");
    const ks = Object.keys(d.precision_at_k);
    box.innerHTML = `
      <div class="grid g4">
        <div class="card"><div class="stat">${d.pr_auc.toFixed(3)}</div>
          <div class="stat-label">PR-AUC</div></div>
        <div class="card"><div class="stat">${(d.prevalence * 100).toFixed(2)}%</div>
          <div class="stat-label">prevalence</div></div>
        <div class="card"><div class="stat">${d.positive_accounts}</div>
          <div class="stat-label">network members</div></div>
        <div class="card"><div class="stat">${d.scored_accounts}</div>
          <div class="stat-label">scored accounts</div></div>
      </div>

      <div class="card" style="margin-top:14px">
        <h2>Ranked queue quality</h2>
        <table><thead><tr><th>k</th><th>precision</th><th>random</th>
          <th>lift</th><th>account recall</th><th>network recall</th></tr></thead><tbody>
        ${ks.map(k => {
          const p = d.precision_at_k[k], r = d.random_baseline[k] || 0;
          return `<tr><td class="mono">${k}</td>
            <td class="mono">${p.toFixed(3)}</td>
            <td class="mono dim">${r.toFixed(3)}</td>
            <td class="mono" style="color:var(--ok)">${r ? (p / r).toFixed(1) : "-"}x</td>
            <td class="mono">${d.recall_at_k[k].toFixed(3)}</td>
            <td class="mono" style="color:var(--accent)">
              ${d.network_recall_at_k[k].toFixed(3)}</td></tr>`;
        }).join("")}
        </tbody></table>
        <div class="notice">Network recall is the metric the architecture is built
          for: catching one member of a network is sufficient, because cross-modal
          traversal recovers the rest.</div>
      </div>

      <div class="grid g2" style="margin-top:14px">
        <div class="card">
          <h2>Recall by role</h2>
          ${Object.entries(d.role_recall_at_k[ks[ks.length - 1]]).map(([r, v]) =>
            `<div class="compo"><span>${esc(r)}</span>
             <span class="bar"><span style="width:${v * 100}%"></span></span>
             <span class="right mono">${v.toFixed(3)}</span></div>`).join("")}
          <p class="dim" style="font-size:12px">Layering accounts are individually
            unremarkable and are not found by per-account scoring. They are
            recovered by traversal from a detected member.</p>
        </div>
        <div class="card">
          <h2>Recall by adversarial sophistication</h2>
          ${Object.entries(d.recall_by_sophistication).map(([r, v]) =>
            `<div class="compo"><span class="mono">${esc(r)}</span>
             <span class="bar"><span style="width:${v * 100}%"></span></span>
             <span class="right mono">${v.toFixed(3)}</span></div>`).join("")}
        </div>
      </div>

      <div class="grid g2" style="margin-top:14px">
        <div class="card"><h2>Precision by band</h2>
          <table><tbody>${Object.entries(d.band_precision).map(([b, s]) =>
            `<tr><td>${band(b)}</td><td class="mono">${s.true_positives}/${s.accounts}</td>
             <td class="mono right">${s.precision.toFixed(3)}</td></tr>`).join("")}
          </tbody></table></div>
        <div class="card"><h2>False positives by benign segment</h2>
          <table><tbody>${Object.entries(d.false_positive_composition).map(([s, n]) =>
            `<tr><td>${esc(s)}</td><td class="mono right">${n}</td></tr>`).join("")}
          </tbody></table>
          <p class="dim" style="font-size:12px">Diagnostic, not a score. If most
            false positives share a segment, the fix is a suppression rule.</p></div>
      </div>`;
  } catch (e) {
    box.innerHTML = `<div class="empty">Evaluation needs ground truth and scores.<br>
      Run <span class="mono">generate</span>, <span class="mono">ingest</span>,
      <span class="mono">analyse</span>.</div>`;
  }
}

/* ------------------------------------------------------------------ gate */

/* The demonstration roster, when the backend is running in demo mode.
   Clicking one fills the fields rather than signing in outright: the person
   demonstrating gets to point at the credential going into the box, which is
   the part worth showing on a page whose whole subject is who may act. */
function renderDemoAccounts(accounts) {
  const box = $("#gate-demo");
  if (!box) return;
  if (!accounts.length) { box.hidden = true; return; }
  box.hidden = false;
  box.innerHTML =
    '<span class="eyebrow">Demonstration mode &middot; FIG_DEMO_MODE is set</span>'
    + accounts.map((a, i) =>
        `<button type="button" data-demo="${i}" title="${esc(a.can)}">
           <span class="r">${esc(a.role.toLowerCase())}</span>
           <span class="u">${esc(a.username)}</span>
           <span class="p">${esc(a.password)}</span>
           <span class="c">${esc(a.can)}</span>
         </button>`).join("")
    + '<p class="why">These accounts exist only because the platform is running '
    + 'in demonstration mode, and the platform created them itself. Real accounts '
    + 'are never listed here, and no real password can be — they are stored '
    + 'as hashes the server cannot reverse.</p>';
  box.querySelectorAll("button[data-demo]").forEach(b => {
    b.onclick = () => {
      const a = accounts[Number(b.dataset.demo)];
      $("#gate-user").value = a.username;
      $("#gate-pass").value = a.password;
      $("#gate-err").textContent = "";
    };
  });
}

function openGate(message) {
  const gate = $("#gate");
  if (!gate) return;
  gate.hidden = false;
  $("#gate-err").textContent = message || "";
  const user = $("#gate-user");
  if (user) user.focus();
  /* Re-read on every open, not only at boot. The gate also opens when a
     session expires mid-investigation, and the roster has to be there then
     too -- otherwise it appears on a cold start and mysteriously does not
     after a timeout. */
  fetch("/api/investigator/status", { cache: "no-store" })
    .then(r => r.json())
    .then(b => renderDemoAccounts(b.demo_accounts || []))
    .catch(() => { /* a convenience must never block signing in */ });
}

function closeGate() {
  const gate = $("#gate");
  if (gate) gate.hidden = true;
}

$("#gate-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const go = $("#gate-go");
  const err = $("#gate-err");
  go.disabled = true;
  err.textContent = "";
  try {
    const r = await fetch("/api/investigator/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: $("#gate-user").value,
        password: $("#gate-pass").value,
      }),
      cache: "no-store",
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body.detail || r.statusText);
    setToken(body.token, body);
    $("#gate-pass").value = "";
    closeGate();
    route();
  } catch (ex) {
    err.textContent = ex.message;
  } finally {
    go.disabled = false;
  }
});

$("#signout").addEventListener("click", async () => {
  const held = token;
  setToken(null, null);
  /* Revoked server-side as well as forgotten here. Dropping the token from the
     browser alone leaves a live session on the server that anyone holding a
     copy could still use. */
  if (held) {
    try {
      await fetch("/api/investigator/logout", {
        method: "POST", headers: { Authorization: "Bearer " + held },
      });
    } catch (_) { /* signing out locally is what matters */ }
  }
  openGate("Signed out.");
});

/* Boot. With no token the gate opens immediately and nothing is fetched; with
   one, the first request settles whether it is still good. */
async function boot() {
  if (!token) {
    let note = "";
    try {
      const r = await fetch("/api/investigator/status", { cache: "no-store" });
      const body = await r.json();
      if (body.bootstrap_needed) {
        note = "No workbench accounts exist yet. Create one with: "
             + "python -m fig.cli investigator add --username <name>";
      }
    } catch (_) { /* the status probe is a courtesy, not a requirement */ }
    openGate(note);
    return;
  }
  try {
    const who = await api("/api/investigator/me");
    setToken(token, who);
    route();
  } catch (ex) {
    if (!(ex instanceof Unauthenticated)) openGate(ex.message);
  }
}

boot();
