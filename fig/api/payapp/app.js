/* FigPay client.
 *
 * Three things here are load-bearing for the platform rather than for the app.
 *
 * 1. The device fingerprint. It is built from what the browser will tell us and
 *    hashed locally, then cached, so the same handset reports the same value
 *    across sessions. It is a *claim*, not a proof: everything in it is under
 *    the user's control, which is why the server computes the fingerprint's
 *    rarity itself and never trusts a rarity sent from here.
 *
 * 2. The address is not sent. The server reads it from the socket. An origin
 *    signal a client can set is not an origin signal, and the one exception --
 *    the network simulation in settings -- is an explicit demonstration header
 *    that the server honours only in demo mode and stamps as SIMULATED.
 *
 * 3. The session id returned at sign-in is the credential for every later call.
 *    That is the same identifier the platform uses to join the device and the
 *    address to the payment, so the join is a fact about the request rather
 *    than an inference made afterwards.
 *
 * Written without a framework and without a build step: it has to run on
 * whatever handset is in the room, served over plain HTTP on a local network,
 * where neither SubtleCrypto nor service workers are available.
 */
"use strict";

const API = "/api/live";
const LS = {
  fingerprint: "figpay.fp",
  session: "figpay.session",
  origin: "figpay.origin",
  handset: "figpay.handset",
};

/* ------------------------------------------------------- handset personas
 *
 * One browser is one handset. Without a way to present as another, a
 * demonstration cannot show a second device on an account, or six accounts
 * sharing three handsets -- which is the whole of the cross-modal argument.
 *
 * This is not a fake: the fingerprint and these attributes are exactly what a
 * client controls in the real product, which is why the server computes a
 * fingerprint's *rarity* against the observed population instead of trusting
 * the client's word for it, and why the attributes are recorded as reported
 * rather than as established. An attacker choosing what their handset claims
 * to be is the ordinary case, not the exceptional one.
 *
 * The definitions are copied from `scripts/demo_scenarios.py` deliberately, so
 * a scenario performed by hand in the browser and the same scenario run from
 * the terminal produce the same device id and the same signals. If they drift,
 * the demonstration and the automation stop being the same test.
 *
 * Offered only when the server reports demo mode.
 */
const HANDSETS = {
  asha_phone: {
    fingerprint: "fp-asha-pixel7a-en_IN-1080x2400-Asia/Kolkata",
    os: "Android 14", model_class: "handset",
    attributes: {
      user_agent: "Mozilla/5.0 (Linux; Android 14; Pixel 7a) AppleWebKit/537.36 "
                + "(KHTML, like Gecko) Chrome/146.0.0.0 Mobile Safari/537.36",
      platform: "Linux armv8l", screen: "1080x2400x24", viewport: "412x845",
      pixel_ratio: 2.625, timezone: "Asia/Kolkata", tz_offset_min: -330,
      language: "en-IN", languages: "en-IN,en,hi", cpu_cores: 8,
      device_memory_gb: 8, touch_points: 5, gpu_vendor: "Qualcomm",
      gpu_renderer: "Adreno (TM) 644", canvas_hash: "3f1c9a7e21b48d05",
      webgl_hash: "b72d40e6ac915f38", emulator_hints: [],
    },
  },
  vikram_phone: {
    fingerprint: "fp-vikram-oneplus11-en_IN-1440x3216-Asia/Kolkata",
    os: "Android 13", model_class: "handset",
    attributes: {
      user_agent: "Mozilla/5.0 (Linux; Android 13; CPH2447) AppleWebKit/537.36 "
                + "(KHTML, like Gecko) Chrome/145.0.0.0 Mobile Safari/537.36",
      platform: "Linux aarch64", screen: "1440x3216x24", viewport: "480x1072",
      pixel_ratio: 3.0, timezone: "Asia/Kolkata", tz_offset_min: -330,
      language: "en-IN", languages: "en-IN,en", cpu_cores: 8,
      device_memory_gb: 12, touch_points: 10, gpu_vendor: "Qualcomm",
      gpu_renderer: "Adreno (TM) 740", canvas_hash: "8ad4f0271e6b3c99",
      webgl_hash: "1e5c7b9308af6d24", emulator_hints: [],
    },
  },
  attacker_rig: {
    fingerprint: "fp-attacker-emulator-x86_64-en_US-1920x1080-UTC",
    os: "Android 11", model_class: "handset",
    attributes: {
      user_agent: "Mozilla/5.0 (Linux; Android 11; sdk_gphone_x86_64) "
                + "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 "
                + "Mobile Safari/537.36",
      platform: "Linux x86_64", screen: "1920x1080x24", viewport: "1920x947",
      pixel_ratio: 1.0, timezone: "UTC", tz_offset_min: 0,
      language: "en-US", languages: "en-US,en", cpu_cores: 2,
      device_memory_gb: 2, touch_points: 0, gpu_vendor: "Google Inc.",
      gpu_renderer: "SwiftShader", canvas_hash: "0000c0ffee001337",
      webgl_hash: "dead00beef001337",
      emulator_hints: [
        "Android on an x86 CPU",
        "only 2 CPU core(s)",
        "mobile user-agent with no touch support",
        "handset reporting a UTC clock",
      ],
    },
  },
};

/* Mid-range on purpose: weak automation tells and nothing else wrong. The
 * attacker rig lands at CRITICAL and is declined; a clean phone lands in the
 * clear. Neither leaves a payment in the HOLD band, so neither can show the
 * review queue -- the one place a human overturns the machine. */
HANDSETS.second_handset = {
  fingerprint: "fp-second-handset-en_IN-1080x2340-Asia/Kolkata",
  os: "Android 13", model_class: "handset",
  attributes: {
    user_agent: "Mozilla/5.0 (Linux; Android 13; SM-A135F) AppleWebKit/537.36 "
              + "(KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36",
    platform: "Linux x86_64", screen: "1080x2340x24", viewport: "412x870",
    pixel_ratio: 2.6, timezone: "Asia/Kolkata", tz_offset_min: -330,
    language: "en-IN", languages: "en-IN,en", cpu_cores: 2,
    device_memory_gb: 3, touch_points: 0, gpu_vendor: "ARM",
    gpu_renderer: "Mali-G68", canvas_hash: "9c31ab04e7f2d658",
    webgl_hash: "42e8f13b0c96a7d5",
    emulator_hints: [
      "Android on an x86 CPU",
      "only 2 CPU core(s)",
      "mobile user-agent with no touch support",
    ],
  },
};

/* The ring handsets share a model and differ only in their fingerprint, which
 * is the point: three cheap identical phones, six accounts between them. */
for (const tag of ["a", "b", "c"]) {
  HANDSETS["ring_" + tag] = {
    fingerprint: "fp-ring-redmi9a-en_IN-720x1600-Asia/Kolkata-"
               + tag.toUpperCase(),
    os: "Android 10", model_class: "handset",
    attributes: {
      user_agent: "Mozilla/5.0 (Linux; Android 10; M2006C3LG) "
                + "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 "
                + "Mobile Safari/537.36",
      platform: "Linux armv8l", screen: "720x1600x24", viewport: "360x780",
      pixel_ratio: 2.0, timezone: "Asia/Kolkata", tz_offset_min: -330,
      language: "en-IN", languages: "en-IN,en,hi", cpu_cores: 4,
      device_memory_gb: 2, touch_points: 5, gpu_vendor: "ARM",
      gpu_renderer: "Mali-G52 MC2",
      canvas_hash: "5b2e81c40df97a63", webgl_hash: "7c3a10ef95b2d846",
      emulator_hints: [],
    },
  };
}

function chosenHandset() {
  try {
    const tag = localStorage.getItem(LS.handset);
    return tag && HANDSETS[tag] ? { tag: tag, spec: HANDSETS[tag] } : null;
  } catch (_) {
    return null;
  }
}

const state = {
  demoMode: false,      // whether the server offers the simulation controls
  session: null,        // { session_id, account_id, display_name, device_id }
  me: null,             // /me payload
  pending: null,        // payment being confirmed
  payees: { recent: [], directory: [] },
  channels: [],         // the rails, with each one's rules
};

function railFor(code) {
  return state.channels.find((c) => c.code === code) || null;
}

function rupeesPlain(paise) {
  return "₹" + (paise / 100).toLocaleString("en-IN");
}

/** Render the rail picker and keep the form honest about each rail's rules.
 *
 *  The bank rails address a payee by account number and IFSC, so those fields
 *  appear only for them. The limits are shown rather than merely enforced --
 *  a payment refused for a reason the form never mentioned is a bad
 *  experience, and the refusal would look like a fraud stop when it is not. */
async function loadChannels() {
  if (state.channels.length) return;
  try {
    const r = await call("/channels");
    state.channels = r.channels || [];
    state.demoMode = Boolean(r.demo_mode);
    applyDemoVisibility();
  } catch (_) {
    state.channels = [];
  }
  const sel = document.getElementById("pay-channel");
  if (!sel) return;
  sel.innerHTML = "";
  state.channels.forEach((c) => {
    const o = document.createElement("option");
    o.value = c.code;
    o.textContent = c.label;
    sel.appendChild(o);
  });
  sel.addEventListener("change", syncRail);
  syncRail();
}

function syncRail() {
  const sel = document.getElementById("pay-channel");
  const note = document.getElementById("rail-note");
  const bank = document.getElementById("bank-fields");
  if (!sel || !note || !bank) return;
  // A limit error names the rail that was selected when it was raised. Changing
  // the rail makes it false -- the NEFT form must not keep showing a UPI cap --
  // so clear it whenever the selection changes.
  showError("pay-err", "");
  const rail = railFor(sel.value);
  if (!rail) { note.textContent = ""; bank.hidden = true; return; }

  const bits = [rail.blurb];
  if (rail.min_paise > 100) bits.push("Minimum " + rupeesPlain(rail.min_paise) + ".");
  bits.push("Settles " + rail.settlement + ".");
  note.textContent = bits.join(" ");

  const needsBank = rail.requires === "bank_account";
  bank.hidden = !needsBank;
  bank.querySelectorAll("input").forEach((i) => { i.required = needsBank; });
}

/* ------------------------------------------------------------ fingerprint */

/** FNV-1a over 32 bits, run twice with different offsets to make 64.
 *
 *  Not SubtleCrypto: `crypto.subtle` is only exposed in a secure context, and
 *  this app is served over plain HTTP on a local network by design. A
 *  cryptographic hash is not needed anyway -- the value is an identifier, not
 *  a commitment, and the server hashes it again before storing it. */
function hash64(str) {
  let h1 = 0x811c9dc5, h2 = 0x01000193;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    h1 ^= c; h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 ^= c; h2 = Math.imul(h2, 0x85ebca6b) >>> 0;
  }
  return (h1 >>> 0).toString(16).padStart(8, "0")
       + (h2 >>> 0).toString(16).padStart(8, "0");
}

function canvasSignature() {
  try {
    const c = document.createElement("canvas");
    c.width = 200; c.height = 40;
    const g = c.getContext("2d");
    if (!g) return "nocanvas";
    g.textBaseline = "top";
    g.font = "14px 'Arial'";
    g.fillStyle = "#f60";
    g.fillRect(0, 0, 100, 20);
    g.fillStyle = "#069";
    g.fillText("FigPay⚖️", 2, 2);
    return hash64(c.toDataURL());
  } catch (_) {
    return "nocanvas";
  }
}

function glSignature() {
  try {
    const c = document.createElement("canvas");
    const gl = c.getContext("webgl") || c.getContext("experimental-webgl");
    if (!gl) return "nogl";
    const dbg = gl.getExtension("WEBGL_debug_renderer_info");
    const vendor = dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : "";
    const renderer = dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : "";
    return hash64(String(vendor) + "|" + String(renderer));
  } catch (_) {
    return "nogl";
  }
}

/** A stable per-handset identifier, cached so it survives a reload.
 *
 *  Caching matters: several of the inputs (screen metrics on an orientation
 *  change, available fonts) are not perfectly stable, and a fingerprint that
 *  drifts would make every session look like a new device -- which is exactly
 *  the signal the platform treats as significant. */
function fingerprint() {
  const cached = localStorage.getItem(LS.fingerprint);
  if (cached) return cached;
  const parts = [
    navigator.userAgent,
    navigator.language,
    (navigator.languages || []).join(","),
    navigator.platform || "",
    navigator.hardwareConcurrency || "?",
    navigator.deviceMemory || "?",
    navigator.maxTouchPoints || 0,
    screen.width + "x" + screen.height + "x" + screen.colorDepth,
    Intl.DateTimeFormat().resolvedOptions().timeZone || "?",
    new Date().getTimezoneOffset(),
    canvasSignature(),
    glSignature(),
  ];
  const fp = "fp-" + hash64(parts.join("~"));
  localStorage.setItem(LS.fingerprint, fp);
  return fp;
}

/** Rough emulator / automation tells.
 *
 *  None of these is proof of anything. A desktop browser on a big screen is
 *  the ordinary case for someone testing this on a laptop, and a low core
 *  count is a cheap phone. They are reported as a count of weak indicators so
 *  the platform can weigh them as such, not as a verdict about the handset. */
function emulatorHints() {
  const ua = navigator.userAgent;
  const hints = [];
  if (/x86_64|x86|Win64|Linux x86/.test(ua) && /Android/.test(ua)) {
    hints.push("Android on an x86 CPU");
  }
  if (navigator.hardwareConcurrency && navigator.hardwareConcurrency <= 2) {
    hints.push("only " + navigator.hardwareConcurrency + " CPU core(s)");
  }
  if (navigator.webdriver) hints.push("browser is under automation control");
  if (navigator.maxTouchPoints === 0 && /Android|iPhone/.test(ua)) {
    hints.push("mobile user-agent with no touch support");
  }
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
  if (/Android|iPhone/.test(ua) && tz === "UTC") {
    hints.push("handset reporting a UTC clock");
  }
  return hints;
}

/** Everything the handset will tell us, sent as observed.
 *
 *  The fingerprint hash is what links accounts; these attributes are what a
 *  person reads in a case file. Sending only the hash -- which is what this
 *  did at first -- means an investigator looking at a held payment sees
 *  sixteen hex characters and learns nothing about the device at all. */
function devicePayload() {
  // A chosen handset replaces what this browser would report about itself.
  // Returned wholesale rather than merged, so the payload is exactly the one
  // the terminal scenarios send and the two paths cannot drift apart.
  const picked = chosenHandset();
  if (picked) {
    return {
      fingerprint: picked.spec.fingerprint,
      os: picked.spec.os,
      model_class: picked.spec.model_class,
      app_version: "1.0.0",
      attributes: picked.spec.attributes,
    };
  }
  const ua = navigator.userAgent;
  let os = "unknown";
  const m = ua.match(/Android \d+(\.\d+)?|iPhone OS \d+_\d+|Windows NT [\d.]+|Mac OS X [\d_]+|CrOS|Linux/);
  if (m) os = m[0].replace(/_/g, ".").replace("iPhone OS", "iOS");
  const mobile = /Mobile|Android|iPhone|iPad/.test(ua);

  let gpuVendor = "", gpuRenderer = "";
  try {
    const c = document.createElement("canvas");
    const gl = c.getContext("webgl") || c.getContext("experimental-webgl");
    const dbg = gl && gl.getExtension("WEBGL_debug_renderer_info");
    if (dbg) {
      gpuVendor = String(gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) || "");
      gpuRenderer = String(gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) || "");
    }
  } catch (_) { /* blocked or unsupported; absent, not zero */ }

  const hints = emulatorHints();
  return {
    fingerprint: fingerprint(),
    os: os,
    model_class: mobile ? "handset" : "desktop",
    app_version: "1.0.0",
    attributes: {
      user_agent: ua,
      platform: navigator.platform || "",
      screen: screen.width + "x" + screen.height + "x" + screen.colorDepth,
      viewport: window.innerWidth + "x" + window.innerHeight,
      pixel_ratio: window.devicePixelRatio || 1,
      timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "",
      tz_offset_min: new Date().getTimezoneOffset(),
      language: navigator.language || "",
      languages: (navigator.languages || []).join(","),
      cpu_cores: navigator.hardwareConcurrency || null,
      device_memory_gb: navigator.deviceMemory || null,
      touch_points: navigator.maxTouchPoints || 0,
      gpu_vendor: gpuVendor,
      gpu_renderer: gpuRenderer,
      canvas_hash: canvasSignature(),
      webgl_hash: glSignature(),
      emulator_hints: hints,
    },
  };
}

/* -------------------------------------------------------------- transport */
function simulatedOrigin() {
  return localStorage.getItem(LS.origin) || "";
}

async function call(path, body, method) {
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const origin = simulatedOrigin();
  if (origin) headers["X-Demo-Origin-IP"] = origin;

  /* The wallet session travels in a header, never in the query string.
     A token in a URL is copied into the server's access log, the browser's
     history and the Referer header sent to wherever the user goes next --
     three places nobody treats as credential storage. Attaching it here
     means no call site can forget, and none can accidentally put it back
     into a URL. */
  if (state.session && state.session.session_id) {
    headers["X-FIG-Session"] = state.session.session_id;
  }

  const res = await fetch(API + path, {
    method: method || (body !== undefined ? "POST" : "GET"),
    headers: headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    cache: "no-store",
  });
  const text = await res.text();
  let payload = null;
  try { payload = text ? JSON.parse(text) : null; } catch (_) { payload = null; }
  if (!res.ok) {
    const detail = (payload && payload.detail) || res.statusText || "request failed";
    const err = new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
    err.status = res.status;
    throw err;
  }
  return payload;
}

/* ------------------------------------------------------------------- view */
function show(name) {
  document.querySelectorAll(".screen").forEach((s) => s.classList.remove("active"));
  const el = document.getElementById("s-" + name);
  if (el) el.classList.add("active");
  window.scrollTo(0, 0);
}

let toastTimer = null;
function toast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 3200);
}

function showError(id, msg) {
  const el = document.getElementById(id);
  if (!msg) { el.hidden = true; return; }
  el.textContent = msg;
  el.hidden = false;
}

function rupees(paise) {
  return "₹" + (paise / 100).toLocaleString("en-IN", {
    minimumFractionDigits: 2, maximumFractionDigits: 2,
  });
}

function shortTime(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (isNaN(d)) return iso;
  return d.toLocaleString("en-IN", {
    day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit",
  });
}

/* ------------------------------------------------------------- rendering */
function renderHome() {
  const me = state.me;
  if (!me) return;
  document.getElementById("home-name").textContent = me.display_name || "—";
  document.getElementById("home-vpa").textContent = me.vpa || "";
  document.getElementById("home-balance").textContent = rupees(me.balance_paise);
  document.getElementById("home-account").textContent = me.account_id;

  const ul = document.getElementById("home-txns");
  ul.innerHTML = "";
  if (!me.recent.length) {
    const li = document.createElement("li");
    li.className = "empty";
    li.textContent = "Nothing yet. Your payments will appear here.";
    ul.appendChild(li);
    return;
  }
  me.recent.forEach((t) => {
    const li = document.createElement("li");
    const out = t.direction === "OUT";

    const topup = t.kind === "TOPUP";
    const av = document.createElement("span");
    av.className = "av" + (topup ? " topup" : "");
    av.textContent = topup ? "+" : (out ? "↑" : "↓");

    const mid = document.createElement("span");
    const who = document.createElement("span");
    who.className = "who";
    who.textContent = t.counterparty;
    const when = document.createElement("span");
    when.className = "when";
    when.textContent = shortTime(t.at) + (t.note ? " · " + t.note : "");
    mid.appendChild(who);
    mid.appendChild(document.createElement("br"));
    mid.appendChild(when);

    const amt = document.createElement("span");
    amt.className = "amt " + (out ? "out" : "in");
    amt.textContent = (out ? "−" : "+") + rupees(t.amount_paise);
    // Only a held payment is surfaced to the customer, and only as "held for
    // review". The app never tells anyone they are suspected of anything.
    if (t.action === "HOLD" || t.action === "REVIEW") {
      const f = document.createElement("span");
      f.className = "flag";
      f.textContent = t.action === "HOLD" ? "held for review" : "under review";
      amt.appendChild(f);
    }

    li.appendChild(av);
    li.appendChild(mid);
    li.appendChild(amt);
    ul.appendChild(li);
  });
}

function renderPayees() {
  const box = document.getElementById("payee-picks");
  box.innerHTML = "";
  const picks = state.payees.recent.slice(0, 5)
    .concat(state.payees.directory.slice(0, 5));
  picks.forEach((p) => {
    const b = document.createElement("button");
    b.type = "button";
    b.className = p.known ? "known" : "";
    b.textContent = p.vpa || p.account_id;
    b.addEventListener("click", () => {
      document.getElementById("pay-payee").value = p.vpa || p.account_id;
    });
    box.appendChild(b);
  });
}

function renderSettings() {
  const me = state.me;
  document.getElementById("set-device").textContent =
    (state.session && state.session.device_id) || "—";
  // The fingerprint actually being sent, which is the simulated one when a
  // handset is chosen. Showing the browser's own while sending another would
  // make the settings screen lie about what the platform is being told.
  const picked = chosenHandset();
  document.getElementById("set-fp").textContent =
    picked ? picked.spec.fingerprint + "  (simulated)" : fingerprint();
  document.getElementById("set-account").textContent =
    me ? me.account_id + " (" + (me.display_name || "") + ")" : "—";

  const ul = document.getElementById("set-accounts");
  ul.innerHTML = "";
  ((me && me.accounts) || []).forEach((a) => {
    const li = document.createElement("li");
    const id = document.createElement("span");
    id.textContent = a.account_id + " · " + rupees(a.balance_paise);
    const badge = document.createElement("span");
    badge.className = "badge" + (a.method === "ADDED" ? " added" : "");
    badge.textContent = a.method === "ADDED" ? "added" : "opened here";
    li.appendChild(id);
    li.appendChild(badge);
    ul.appendChild(li);
  });
  document.getElementById("dev-origin").value = simulatedOrigin();
  const sel = document.getElementById("dev-handset");
  if (sel) sel.value = (picked && picked.tag) || "";
  const now = document.getElementById("dev-handset-now");
  if (now) {
    now.textContent = picked
      ? "Presenting as " + picked.tag + ". Sign out and back in for the "
        + "platform to see it as a different handset."
      : "Presenting as this browser.";
  }
  applyDemoVisibility();
}

/** Simulation controls exist only where the server says they should.
 *
 *  A control that appeared in a real deployment would be a defect; one that
 *  silently did nothing in a demonstration would waste the examiner's time.
 *  The server's answer decides, and it is asked at start-up. */
function applyDemoVisibility() {
  document.querySelectorAll(".dev-only").forEach((el) => {
    el.hidden = !state.demoMode;
  });
  const block = document.getElementById("dev-handset-block");
  if (block) block.hidden = !state.demoMode;
}

/** The access-policy refusal behind a decision, in the customer's terms.
 *
 *  Keyed on the leading reason, which the server puts first for every policy
 *  refusal (`policy:<CODE>`). Returns null for every other decision. */
const POLICY_COPY = {
  ANONYMISER_BLOCKED: {
    head: "VPN or proxy detected",
    next: "turn off your VPN, proxy or Tor, reconnect on your normal mobile data or Wi-Fi, and pay again.",
  },
  GEO_BLOCKED: {
    head: "Payments only work in India",
    next: "this payment can be made once you are connected from within India.",
  },
  GEO_UNKNOWN: {
    head: "Checking your location",
    next: "nothing. A reviewer will release it shortly; the money stays reserved in your account until then.",
  },
};

function policyRefusal(d) {
  const first = (d.reasons || [])[0];
  if (!first || typeof first.source !== "string") return null;
  if (!first.source.startsWith("policy:")) return null;
  return POLICY_COPY[first.source.slice(7)] || null;
}

function renderReceipt(result) {
  const d = result.decision || {};
  const t = result.transaction;
  const outcome = d.outcome || "AUTHORISED";
  const stopped = outcome !== "AUTHORISED";
  const box = document.getElementById("receipt-body");
  box.innerHTML = "";

  const MARK = { AUTHORISED: "✓", HELD: "⏸", DECLINED: "✕" };
  const HEAD = {
    AUTHORISED: "Payment sent",
    HELD: "Payment paused",
    DECLINED: "Payment stopped",
  };

  const tick = document.createElement("div");
  tick.className = "tick out-" + outcome;
  tick.textContent = MARK[outcome] || "?";
  box.appendChild(tick);

  // A refusal by the access policy has a specific cause the customer can fix,
  // so it gets a specific headline and a next step rather than the generic
  // "a security check stopped this".
  const policy = policyRefusal(d);

  const h = document.createElement("h2");
  h.textContent = policy ? policy.head : (HEAD[outcome] || "Payment");
  box.appendChild(h);

  const amt = document.createElement("div");
  amt.className = "amt";
  amt.textContent = rupees(t.amount_paise);
  box.appendChild(amt);

  // What actually happened to the money, in the customer's words. This is the
  // first thing a person needs and it never accuses them of anything.
  const msg = document.createElement("p");
  msg.className = "outcome-msg out-" + outcome;
  msg.textContent = d.message || "";
  box.appendChild(msg);

  if (policy) {
    const next = document.createElement("p");
    next.className = "policy-next";
    const strong = document.createElement("strong");
    strong.textContent = "What you can do: ";
    next.appendChild(strong);
    next.appendChild(document.createTextNode(policy.next));
    box.appendChild(next);
  }

  const meta = document.createElement("div");
  meta.className = "meta";
  meta.textContent = t.dst_account_id + " · " + t.channel + " · "
                   + t.transaction_id;
  box.appendChild(meta);

  /* --- why, when the platform stopped it ------------------------------- */
  const card = document.createElement("section");
  card.className = "assess";

  const head = document.createElement("header");
  const act = document.createElement("span");
  act.className = "act out-" + outcome;
  act.textContent = outcome;
  const pri = document.createElement("span");
  pri.className = "pri";
  pri.textContent = (d.priority != null ? d.priority + " " + (d.band || "") : "")
                  + (d.latency_ms != null ? "  · " + d.latency_ms + "ms" : "");
  head.appendChild(act);
  head.appendChild(pri);
  card.appendChild(head);

  const reasons = d.reasons || [];
  if (reasons.length) {
    const ul = document.createElement("ul");
    ul.className = "why";
    reasons.forEach((f) => {
      const li = document.createElement("li");
      const txt = document.createElement("span");
      txt.textContent = f.text;
      li.appendChild(txt);
      if (f.component) {
        const c = document.createElement("span");
        c.className = "c";
        c.textContent = String(f.component).replace(/_/g, " ");
        li.appendChild(c);
      }
      ul.appendChild(li);
    });
    card.appendChild(ul);
  } else {
    const p = document.createElement("p");
    p.className = "none";
    const a = result.assessment;
    const ran = a && a.checks ? a.checks.length : 0;
    p.textContent = ran
      ? ran + " checks ran on this payment and none of them found anything unusual."
      : "Nothing about this payment was unusual.";
    card.appendChild(p);
  }

  if (stopped && !policy) {
    const help = document.createElement("p");
    help.className = "none";
    help.textContent = outcome === "HELD"
      ? "The money is reserved and has not reached the payee. Someone is reviewing it."
      : "No money left your account. If this looks wrong, contact support and quote the reference above.";
    card.appendChild(help);
  }

  if (d.degraded) {
    const warn = document.createElement("p");
    warn.className = "none warn";
    warn.textContent = "This was decided while the risk engine was unavailable, "
                     + "under the standing fallback policy.";
    card.appendChild(warn);
  }

  const foot = document.createElement("footer");
  foot.textContent = "Decision under " + (d.policy_version || "the current policy")
                   + ". A stopped payment is a decision about this transaction, "
                   + "not a finding about you.";
  card.appendChild(foot);
  box.appendChild(card);
}

/* ------------------------------------------------------------- sessions */
async function refreshMe() {
  if (!state.session) return;
  state.me = await call("/me");
  renderHome();
}

async function refreshPayees() {
  if (!state.session) return;
  try {
    state.payees = await call("/payees");
    renderPayees();
  } catch (_) {
    state.payees = { recent: [], directory: [] };
  }
}

function adoptSession(s) {
  state.session = {
    session_id: s.session_id,
    account_id: s.account_id,
    display_name: s.display_name,
    device_id: s.device_id,
  };
  localStorage.setItem(LS.session, JSON.stringify(state.session));
}

function signOut() {
  localStorage.removeItem(LS.session);
  state.session = null;
  state.me = null;
  show("splash");
}

async function enterApp() {
  await refreshMe();
  refreshPayees();
  show("home");
}

/* ---------------------------------------------------------------- wiring */
document.addEventListener("click", (e) => {
  const go = e.target.closest("[data-go]");
  if (!go) return;
  const dest = go.getAttribute("data-go");
  if (dest === "settings") renderSettings();
  if (dest === "pay") { showError("pay-err", ""); refreshPayees(); loadChannels(); }
  show(dest);
});

document.getElementById("btn-menu").addEventListener("click", () => {
  renderSettings();
  show("settings");
});

document.getElementById("btn-signout").addEventListener("click", signOut);


/* Quick-amount chips. The input stays editable -- the chips are a shortcut,
   not a menu of permitted values. */
function wireChips(chipsId, inputSelector, additive) {
  const box = document.getElementById(chipsId);
  if (!box) return;
  box.addEventListener("click", (e) => {
    const b = e.target.closest("button[data-amt]");
    if (!b) return;
    const input = document.querySelector(inputSelector);
    const amt = parseFloat(b.getAttribute("data-amt"));
    const current = parseFloat(String(input.value || "0").replace(/[^0-9.]/g, "")) || 0;
    input.value = String(additive ? current + amt : amt);
  });
}
wireChips("opening-chips", "#s-register input[name=opening]", false);
wireChips("topup-chips", "#topup-amount", true);

document.getElementById("form-topup").addEventListener("submit", async (e) => {
  e.preventDefault();
  showError("topup-err", "");
  if (!state.session) return;
  const f = new FormData(e.target);
  const amount = parseFloat(String(f.get("amount")).replace(/[^0-9.]/g, ""));
  if (!isFinite(amount) || amount <= 0) {
    showError("topup-err", "Enter an amount greater than zero.");
    return;
  }
  const btn = e.target.querySelector("button[type=submit]");
  btn.disabled = true;
  try {
    const r = await call("/topup", {
      amount_paise: Math.round(amount * 100),
      source: String(f.get("source") || "BANK"),
    });
    e.target.reset();
    await refreshMe();
    show("home");
    toast(rupees(r.amount_paise) + " added - balance " + rupees(r.balance_paise));
  } catch (err) {
    showError("topup-err", err.message);
  } finally {
    btn.disabled = false;
  }
});

document.getElementById("dev-origin").addEventListener("change", (e) => {
  const v = e.target.value;
  if (v) {
    localStorage.setItem(LS.origin, v);
    toast("Origin simulated as " + v + " — assessments will be marked SIMULATED");
  } else {
    localStorage.removeItem(LS.origin);
    toast("Using the real connection address");
  }
});

document.getElementById("dev-handset").addEventListener("change", (e) => {
  const v = e.target.value;
  if (v && HANDSETS[v]) {
    localStorage.setItem(LS.handset, v);
    toast("Now presenting as " + v + " — sign out and in again to register it");
  } else {
    localStorage.removeItem(LS.handset);
    toast("Back to this browser's own fingerprint");
  }
  renderSettings();
});

document.getElementById("form-register").addEventListener("submit", async (e) => {
  e.preventDefault();
  showError("register-err", "");
  const f = new FormData(e.target);
  const btn = e.target.querySelector("button[type=submit]");
  btn.disabled = true;
  try {
    const opening = parseFloat(String(f.get("opening") || "0").replace(/[^0-9.]/g, ""));
    const r = await call("/register", {
      phone: String(f.get("phone")).trim(),
      display_name: String(f.get("display_name")).trim(),
      pin: String(f.get("pin")).trim(),
      opening_balance_paise: Math.max(0, Math.round((opening || 0) * 100)),
      device: devicePayload(),
    });
    adoptSession(r);
    e.target.reset();
    await enterApp();
    toast("Account " + r.account_id + " opened");
  } catch (err) {
    showError("register-err", err.message);
  } finally {
    btn.disabled = false;
  }
});

document.getElementById("form-login").addEventListener("submit", async (e) => {
  e.preventDefault();
  showError("login-err", "");
  const f = new FormData(e.target);
  const btn = e.target.querySelector("button[type=submit]");
  btn.disabled = true;
  try {
    const r = await call("/login", {
      phone: String(f.get("phone")).trim(),
      pin: String(f.get("pin")).trim(),
      auth_method: String(f.get("auth_method") || "PIN"),
      device: devicePayload(),
    });
    adoptSession(r);
    e.target.reset();
    await enterApp();
    if (r.new_device) {
      toast("This account had not been used from this phone before");
    }
  } catch (err) {
    showError("login-err", err.message);
  } finally {
    btn.disabled = false;
  }
});

document.getElementById("form-link").addEventListener("submit", async (e) => {
  e.preventDefault();
  showError("link-err", "");
  const f = new FormData(e.target);
  const btn = e.target.querySelector("button[type=submit]");
  btn.disabled = true;
  try {
    const r = await call("/link", {
      phone: String(f.get("phone")).trim(),
      otp: String(f.get("otp")).trim(),
      device: devicePayload(),
    });
    adoptSession(r);
    e.target.reset();
    await enterApp();
    toast("Account " + r.account_id + " added to this phone");
  } catch (err) {
    showError("link-err", err.message);
  } finally {
    btn.disabled = false;
  }
});

document.getElementById("form-pay").addEventListener("submit", (e) => {
  e.preventDefault();
  showError("pay-err", "");
  const f = new FormData(e.target);
  const rupeesIn = parseFloat(String(f.get("amount")).replace(/[^0-9.]/g, ""));
  if (!isFinite(rupeesIn) || rupeesIn <= 0) {
    showError("pay-err", "Enter an amount greater than zero.");
    return;
  }
  const channel = String(f.get("channel") || "UPI");
  const rail = railFor(channel);
  if (rail) {
    const paise = Math.round(rupeesIn * 100);
    if (paise < rail.min_paise) {
      showError("pay-err", rail.label + " needs at least "
        + rupeesPlain(rail.min_paise) + ".");
      return;
    }
    if (rail.max_paise && paise > rail.max_paise) {
      showError("pay-err", rail.label + " allows at most "
        + rupeesPlain(rail.max_paise) + " per payment.");
      return;
    }
  }
  state.pending = {
    payee: String(f.get("payee")).trim(),
    amount_paise: Math.round(rupeesIn * 100),
    channel: channel,
    beneficiary_account: String(f.get("beneficiary_account") || "").trim() || null,
    ifsc: (String(f.get("ifsc") || "").trim() || null || "").toUpperCase() || null,
    note: String(f.get("note") || "").trim() || null,
    // Minted once, when the payment is composed -- not when it is submitted.
    // That is the whole point: if the confirm button is double-tapped, or the
    // response is lost and the request retried, the server sees the same
    // reference and returns the original payment instead of moving money
    // again.
    client_ref: "CR-" + Date.now().toString(36) + "-"
      + Math.random().toString(36).slice(2, 10),
  };
  document.getElementById("verify-amount").textContent =
    rupees(state.pending.amount_paise);
  document.getElementById("verify-payee").textContent = state.pending.payee;
  showError("verify-err", "");
  show("verify");
});

document.getElementById("form-verify").addEventListener("submit", async (e) => {
  e.preventDefault();
  showError("verify-err", "");
  if (!state.pending || !state.session) return;
  const btn = e.target.querySelector("button[type=submit]");
  btn.disabled = true;
  try {
    const r = await call("/pay", {
      payee: state.pending.payee,
      amount_paise: state.pending.amount_paise,
      channel: state.pending.channel,
      note: state.pending.note,
      client_ref: state.pending.client_ref,
      beneficiary_account: state.pending.beneficiary_account,
      ifsc: state.pending.ifsc,
    });
    e.target.reset();
    document.getElementById("form-pay").reset();
    renderReceipt(r);
    show("receipt");
    state.pending = null;
    refreshMe();
  } catch (err) {
    showError("verify-err", err.message);
  } finally {
    btn.disabled = false;
  }
});

/* ------------------------------------------------------------------ boot */
(async function boot() {
  fingerprint();                    // compute and cache before anything else
  // Asked before the first screen, because the authentication-factor control
  // lives on the sign-in form -- which is shown before anything has been
  // loaded. Failing quietly is correct: no answer means no simulation.
  await loadChannels();
  const saved = localStorage.getItem(LS.session);
  if (!saved) { show("splash"); return; }
  try {
    state.session = JSON.parse(saved);
    await enterApp();
  } catch (_) {
    // A session that the server no longer recognises is not an error worth
    // showing anyone; it is just a sign-in that has expired.
    localStorage.removeItem(LS.session);
    show("splash");
  }
})();
