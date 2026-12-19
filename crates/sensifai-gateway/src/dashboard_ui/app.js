// Ergon MCP site dashboard. No framework, no external resources.
// All server data is inserted with textContent (via el()), never as HTML: the agent's
// rationale and other fields are untrusted text. No inline style attributes (CSP).
"use strict";

const state = { overview: null, tab: "overview", timer: null, assets: [] };
const TIERS = ["Observe", "Analyse", "Draft", "BoundedWrite", "Operate", "Engineer"];
const WRITE_TIERS = new Set(["BoundedWrite", "Operate", "Engineer"]);
const TIER_LABEL = {
  Observe: "Observe", Analyse: "Analyse", Draft: "Draft",
  BoundedWrite: "Bounded write", Operate: "Operate", Engineer: "Engineer",
};
const TIER_HELP = {
  Observe: "Read tags, alarms and metadata.",
  Analyse: "Run deterministic analytics such as OEE.",
  Draft: "Create drafts and proposals for people to act on. Changes nothing in the plant.",
  BoundedWrite: "Write setpoints within the limits below.",
  Operate: "Start, stop, reset, change modes, acknowledge alarms.",
  Engineer: "PLC logic, firmware and configuration changes. Always needs two approvers.",
};
const MODE_LABEL = { Autonomous: "Runs at once", HumanApproval: "One approver", TwoPersonApproval: "Two approvers" };
const PAGES = {
  overview: "Overview", approvals: "Approvals", permissions: "Permissions",
  activity: "Activity", audit: "Audit log", assets: "Assets",
};

// ---------------------------------------------------------------- helpers
function el(tag, attrs, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return n;
}
const $ = (id) => document.getElementById(id);

// Small stroke icons (lucide-style), built as SVG nodes.
const ICONS = {
  shield: ["M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z"],
  shieldCheck: ["M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z", "M9 12l2 2 4-4"],
  power: ["M12 3v9", "M6.3 6.3a8 8 0 1011.4 0"],
  key: ["M10.8 12.2L20 3", "M16 7l3 3", "M12 15a4 4 0 11-8 0 4 4 0 018 0z"],
  pen: ["M4 20h4L19 9l-4-4L4 16z", "M13 7l4 4"],
  clock: ["M12 7v5l3 2", "M21 12a9 9 0 11-18 0 9 9 0 0118 0z"],
  check: ["M5 12l4 4 10-10"],
  inbox: ["M3 13h5l2 3h4l2-3h5", "M5 5h14l2 8v6H3v-6z"],
  bot: ["M12 4v3", "M5 8h14v11H5z", "M9 13h.01M15 13h.01", "M10 16h4"],
  alert: ["M12 9v4", "M12 17h.01", "M10.3 3.9L2.4 18a2 2 0 001.7 3h15.8a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z"],
  plus: ["M12 5v14M5 12h14"],
  arrow: ["M5 12h14", "M13 6l6 6-6 6"],
  list: ["M8 6h13M8 12h13M8 18h13", "M3 6h.01M3 12h.01M3 18h.01"],
};
function icon(name) {
  const ns = "http://www.w3.org/2000/svg";
  const s = document.createElementNS(ns, "svg");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("aria-hidden", "true");
  for (const d of ICONS[name] || []) {
    const p = document.createElementNS(ns, "path");
    p.setAttribute("d", d);
    s.append(p);
  }
  return s;
}

let fieldSeq = 0;
// A label tied to its control (for screen readers and click-to-focus).
function field(text, control, ...extra) {
  if (!control.id) control.id = `f${++fieldSeq}`;
  return el("div", {}, el("label", { for: control.id }, text), control, ...extra);
}
function fmtTime(ns) {
  if (ns === null || ns === undefined) return "";
  return new Date(Number(ns) / 1e6).toLocaleString();
}
function relTime(ns) {
  const s = Math.round((Number(ns) / 1e6 - Date.now()) / 1000);
  const a = Math.abs(s);
  const t = a < 60 ? `${a}s` : a < 3600 ? `${Math.round(a / 60)} min` : `${Math.round(a / 3600)} h`;
  return s >= 0 ? `in ${t}` : `${t} ago`;
}
function initials(s) {
  const parts = String(s || "?").split(/[\s._/-]+/).filter(Boolean);
  return ((parts[0] || "?")[0] + (parts[1] ? parts[1][0] : "")).toUpperCase();
}
function tierBadge(t) {
  const cls = t === "Engineer" ? "engineer" : WRITE_TIERS.has(t) ? "write" : "read";
  return el("span", { class: `badge ${cls}` }, TIER_LABEL[t] || t);
}
function stateBadge(s) {
  const cls = s === "executed" ? "good" : s === "pending_approval" ? "pending" : ["rejected", "failed", "expired", "denied"].some((x) => s.includes(x)) ? "bad" : "";
  return el("span", { class: `badge dot ${cls}` }, s.replace(/_/g, " "));
}
function pageHead(eyebrow, title, desc, ...actions) {
  return el("div", { class: "page-head" },
    el("div", { class: "titles" }, el("div", { class: "eyebrow" }, eyebrow), el("h1", {}, title), desc ? el("p", {}, desc) : null),
    ...actions);
}
function cardTitle(title, desc, ...right) {
  return el("div", { class: "card-title" },
    el("div", {}, el("h2", {}, title), desc ? el("div", { class: "desc" }, desc) : null),
    el("span", { class: "spacer" }), ...right);
}
function empty(ic, title, text) {
  return el("div", { class: "card" }, el("div", { class: "empty" }, el("div", { class: "e-ico" }, icon(ic)), el("h3", {}, title), el("p", {}, text)));
}
function toast(msg, isError) {
  const t = $("toast");
  t.textContent = msg;
  t.className = isError ? "toast error" : "toast";
  t.hidden = false;
  clearTimeout(toast.h);
  toast.h = setTimeout(() => (t.hidden = true), 4500);
}

async function api(method, path, body) {
  const opts = { method, headers: { "X-Ergon-Request": "1" }, credentials: "same-origin" };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && path !== "/api/login") {
    showLogin();
    throw new Error("Your session ended; please sign in again.");
  }
  if (!res.ok) throw new Error(data.message || `Request failed (${res.status})`);
  return data;
}

// Modal dialog -> resolves true when confirmed.
function ask(title, bodyNodes, okLabel, danger) {
  const d = $("dialog");
  $("dialog-title").textContent = title;
  $("dialog-body").replaceChildren(...bodyNodes);
  const ok = $("dialog-ok");
  ok.textContent = okLabel || "Confirm";
  ok.className = danger ? "btn danger" : "btn primary";
  return new Promise((resolve) => {
    d.onclose = () => resolve(d.returnValue === "ok");
    d.returnValue = "";
    d.showModal();
  });
}

// ---------------------------------------------------------------- theme (same key as the console)
const THEME_KEY = "ergon-theme";
function applyTheme() {
  let t = "system";
  try { t = localStorage.getItem(THEME_KEY) || "system"; } catch (_) { /* storage blocked */ }
  const dark = t === "dark" || (t === "system" && matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.classList.toggle("dark", dark);
}
applyTheme();
matchMedia("(prefers-color-scheme: dark)").addEventListener("change", applyTheme);
$("theme").addEventListener("click", () => {
  const next = document.documentElement.classList.contains("dark") ? "light" : "dark";
  try { localStorage.setItem(THEME_KEY, next); } catch (_) { /* storage blocked */ }
  applyTheme();
});

// ---------------------------------------------------------------- session and navigation
function showLogin() {
  clearInterval(state.timer);
  $("app").hidden = true;
  $("login").hidden = false;
  $("token").value = "";
  $("token").focus();
}

$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("login-error").textContent = "";
  try {
    await api("POST", "/api/login", { token: $("token").value });
    $("token").value = "";
    await start();
  } catch (err) {
    $("login-error").textContent = err.message;
  }
});

$("logout").addEventListener("click", async () => {
  await api("POST", "/api/logout").catch(() => {});
  showLogin();
});

function setMenu(open) {
  $("sidebar").classList.toggle("open", open);
  $("scrim").hidden = !open;
}
$("menu").addEventListener("click", () => setMenu(true));
$("scrim").addEventListener("click", () => setMenu(false));

for (const b of document.querySelectorAll(".nav-item")) {
  b.addEventListener("click", () => { switchTab(b.dataset.tab); setMenu(false); });
}

function switchTab(tab) {
  state.tab = tab;
  for (const b of document.querySelectorAll(".nav-item")) {
    const on = b.dataset.tab === tab;
    b.classList.toggle("active", on);
    if (on) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  }
  for (const s of document.querySelectorAll(".tab")) s.hidden = s.id !== `tab-${tab}`;
  $("crumb-page").textContent = PAGES[tab];
  document.title = `${PAGES[tab]} · Ergon MCP`;
  if (location.hash !== `#${tab}`) history.replaceState(null, "", `#${tab}`);
  window.scrollTo(0, 0);
  refresh();
}

async function start() {
  await loadOverview();
  $("login").hidden = true;
  $("app").hidden = false;
  const a = await api("GET", "/api/assets");
  state.assets = a.assets;
  const fromHash = location.hash.slice(1);
  switchTab(PAGES[fromHash] ? fromHash : state.tab);
  clearInterval(state.timer);
  state.timer = setInterval(refresh, 5000);
}

async function loadOverview() {
  const o = await api("GET", "/api/overview");
  state.overview = o;
  $("site-name").textContent = o.site;
  $("site-tenant").textContent = `${o.tenant} · site gateway`;
  $("site-mark").textContent = initials(o.site);
  $("crumb-site").textContent = o.site;
  const pill = $("ks-pill");
  pill.textContent = o.write_kill_switch_engaged ? "Kill switch on · writes blocked" : "Writes follow permissions";
  pill.className = o.write_kill_switch_engaged ? "status-pill danger" : "status-pill";
  $("me-name").textContent = o.me.subject;
  $("me-role").textContent = o.me.is_admin ? (o.me.is_approver ? "Admin · approver" : "Admin") : "Approver";
  $("me-avatar").textContent = initials(o.me.subject);
  const ba = $("badge-approvals");
  ba.hidden = !o.pending_actions;
  ba.textContent = o.pending_actions;
  const bc = $("badge-changes");
  bc.hidden = !o.pending_permission_changes;
  bc.textContent = o.pending_permission_changes;
  return o;
}

async function refresh() {
  if ($("app").hidden) return;
  // Do not re-render while a dialog is open or a form field has focus.
  if ($("dialog").open) return;
  const active = document.activeElement;
  if (active && ["INPUT", "SELECT", "TEXTAREA"].includes(active.tagName) && active.closest("main")) return;
  if (document.querySelector("main button:hover")) return;
  try {
    await loadOverview();
    await RENDER[state.tab]();
  } catch (err) {
    toast(err.message, true);
  }
}

// ---------------------------------------------------------------- pages
const RENDER = {
  async overview() {
    const o = state.overview;
    const { actions } = await api("GET", "/api/actions");
    const pending = actions.filter((a) => a.state === "pending_approval");
    const engaged = o.write_kill_switch_engaged;

    const ks = el("div", { class: `card ks ${engaged ? "engaged" : ""}` },
      el("div", { class: "ks-ico" }, icon(engaged ? "power" : "shieldCheck")),
      el("div", { class: "ks-text" },
        el("div", { class: "ks-state" }, engaged ? "Kill switch is ON: every write is blocked" : "Kill switch is off"),
        el("div", { class: "ks-desc" }, engaged
          ? "No write by the agent runs, including actions already approved. Reads and analysis continue. Only an admin can release it."
          : "The agent can write only where a permission allows it. Engaging the switch blocks every write at once; reads keep flowing.")),
      engaged
        ? el("button", { class: "btn outline", disabled: !o.me.is_admin, title: o.me.is_admin ? "" : "Only an admin can release it", onclick: () => setKillSwitch(false) }, "Release")
        : el("button", { class: "btn danger", onclick: () => setKillSwitch(true) }, icon("power"), "Engage kill switch"));

    const stat = (ic, label, value, foot, tab, warn) => el("button", { class: "stat", onclick: () => switchTab(tab) },
      el("div", { class: "top" }, el("span", {}, label), el("span", { class: `ico ${warn ? "warn" : ""}` }, icon(ic))),
      el("div", { class: "value" }, value),
      el("div", { class: "foot" }, foot));

    const waiting = el("div", { class: "card" },
      cardTitle("Waiting for a person", pending.length ? `${pending.length} action${pending.length > 1 ? "s" : ""} held until approved` : "Nothing is waiting",
        pending.length ? el("button", { class: "btn outline sm", onclick: () => switchTab("approvals") }, "Review", icon("arrow")) : null),
      pending.length
        ? el("div", { class: "list" }, pending.slice(0, 4).map((a) => el("div", { class: "list-row" },
            tierBadge(a.tier),
            el("div", { class: "grow" }, el("div", { class: "t" }, commandText(a.command)), el("div", { class: "s mono" }, a.asset_path)),
            el("span", { class: "expiry" }, icon("clock"), `expires ${relTime(a.expires_ns)}`))))
        : el("div", { class: "empty" }, el("div", { class: "e-ico" }, icon("check")), el("p", {}, "When the agent asks for a change that needs a person, it appears here.")));

    const rules = el("div", { class: "card" }, cardTitle("How control works", "Enforced by the gateway, not by the agent"),
      el("ul", { class: "rules" }, [
        "The agent can only do what a permission allows, per asset, tag and time window.",
        "Safety systems are never reachable, whatever is granted.",
        "Writes run at once within limits, or wait here for one or two approvers, and are re-checked just before they run.",
        "Adding or widening a write permission needs a second admin.",
        "Every request and decision is written to the hash-chained audit log first.",
      ].map((t) => el("li", {}, icon("check"), el("span", {}, t)))));

    $("tab-overview").replaceChildren(
      pageHead(o.tenant, o.site, "Live control of what the AI agent may read and change on this site."),
      el("div", { class: "stack" },
        ks,
        el("div", { class: "grid-stats" },
          stat("inbox", "Waiting for approval", o.pending_actions, "Actions held for a person", "approvals", o.pending_actions > 0),
          stat("key", "Second-admin changes", o.pending_permission_changes, "Permission changes to confirm", "permissions", o.pending_permission_changes > 0),
          stat("shield", "Permissions", o.grants, "Granted to the agent", "permissions"),
          stat("pen", "Allow writes", o.write_grants, `of ${o.grants} permissions`, "permissions")),
        el("div", { class: "grid-2" }, waiting, rules)),
      el("p", { class: "digest" }, "Permission set ", el("span", { class: "mono" }, o.permissions_digest)));
  },

  async approvals() {
    const { actions } = await api("GET", "/api/actions");
    const pending = actions.filter((a) => a.state === "pending_approval");
    const head = pageHead("Human in the loop", "Approvals", "Actions the agent asked for that need a person. Approving runs the action once enough people have approved, after re-checking permissions, the kill switch and current values.");
    $("tab-approvals").replaceChildren(head,
      pending.length
        ? el("div", { class: "stack" }, pending.map(actionCard))
        : empty("check", "Nothing is waiting for approval", "When the agent requests a change that needs a person, it appears here with its reason."));
  },

  async permissions() {
    const [{ grants }, { changes }] = await Promise.all([api("GET", "/api/permissions"), api("GET", "/api/permission-changes")]);
    const o = state.overview;
    const head = pageHead("Access", "Permissions", "What the agent may do, asset by asset. Read access runs at once; writes follow the approval mode you set.",
      o.me.is_admin ? el("button", { class: "btn primary", onclick: () => grantForm() }, icon("plus"), "Grant a permission") : el("span", { class: "muted" }, "Only admins can change permissions"));
    const nodes = [head];
    if (changes.length) {
      nodes.push(el("div", { class: "card" }, cardTitle("Waiting for a second admin", "A different admin must confirm each change"), ...changes.map((c) => changeCard(c, o))));
    }
    const rows = grants.map((g) => el("tr", {},
      el("td", {}, tierBadge(g.tier)),
      el("td", { class: "mono" }, g.grant_id),
      el("td", {}, el("span", { class: "mono" }, g.scope.asset_prefix), g.scope.tags ? el("div", { class: "hint" }, `tags: ${g.scope.tags.join(", ")}`) : null),
      el("td", {}, g.scope.subjects ? g.scope.subjects.join(", ") : el("span", { class: "muted" }, "every agent")),
      el("td", {}, MODE_LABEL[g.approval] || g.approval),
      el("td", { class: "nowrap" }, g.limits ? `${g.limits.min} to ${g.limits.max}${g.limits.max_step ? `, step ≤ ${g.limits.max_step}` : ""}` : el("span", { class: "muted" }, "—")),
      el("td", {}, windowText(g.scope)),
      el("td", {}, o.me.is_admin ? el("button", { class: "btn ghost sm", onclick: () => revoke(g) }, "Revoke") : null)));
    nodes.push(grants.length
      ? el("div", { class: "card" }, cardTitle("Granted", `${grants.length} permission${grants.length > 1 ? "s" : ""}`),
          el("div", { class: "table-wrap" }, el("table", {},
            el("thead", {}, el("tr", {}, ...["Capability", "Name", "Assets", "Agents", "Approval", "Limits", "Valid", ""].map((h) => el("th", {}, h)))),
            el("tbody", {}, rows))))
      : empty("key", "No permissions", "The agent can do nothing on this site until you grant it something."));
    $("tab-permissions").replaceChildren(el("div", { class: "stack" }, nodes));
  },

  async activity() {
    const { actions } = await api("GET", "/api/actions");
    const head = pageHead("Records", "Activity", "Every write the agent has asked for in this session, and what happened to it.");
    $("tab-activity").replaceChildren(head, actions.length
      ? el("div", { class: "card" }, el("div", { class: "table-wrap" }, el("table", {},
          el("thead", {}, el("tr", {}, ...["Requested", "Capability", "Asset", "Action", "By", "Approved by", "State", "Detail"].map((h) => el("th", {}, h)))),
          el("tbody", {}, actions.map((a) => el("tr", {},
            el("td", { class: "nowrap" }, fmtTime(a.created_ns)),
            el("td", {}, tierBadge(a.tier)),
            el("td", { class: "mono" }, a.asset_path),
            el("td", {}, commandText(a.command)),
            el("td", { class: "nowrap" }, a.requested_by),
            el("td", {}, a.approved_by.join(", ") || el("span", { class: "muted" }, "—")),
            el("td", {}, stateBadge(a.state)),
            el("td", { class: "muted" }, a.detail)))))))
      : empty("list", "No write requests yet", "The agent has not asked to change anything in this session."));
  },

  async audit() {
    const { records } = await api("GET", "/api/audit?limit=200");
    const ok = new Set(["Allowed", "Executed", "ApprovalRecorded", "AdminChange"]);
    const bad = new Set(["DeniedPolicy", "DeniedSafetyInvariant", "DeniedAuth", "DeniedPermission", "ExecutionFailed", "ApprovalRejected"]);
    $("tab-audit").replaceChildren(
      pageHead("Records", "Audit log", "Newest first, the last 200 records. Each record is hash-chained to the one before it and written before anything runs."),
      el("div", { class: "card" }, el("div", { class: "table-wrap" }, el("table", {},
        el("thead", {}, el("tr", {}, ...["#", "Time", "Who", "Tool", "Outcome", "Assets", "Detail"].map((h) => el("th", {}, h)))),
        el("tbody", {}, records.map((r) => el("tr", {},
          el("td", { class: "mono nowrap muted" }, r.seq_no),
          el("td", { class: "nowrap" }, fmtTime(r.timestamp_ns)),
          el("td", { class: "nowrap" }, r.caller_sub),
          el("td", { class: "mono" }, r.tool_name),
          el("td", {}, el("span", { class: `badge dot ${ok.has(r.outcome) ? "good" : bad.has(r.outcome) ? "bad" : ""}` }, r.outcome)),
          el("td", { class: "mono" }, (r.target_assets || []).join(", ")),
          el("td", { class: "muted" }, r.detail_redacted))))))));
  },

  async assets() {
    $("tab-assets").replaceChildren(
      pageHead("Site model", "Assets", "Assets and tags configured by your engineers. A write permission can only ever touch writable tags; safety systems are never accessible."),
      el("div", { class: "card" }, el("div", { class: "table-wrap" }, el("table", {},
        el("thead", {}, el("tr", {}, ...["Asset", "Description", "Source", "Tags"].map((h) => el("th", {}, h)))),
        el("tbody", {}, state.assets.map((a) => el("tr", {},
          el("td", {}, el("div", { class: "mono" }, a.path), a.safety_system ? el("div", { class: "hint" }, el("span", { class: "badge engineer" }, "Safety system · never accessible")) : null),
          el("td", {}, a.description),
          el("td", { class: "mono" }, a.source_id),
          el("td", {}, el("div", { class: "tag-list" }, a.tags.map((t) => el("span", { class: "tag-chip" }, t.id, t.unit ? ` (${t.unit})` : "", t.writable ? el("span", { class: "badge write" }, "writable") : null)))))))))));
  },
};

// ---------------------------------------------------------------- pieces
function commandText(c) {
  switch (c.type) {
    case "write_setpoint": return `Set ${c.tag} to ${c.value}`;
    case "operate": return c.command === "set_mode" ? `Set mode to "${c.mode}"` : c.command === "acknowledge_alarm" ? `Acknowledge alarm ${c.alarm_id}` : `${c.command[0].toUpperCase()}${c.command.slice(1)}`;
    case "engineering_change": return `${c.kind.replace(/_/g, " ")} change (${c.artifact_sha256.slice(0, 12)}…)`;
    default: return JSON.stringify(c);
  }
}

function windowText(scope) {
  if (!scope.valid_from_ns && !scope.valid_until_ns) return "always";
  return `${scope.valid_from_ns ? fmtTime(scope.valid_from_ns) : "…"} → ${scope.valid_until_ns ? fmtTime(scope.valid_until_ns) : "…"}`;
}

function actionCard(a) {
  const me = state.overview.me;
  const mine = a.approved_by.includes(me.subject);
  const bars = el("div", { class: "progress", "aria-hidden": "true" },
    Array.from({ length: a.approvals_required }, (_, i) => el("span", { class: i < a.approved_by.length ? "on" : "" })));
  return el("article", { class: "card approval" },
    el("div", { class: "approval-head" },
      el("div", { class: "grow" },
        tierBadge(a.tier),
        el("h3", {}, commandText(a.command)),
        el("div", { class: "where mono muted" }, a.asset_path)),
      el("span", { class: "expiry" }, icon("clock"), `expires ${relTime(a.expires_ns)}`)),
    el("div", { class: "approval-body" },
      el("div", { class: "rationale" },
        el("div", { class: "lbl" }, icon("bot"), "Agent's reason · written by the AI, verify it"),
        el("blockquote", {}, a.rationale),
        a.command.type === "engineering_change" ? el("p", { class: "hint mono" }, `artifact sha256 ${a.command.artifact_sha256}`) : null),
      el("div", { class: "facts" },
        el("div", { class: "fact" }, el("div", { class: "k" }, "Requested by"), el("div", { class: "v" }, a.requested_by), el("div", { class: "hint" }, fmtTime(a.created_ns))),
        el("div", { class: "fact" }, el("div", { class: "k" }, "Approvals"),
          el("div", { class: "v" }, `${a.approved_by.length} of ${a.approvals_required}${a.approved_by.length ? ` · ${a.approved_by.join(", ")}` : ""}`), bars),
        el("div", { class: "fact" }, el("div", { class: "k" }, "Action id"), el("div", { class: "v mono" }, a.action_id)))),
    el("div", { class: "approval-foot" },
      el("div", { class: "note" }, mine ? "You already approved. Another approver is needed." : "The agent that asked can never approve its own request."),
      el("button", { class: "btn outline", onclick: () => reject(a) }, "Reject"),
      el("button", { class: "btn primary", disabled: !me.is_approver || mine, title: !me.is_approver ? "Needs the approver role" : mine ? "You already approved" : "", onclick: () => approve(a) }, icon("check"), "Approve")));
}

function changeCard(c, o) {
  const mine = c.proposed_by === o.me.subject;
  return el("div", { class: "change" },
    el("div", { class: "grow" },
      el("div", {}, el("strong", {}, c.summary || c.change_id)),
      el("div", { class: "hint" }, `Proposed by ${c.proposed_by}, ${fmtTime(c.proposed_ns)} · expires ${relTime(c.expires_ns)}`),
      el("div", { class: "tag-list" }, c.added_or_widened_write_grants.map((g) => el("span", { class: "tag-chip" }, g)))),
    el("button", { class: "btn outline sm", disabled: !o.me.is_admin, onclick: () => changeDecision(c, false) }, "Reject"),
    el("button", { class: "btn primary sm", disabled: !o.me.is_admin || mine, title: mine ? "A different admin must confirm" : "", onclick: () => changeDecision(c, true) }, "Confirm change"));
}

// ---------------------------------------------------------------- operations
async function setKillSwitch(engaged) {
  const ok = await ask(engaged ? "Engage the write kill switch?" : "Release the write kill switch?",
    [el("p", {}, engaged
      ? "All write actions by the agent will be blocked immediately, including actions already approved. Reads continue."
      : "Writes will again be allowed wherever a permission allows them.")],
    engaged ? "Engage" : "Release", engaged);
  if (!ok) return;
  try {
    await api("POST", "/api/kill-switch", { engaged });
    toast(engaged ? "Kill switch engaged" : "Kill switch released");
    refresh();
  } catch (err) { toast(err.message, true); }
}

async function approve(a) {
  const ok = await ask("Approve this action?",
    [el("p", {}, `${commandText(a.command)} on ${a.asset_path}.`),
     el("p", { class: "muted" }, "If this completes the approvals, it runs on the plant now.")], "Approve");
  if (!ok) return;
  try {
    const { action } = await api("POST", `/api/actions/${encodeURIComponent(a.action_id)}/approve`);
    toast(action.state === "pending_approval" ? "Approval recorded; another approver is needed" : `Action ${action.state.replace(/_/g, " ")}: ${action.detail}`, action.state !== "executed" && action.state !== "pending_approval");
    refresh();
  } catch (err) { toast(err.message, true); }
}

async function reject(a) {
  const reason = el("textarea", { rows: 3, required: true, maxlength: 1000 });
  const ok = await ask("Reject this action?", [field("Reason (recorded in the audit log)", reason)], "Reject", true);
  if (!ok) return;
  try {
    await api("POST", `/api/actions/${encodeURIComponent(a.action_id)}/reject`, { reason: reason.value });
    toast("Action rejected");
    refresh();
  } catch (err) { toast(err.message, true); }
}

async function revoke(g) {
  const ok = await ask(`Revoke "${g.grant_id}"?`, [el("p", {}, "The agent loses this permission immediately. Pending actions that relied on it will be refused when approved.")], "Revoke", true);
  if (!ok) return;
  try {
    await api("DELETE", `/api/permissions/grants/${encodeURIComponent(g.grant_id)}`);
    toast("Permission revoked");
    refresh();
  } catch (err) { toast(err.message, true); }
}

async function changeDecision(c, confirm) {
  const ok = await ask(confirm ? "Confirm this permission change?" : "Reject this permission change?",
    [el("p", {}, c.summary), el("p", { class: "muted" }, `Write permissions affected: ${c.added_or_widened_write_grants.join(", ")}`)],
    confirm ? "Confirm" : "Reject", !confirm);
  if (!ok) return;
  try {
    await api("POST", `/api/permission-changes/${encodeURIComponent(c.change_id)}/${confirm ? "approve" : "reject"}`);
    toast(confirm ? "Permission change applied" : "Permission change rejected");
    refresh();
  } catch (err) { toast(err.message, true); }
}

function grantForm() {
  const o = state.overview;
  const f = {
    id: el("input", { required: true, pattern: "[A-Za-z0-9._-]{1,64}", placeholder: "e.g. oven-setpoints" }),
    tier: el("select", {}, TIERS.map((t) => el("option", { value: t }, TIER_LABEL[t]))),
    prefix: el("input", { required: true, list: "asset-paths", placeholder: "e.g. plant/line1" }),
    tags: el("input", { placeholder: "all tags under the asset" }),
    subjects: el("input", { placeholder: "every agent" }),
    approval: el("select", {}),
    min: el("input", { type: "number", step: "any" }),
    max: el("input", { type: "number", step: "any" }),
    step: el("input", { type: "number", step: "any", min: "0" }),
    from: el("input", { type: "datetime-local" }),
    until: el("input", { type: "datetime-local" }),
    summary: el("textarea", { rows: 2, required: true, placeholder: "Why is this needed?" }),
  };
  const help = el("div", { class: "hint" });
  const limits = el("div", {}, el("div", { class: "form-grid" },
    field("Minimum", f.min), field("Maximum", f.max), field("Max change per write", f.step)));
  const writeNote = el("div", { class: "notice warn" }, icon("alert"), el("span", {}, "This lets the agent change the plant. It takes effect only after a second admin confirms it."));
  const update = () => {
    const t = f.tier.value;
    help.textContent = TIER_HELP[t];
    const modes = t === "Engineer" ? ["TwoPersonApproval"] : WRITE_TIERS.has(t) ? ["HumanApproval", "TwoPersonApproval", "Autonomous"] : ["Autonomous"];
    f.approval.replaceChildren(...modes.map((m) => el("option", { value: m }, MODE_LABEL[m])));
    limits.hidden = t !== "BoundedWrite";
    for (const x of [f.min, f.max]) x.required = t === "BoundedWrite";
    writeNote.hidden = !WRITE_TIERS.has(t);
  };
  f.tier.addEventListener("change", update);
  update();
  const datalist = el("datalist", { id: "asset-paths" }, state.assets.filter((a) => !a.safety_system).map((a) => el("option", { value: a.path })));
  const body = [
    datalist,
    el("div", { class: "form-grid" }, field("Capability", f.tier, help), field("Name", f.id)),
    field("Asset or area (this asset and everything below it)", f.prefix),
    el("div", { class: "form-grid" },
      field("Only these tags (comma-separated)", f.tags),
      field("Only these agents (comma-separated)", f.subjects)),
    field("Approval", f.approval),
    limits,
    el("div", { class: "form-grid" }, field("Valid from (optional)", f.from), field("Valid until (optional)", f.until)),
    field("Reason (recorded in the audit log)", f.summary),
    writeNote,
  ];
  ask("Grant a permission", body, "Grant").then(async (ok) => {
    if (!ok) return;
    const list = (s) => { const v = s.split(",").map((x) => x.trim()).filter(Boolean); return v.length ? v : null; };
    const ns = (input) => (input.value ? new Date(input.value).getTime() * 1e6 : null);
    const num = (input) => (input.value === "" ? null : Number(input.value));
    const grant = {
      grant_id: f.id.value.trim(),
      tier: f.tier.value,
      approval: f.approval.value,
      limits: f.tier.value === "BoundedWrite" ? { min: num(f.min), max: num(f.max), max_step: num(f.step) } : null,
      scope: {
        subjects: list(f.subjects.value), tenant: o.tenant, site: o.site,
        asset_prefix: f.prefix.value.trim(), tags: list(f.tags.value),
        valid_from_ns: ns(f.from), valid_until_ns: ns(f.until),
      },
    };
    try {
      const r = await api("POST", "/api/permissions/grants", { grant, summary: f.summary.value });
      toast(r.status === "pending_second_admin" ? "Proposed. A second admin must confirm it." : "Permission granted");
      refresh();
    } catch (err) { toast(err.message, true); }
  });
}

// ---------------------------------------------------------------- boot
start().catch(showLogin);
