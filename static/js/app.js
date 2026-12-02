/* app.js — WordHoard single-page frontend.
   Every action below calls the FastAPI backend; nothing is stored in the browser. */
"use strict";

/* ================================================================ helpers */
const $ = (id) => document.getElementById(id);

function h(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k === "class") n.className = v;
    else if (k === "dataset") Object.assign(n.dataset, v);
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) if (c != null && c !== false) n.append(c instanceof Node ? c : String(c));
  return n;
}

function toast(msg, type = "ok") {
  const t = h("div", { class: `toast ${type === "error" ? "error" : ""}`, role: "status" }, msg);
  $("toasts").appendChild(t);
  setTimeout(() => t.remove(), type === "error" ? 6000 : 3200);
}

function fmtDate(iso) {
  if (!iso) return "–";
  return new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}

function relTime(iso) {
  const d = (Date.now() - new Date(iso).getTime()) / 86400000;
  if (d < 1) return "today";
  if (d < 2) return "yesterday";
  if (d < 30) return `${Math.floor(d)} days ago`;
  if (d < 365) return `${Math.floor(d / 30)} mo ago`;
  return `${(d / 365).toFixed(1)} yr ago`;
}

function debounce(fn, ms = 250) {
  let t;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

function setMeter(barId, textId, a) {
  const bar = $(barId);
  if (!a) { bar.style.width = "0"; if (textId) $(textId).textContent = ""; return; }
  bar.style.width = `${Math.max(4, a.score)}%`;
  bar.style.background = Charts.STRENGTH[a.label];
  if (textId) $(textId).textContent = `${a.label} · score ${a.score}/100 · ${a.length} characters`;
}

let clipTimer;
async function copyText(text, what, credentialId) {
  try {
    await navigator.clipboard.writeText(text);
    if (credentialId) Api.post(`/api/credentials/${credentialId}/copied`, { field: what === "Password" ? "password" : "username" }).catch(() => {});
    toast(`${what} copied. The clipboard clears in 30 seconds.`);
    clearTimeout(clipTimer);
    clipTimer = setTimeout(() => navigator.clipboard.writeText("").catch(() => {}), 30000);
  } catch {
    toast("The browser blocked clipboard access. Open WordHoard at http://127.0.0.1:8000.", "error");
  }
}

function busy(btn, on, label) {
  if (!btn) return;
  if (on) { btn.dataset.label = btn.textContent; btn.textContent = label || "Working…"; btn.disabled = true; }
  else { btn.textContent = btn.dataset.label || btn.textContent; btn.disabled = false; }
}

/* ================================================================ state */
const state = {
  username: null,
  autoLock: 10,
  categories: [],
  lastActivity: Date.now(),
  generated: null,
  detailId: null,
  sqlCatalogue: null,
  tags: [],
  prefs: { stale_days: 180, default_length: 20, theme: "emerald" },
  actPage: 1,
  sqlMode: "predefined",
};

function applyTheme(theme) {
  document.body.classList.toggle("theme-oled", theme === "oled");
}

/* ================================================================ lock screen */
function buildDial() {
  const g = document.querySelector(".dial-ticks");
  for (let i = 0; i < 72; i++) {
    const a = (i / 72) * Math.PI * 2, major = i % 6 === 0;
    const r1 = 86, r2 = major ? 72 : 78;
    const l = document.createElementNS("http://www.w3.org/2000/svg", "line");
    l.setAttribute("x1", 100 + r1 * Math.cos(a)); l.setAttribute("y1", 100 + r1 * Math.sin(a));
    l.setAttribute("x2", 100 + r2 * Math.cos(a)); l.setAttribute("y2", 100 + r2 * Math.sin(a));
    if (major) l.setAttribute("class", "major");
    g.appendChild(l);
  }
}

async function showDbStatus() {
  const el = $("lock-db-status");
  try {
    const hres = await Api.get("/api/health");
    el.classList.toggle("bad", !hres.database_connected);
    el.textContent = hres.database_connected
      ? `Connected to PostgreSQL ${hres.database.server_version} · database “${hres.database.database}”`
      : `Database offline: ${hres.database.error}`;
    return hres.database_connected;
  } catch (e) {
    el.classList.add("bad");
    el.textContent = e.message;
    return false;
  }
}

function clearSensitive() {
  // Remove every decrypted value from the page when the vault locks.
  ["vault-body", "detail-body", "fav-grid", "note-grid", "gen-list", "csv-body", "audit-body", "reminder-body",
   "trash-creds", "trash-notes", "activity-body", "sql-result"].forEach((id) => { const el = $(id); if (el) el.replaceChildren(); });
  ["cred-form", "note-form", "master-form", "export-form", "restore-form"].forEach((id) => $(id)?.reset());
  $("gen-display").textContent = "—";
  $("check-input").value = "";
  state.generated = null;
  state.detailCred = null;
  $("csv-result").hidden = true;
}

function showLock(message) {
  clearSensitive();
  $("app").hidden = true;
  $("lock-screen").hidden = false;
  $("lock-screen").classList.remove("opening");
  document.querySelectorAll("dialog[open]").forEach((d) => d.close());
  $("unlock-password").value = "";
  if (message) $("unlock-error").textContent = message;
  (state.username ? $("unlock-password") : $("unlock-username")).focus();
}

async function enterApp(username, autoLock) {
  state.username = username;
  state.autoLock = autoLock || state.autoLock;
  state.lastActivity = Date.now();
  $("who").textContent = `Signed in as ${username}`;
  $("lock-screen").classList.add("opening");
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  await new Promise((r) => setTimeout(r, reduced ? 0 : 850));
  $("lock-screen").hidden = true;
  $("app").hidden = false;
  state.categories = await Api.get("/api/categories");
  fillCategorySelects();
  try {
    const st = await Api.get("/api/settings");
    state.prefs = { stale_days: st.stale_days, default_length: st.default_length, theme: st.theme };
    state.autoLock = st.auto_lock_minutes;
    applyTheme(st.theme);
    $("gen-length").value = st.default_length;
    $("gen-length-out").textContent = st.default_length;
  } catch { /* keep defaults */ }
  route();
}

$("unlock-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const username = $("unlock-username").value.trim();
  const pw = $("unlock-password").value;
  $("unlock-error").textContent = "";
  if (!username || !pw) { $("unlock-error").textContent = "Enter your username and master password."; return; }
  busy($("unlock-btn"), true, "Deriving key…");
  try {
    const res = await Api.post("/api/auth/unlock", { username, master_password: pw });
    try { localStorage.setItem("wh_last_user", res.username); } catch { /* storage unavailable */ }
    await enterApp(res.username, res.auto_lock_minutes);
  } catch (err) {
    $("unlock-error").textContent = err.message;
    $("lock-screen").classList.add("shake");
    setTimeout(() => $("lock-screen").classList.remove("shake"), 450);
    $("unlock-password").select();
  } finally {
    busy($("unlock-btn"), false);
  }
});

/* Before the vault is unlocked there is no session, so the setup screen uses a
   rough local estimate for the meter; the server performs the real check. */
function localEstimate(pw) {
  let classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(pw)).length;
  let score = Math.min(40, Math.max(0, pw.length - 4) * 3) + classes * 10;
  if (pw.length < 8) score = Math.min(score, 30);
  score = Math.max(0, Math.min(100, score));
  return { score, length: pw.length, label: score >= 70 ? "Strong" : score >= 40 ? "Moderate" : "Weak" };
}

$("setup-password").addEventListener("input", (e) => setMeter("setup-meter", "setup-meter-text", e.target.value ? localEstimate(e.target.value) : null));

$("setup-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const username = $("setup-username").value.trim();
  const pw = $("setup-password").value;
  const err = $("setup-error");
  err.textContent = "";
  if (!/^[A-Za-z0-9_.-]{3,50}$/.test(username)) { err.textContent = "Username: 3–50 letters, digits, dot, dash or underscore."; return; }
  if (pw.length < 10) { err.textContent = "The master password needs at least 10 characters."; return; }
  if (pw !== $("setup-confirm").value) { err.textContent = "The two master passwords don't match."; return; }
  busy($("setup-btn"), true, "Creating vault…");
  try {
    await Api.post("/api/auth/setup", { username, master_password: pw });
    try { localStorage.setItem("wh_last_user", username); } catch { /* ignore */ }
    toast("Vault created. Welcome to WordHoard.");
    $("setup-form").hidden = true;
    $("unlock-form").hidden = false;
    await enterApp(username, 10);
  } catch (ex) {
    err.textContent = ex.message;
  } finally {
    busy($("setup-btn"), false);
  }
});

document.addEventListener("click", (e) => {
  const t = e.target.closest("[data-toggle-pw]");
  if (!t) return;
  const input = $(t.dataset.togglePw);
  const show = input.type === "password";
  input.type = show ? "text" : "password";
  t.textContent = show ? "Hide" : "Show";
  t.setAttribute("aria-label", show ? "Hide password" : "Show password");
});

async function lockVault(message) {
  try { await Api.post("/api/auth/lock"); } catch { /* already locked */ }
  showLock(message || "Vault locked.");
  $("unlock-error").classList.toggle("muted", true);
}
$("lock-btn").addEventListener("click", () => lockVault());
document.addEventListener("click", (e) => { if (e.target.closest("[data-action='lock']")) lockVault(); });
$("lock-now").addEventListener("click", () => lockVault());
Api.onUnauthorized = (msg) => showLock(msg);

/* auto-lock on inactivity (the server enforces the same timeout) */
["mousemove", "keydown", "click", "scroll", "touchstart"].forEach((ev) =>
  document.addEventListener(ev, () => { state.lastActivity = Date.now(); }, { passive: true }));
setInterval(() => {
  if ($("app").hidden) return;
  if (state.autoLock > 0 && Date.now() - state.lastActivity > state.autoLock * 60000) {
    lockVault(`Locked after ${state.autoLock} minute${state.autoLock > 1 ? "s" : ""} without activity.`);
  }
}, 10000);

/* ================================================================ router */
const PAGES = ["dashboard", "vault", "favorites", "notes", "generator", "audit", "analytics", "activity", "sql", "transfer", "trash", "settings"];
const loaders = {};

function route() {
  if ($("app").hidden) return;
  const page = PAGES.includes(location.hash.slice(1)) ? location.hash.slice(1) : "dashboard";
  PAGES.forEach((p) => { $(`page-${p}`).hidden = p !== page; });
  document.querySelectorAll(".sidebar a").forEach((a) => a.classList.toggle("active", a.dataset.page === page));
  loaders[page]?.().catch((e) => { if (e.status !== 401) toast(e.message, "error"); });
  $("page-" + page).querySelector("h2")?.setAttribute("tabindex", "-1");
}
window.addEventListener("hashchange", route);
let lastWidth = window.innerWidth;
window.addEventListener("resize", debounce(() => {
  // redraw charts at the new size (data is re-queried, which is cheap locally)
  if (Math.abs(window.innerWidth - lastWidth) > 40) { lastWidth = window.innerWidth; const p = location.hash.slice(1) || "dashboard"; if (["dashboard", "analytics"].includes(p)) route(); }
}, 400));

async function loadTags() {
  state.tags = await Api.get("/api/tags");
  const sel = $("vault-tag");
  const keep = sel.value;
  sel.replaceChildren(h("option", { value: "" }, "All tags"),
    ...state.tags.map((t) => h("option", { value: t.tag_name }, `${t.tag_name} (${t.credentials})`)));
  sel.value = state.tags.some((t) => t.tag_name === keep) ? keep : "";
  $("tag-suggestions").replaceChildren(...state.tags.map((t) => h("option", { value: t.tag_name })));
}

function chips(tags, active) {
  if (!tags || !tags.length) return null;
  return h("div", { class: "chips" }, ...tags.map((t) =>
    h("span", { class: `chip ${t === active ? "on" : ""}`, dataset: { tag: t }, title: `Show only “${t}”` }, t)));
}

function fillCategorySelects() {
  const opts = (sel, first) => {
    sel.innerHTML = "";
    if (first) sel.appendChild(h("option", { value: "" }, first));
    state.categories.forEach((c) => sel.appendChild(h("option", { value: c.category_id }, c.category_name)));
  };
  const keep = $("vault-category").value;
  opts($("vault-category"), "All categories");
  $("vault-category").value = keep;
  opts($("f-category"));
}

/* ================================================================ dashboard */
loaders.dashboard = async () => {
  const d = await Api.get("/api/dashboard");
  Charts.gauge("score-gauge", d.security_score);
  $("score-caption").textContent = d.total_credentials
    ? `Average password strength ${d.average_strength}, minus penalties for reused and stale passwords.`
    : "Add your first password to get a score.";
  const iss = d.issues || {};
  $("issue-list").replaceChildren(
    h("li", {}, "Weak passwords", h("b", {}, iss.weak ?? 0)),
    h("li", {}, "Shorter than 8 characters", h("b", {}, iss.too_short ?? 0)),
    h("li", {}, "Reused passwords", h("b", {}, iss.reused ?? 0)),
    h("li", {}, `Not changed in ${d.stale_days} days`, h("b", {}, iss.needs_update ?? 0)),
    h("li", {}, h("strong", {}, "Total issues"), h("b", {}, iss.total_issues ?? 0)),
  );
  const tile = (v, label, cls = "") => h("div", { class: `stat ${cls}` }, h("b", {}, v), h("span", {}, label));
  $("stat-tiles").replaceChildren(
    tile(d.total_credentials, "Saved passwords"),
    tile(d.unique_websites, "Unique websites"),
    tile(d.favorites, "Favorites", "good"),
    tile(d.weak_passwords, "Weak passwords", d.weak_passwords ? "bad" : ""),
    tile(d.reused_passwords, "Reused passwords", d.reused_passwords ? "warn" : ""),
    tile(d.average_strength ?? "–", "Average strength"),
    tile(d.needs_update, `Need update (${d.stale_days}+ days)`, d.needs_update ? "warn" : ""),
    tile(d.open_findings, "Open audit findings", d.open_findings ? "bad" : "good"),
  );
  const sevColor = { Critical: "#f0566a", High: "#ff8f9d", Medium: "#f2b544", Low: "#8fd3ff" };
  Charts.hbars("chart-dash-issues", d.issues_by_type.map((x) => ({ label: x.label, value: x.findings, sev: x.severity })),
    { color: (x) => sevColor[x.sev] });
  Charts.hbars("chart-dash-catbars", d.category_distribution.filter((c) => c.credentials > 0).map((c) => ({ label: c.category_name, value: c.credentials })));
  const cats = d.category_distribution.filter((c) => c.credentials > 0);
  Charts.donut("chart-dash-categories", cats.map((c) => ({ label: c.category_name, value: c.credentials })));
  Charts.donut("chart-dash-strength", d.strength_distribution.map((s) => ({ label: s.strength_label, value: s.credentials, color: Charts.STRENGTH[s.strength_label] })));
  Charts.area("chart-dash-activity", d.activity.map((a) => ({ label: a.label, value: a.added })));
  const list = $("recent-list");
  list.replaceChildren(...(d.recent.length ? d.recent.map((r) =>
    h("li", {}, h("span", {}, h("strong", {}, r.website_name), h("br"), h("small", {}, `${r.category_name} · ${relTime(r.created_at)}`)),
      h("span", { class: `pill ${r.strength_label}` }, r.strength_label))) : [h("li", {}, "Nothing saved yet.")]));
};

/* ================================================================ vault */
function vaultParams() {
  const [sort, order] = $("vault-sort").value.split(":");
  return {
    search: $("vault-search").value.trim(), category_id: $("vault-category").value,
    strength_label: $("vault-strength").value, favorites_only: $("vault-favs").checked, sort, order,
    tag: $("vault-tag").value,
    status: $("vault-status").value,
  };
}

loaders.vault = async () => {
  await loadTags();
  const items = await Api.get("/api/credentials" + Api.qs(vaultParams()));
  const body = $("vault-body");
  const filtered = Object.entries(vaultParams()).some(([k, v]) => !["sort", "order"].includes(k) && v);
  $("vault-count").textContent = `${items.length} password${items.length === 1 ? "" : "s"}${filtered ? " match the filters" : " stored"}`;
  $("vault-empty").hidden = items.length > 0;
  if (!items.length) {
    $("vault-empty").replaceChildren(
      h("p", {}, filtered ? "No passwords match these filters." : "Your vault is empty."),
      filtered ? h("button", { class: "btn", onclick: clearFilters }, "Clear filters")
               : h("button", { class: "btn btn-primary", onclick: () => openCredentialForm() }, "Add your first password"));
  }
  body.replaceChildren(...items.map((c) => {
    const pwCell = h("td", {}, h("div", { class: "pw-cell" },
      h("span", { class: "mono", "data-pw": c.credential_id }, "•".repeat(Math.min(12, c.password_length))),
      h("button", { class: "mini", dataset: { act: "reveal" }, "aria-label": `Show password for ${c.website_name}` }, "Show")));
    const tr = h("tr", { dataset: { id: c.credential_id } },
      h("td", {}, h("button", { class: `star ${c.is_favorite ? "on" : ""}`, "aria-label": c.is_favorite ? "Unmark favorite" : "Mark favorite", "aria-pressed": String(c.is_favorite), dataset: { act: "fav" } }, "★")),
      h("td", { class: "site" }, c.website_name,
        c.website_url ? h("a", { href: c.website_url, target: "_blank", rel: "noopener noreferrer", dataset: { act: "link" } }, c.website_url.replace(/^https?:\/\//, "")) : null,
        chips(c.tags, $("vault-tag").value)),
      h("td", {}, c.username || h("span", { class: "muted" }, "no username")),
      pwCell,
      h("td", { class: "tag" }, c.category_name),
      h("td", {}, h("span", { class: `pill ${c.strength_label}` }, c.strength_label), c.is_reused ? h("span", { class: "pill reused", title: "This password is used for more than one account" }, "Reused") : null),
      h("td", { class: "tag", title: new Date(c.updated_at).toLocaleString() }, relTime(c.updated_at)),
      h("td", {}, h("div", { class: "cell-actions" },
        h("button", { class: "mini", dataset: { act: "copy-user" } }, "Copy user"),
        h("button", { class: "mini", dataset: { act: "copy-pw" } }, "Copy pass"),
        h("button", { class: "mini", dataset: { act: "edit" } }, "Edit"),
        h("button", { class: "mini", dataset: { act: "delete" } }, "Delete"))));
    tr._cred = c;
    return tr;
  }));
};

function clearFilters() {
  $("vault-search").value = ""; $("vault-category").value = ""; $("vault-strength").value = ""; $("vault-tag").value = ""; $("vault-status").value = ""; $("vault-favs").checked = false;
  loaders.vault();
}

const reloadVault = debounce(() => loaders.vault().catch((e) => toast(e.message, "error")), 220);
["vault-search"].forEach((id) => $(id).addEventListener("input", reloadVault));
["vault-category", "vault-strength", "vault-sort", "vault-favs", "vault-tag", "vault-status"].forEach((id) => $(id).addEventListener("change", reloadVault));

$("vault-body").addEventListener("click", async (e) => {
  const tr = e.target.closest("tr");
  if (!tr) return;
  const c = tr._cred;
  const chip = e.target.closest(".chip");
  if (chip) {
    e.stopPropagation();
    $("vault-tag").value = $("vault-tag").value === chip.dataset.tag ? "" : chip.dataset.tag;
    loaders.vault().catch((x) => toast(x.message, "error"));
    return;
  }
  const act = e.target.closest("[data-act]")?.dataset.act;
  if (act === "link") return;
  e.stopPropagation();
  try {
    if (act === "fav") {
      await Api.patch(`/api/credentials/${c.credential_id}/favorite`, { is_favorite: !c.is_favorite });
      toast(c.is_favorite ? "Removed from favorites" : "Added to favorites");
      loaders.vault();
    } else if (act === "copy-user") {
      if (!c.username) return toast("This entry has no username.", "error");
      copyText(c.username, "Username", c.credential_id);
    } else if (act === "copy-pw") {
      const d = await Api.get(`/api/credentials/${c.credential_id}`);
      copyText(d.password, "Password", c.credential_id);
    } else if (act === "reveal") {
      const cell = tr.querySelector("[data-pw]");
      const btn = e.target.closest("button");
      if (btn.textContent === "Hide") { cell.textContent = "•".repeat(Math.min(12, c.password_length)); btn.textContent = "Show"; return; }
      const d = await Api.get(`/api/credentials/${c.credential_id}`);
      cell.textContent = d.password;
      btn.textContent = "Hide";
      setTimeout(() => { if (btn.isConnected && btn.textContent === "Hide") { cell.textContent = "•".repeat(Math.min(12, c.password_length)); btn.textContent = "Show"; } }, 20000);
    } else if (act === "edit") {
      openCredentialForm(await Api.get(`/api/credentials/${c.credential_id}`));
    } else if (act === "delete") {
      confirmDelete(c);
    } else {
      openDetail(c.credential_id);
    }
  } catch (err) { if (err.status !== 401) toast(err.message, "error"); }
});

/* ================================================================ credential form */
let editingId = null;

function openCredentialForm(cred = null, presetPassword = null) {
  editingId = cred ? cred.credential_id : null;
  $("cred-title").textContent = cred ? `Edit ${cred.website_name}` : "Add password";
  $("cred-submit").textContent = cred ? "Save changes" : "Save password";
  $("f-website").value = cred?.website_name || "";
  $("f-url").value = cred?.website_url || "";
  $("f-username").value = cred?.username || "";
  $("f-password").value = cred?.password || presetPassword || "";
  $("f-password").type = "password";
  $("f-notes").value = cred?.notes || "";
  $("f-fav").checked = !!cred?.is_favorite;
  $("f-tags").value = (cred?.tags || []).join(", ");
  if (!state.tags.length) loadTags().catch(() => {});
  $("f-category").value = cred?.category_id || state.categories.find((c) => c.category_name === "Other")?.category_id || "";
  $("cred-error").textContent = "";
  updateFormMeter();
  $("cred-dialog").showModal();
  $("f-website").focus();
}

const updateFormMeter = debounce(async () => {
  const v = $("f-password").value;
  if (!v) return setMeter("f-meter", "f-meter-text", null);
  try { setMeter("f-meter", "f-meter-text", await Api.post("/api/strength", { password: v })); } catch { /* ignore */ }
}, 180);
$("f-password").addEventListener("input", updateFormMeter);

$("f-generate").addEventListener("click", async () => {
  try {
    const g = await Api.post("/api/generator", { length: 20 });
    $("f-password").value = g.password;
    $("f-password").type = "text";
    updateFormMeter();
  } catch (e) { toast(e.message, "error"); }
});

$("cred-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("cred-error");
  const body = {
    website_name: $("f-website").value.trim(),
    website_url: $("f-url").value.trim(),
    username: $("f-username").value.trim(),
    password: $("f-password").value,
    category_id: Number($("f-category").value),
    notes: $("f-notes").value,
    is_favorite: $("f-fav").checked,
    tags: $("f-tags").value.split(",").map((t) => t.trim()).filter(Boolean),
  };
  if (!body.website_name) return (err.textContent = "Website name is required.");
  if (!body.password) return (err.textContent = "Password is required.");
  if (!body.category_id) return (err.textContent = "Choose a category.");
  if (body.website_url && !/^(https?:\/\/)?[^\s.]+\.[^\s]+$/i.test(body.website_url)) return (err.textContent = "Enter a valid URL, e.g. https://example.com");
  busy($("cred-submit"), true, "Saving…");
  try {
    if (editingId) {
      await Api.put(`/api/credentials/${editingId}`, body);
      toast(`Saved changes to ${body.website_name}`);
    } else {
      try {
        await Api.post("/api/credentials", body);
      } catch (ex) {
        if (ex.status !== 409 || ex.body?.detail?.code !== "duplicate") throw ex;
        const go = await confirmAction({
          title: "Possible duplicate account",
          text: `${ex.body.detail.message} Save another entry anyway?`, ok: "Save anyway", danger: false });
        if (!go) return;
        await Api.post("/api/credentials", { ...body, allow_duplicate: true });
      }
      toast(`Saved ${body.website_name}`);
    }
    $("cred-dialog").close();
    refreshCurrent();
  } catch (ex) {
    err.textContent = ex.message;
  } finally {
    busy($("cred-submit"), false);
  }
});

document.addEventListener("click", (e) => {
  if (e.target.closest("[data-action='new-credential']")) openCredentialForm();
  const close = e.target.closest("[data-close]");
  if (close) close.closest("dialog").close();
});

function refreshCurrent() {
  loadTags().catch(() => {});
  state.categories.length && Api.get("/api/categories").then((c) => { state.categories = c; fillCategorySelects(); });
  route();
}

/* ================================================================ detail + delete */
async function openDetail(id) {
  const [c, hist] = await Promise.all([Api.get(`/api/credentials/${id}`), Api.get(`/api/credentials/${id}/history`)]);
  state.detailId = id;
  state.detailCred = c;
  const pwSpan = h("span", { class: "mono" }, "•".repeat(12));
  let shown = false;
  const row = (label, value, ...actions) => h("div", { class: "detail-row" }, h("dt", {}, label), h("dd", {}, value), h("div", { class: "cell-actions" }, ...actions));
  $("detail-body").replaceChildren(
    h("div", { class: "detail-head" },
      h("div", {}, h("h3", {}, c.website_name), h("p", { class: "muted" }, c.category_name)),
      h("div", {}, h("span", { class: `pill ${c.strength_label}` }, `${c.strength_label} · ${c.strength_score}`), c.is_reused ? h("span", { class: "pill reused" }, "Reused") : null)),
    h("dl", {},
      row("Website", c.website_url ? h("a", { href: c.website_url, target: "_blank", rel: "noopener noreferrer" }, c.website_url) : "–"),
      row("Username", c.username || "–", c.username ? h("button", { class: "mini", onclick: () => copyText(c.username, "Username", c.credential_id) }, "Copy") : null),
      row("Password", pwSpan,
        h("button", { class: "mini", onclick: (e) => { shown = !shown; pwSpan.textContent = shown ? c.password : "•".repeat(12); e.target.textContent = shown ? "Hide" : "Show"; } }, "Show"),
        h("button", { class: "mini", onclick: () => copyText(c.password, "Password", c.credential_id) }, "Copy")),
      row("Length", `${c.password_length} characters`),
      row("Tags", chips(c.tags) || "–"),
      row("Notes", c.notes || "–"),
      row("Favorite", c.is_favorite ? "Yes" : "No"),
      row("Created", new Date(c.created_at).toLocaleString()),
      row("Updated", new Date(c.updated_at).toLocaleString()),
      row("Password changed", `${new Date(c.last_password_change).toLocaleDateString()} (${c.days_since_change} days ago)`)),
    h("div", { class: "history" },
      h("h4", {}, `Password history (${hist.length})`),
      hist.length ? h("ul", {}, ...hist.map((x) => {
        const s = h("span", { class: "mono" }, "•".repeat(10));
        return h("li", {}, h("span", {}, `Changed ${fmtDate(x.changed_at)}`), s,
          h("div", { class: "cell-actions" },
            h("button", { class: "mini", onclick: (e) => { const on = s.textContent.startsWith("•"); s.textContent = on ? x.previous_password : "•".repeat(10); e.target.textContent = on ? "Hide" : "Show"; } }, "Show"),
            h("button", { class: "mini", onclick: async () => {
              $("detail-dialog").close();
              const ok = await confirmAction({ title: "Restore this older password?",
                text: `The password from before ${fmtDate(x.changed_at)} becomes current again. The current password is kept in the history.`,
                ok: "Restore", danger: false });
              if (!ok) return openDetail(c.credential_id);
              try { await Api.post(`/api/credentials/${c.credential_id}/history/${x.history_id}/restore`); toast("Older password restored"); refreshCurrent(); openDetail(c.credential_id); }
              catch (err) { toast(err.message, "error"); }
            } }, "Restore")));
      })) : h("p", { class: "muted" }, "This password hasn't been changed yet.")));
  $("detail-dialog").showModal();
}

$("detail-edit").addEventListener("click", () => { $("detail-dialog").close(); openCredentialForm(state.detailCred); });
$("detail-delete").addEventListener("click", () => { $("detail-dialog").close(); confirmDelete(state.detailCred); });

let confirmResolve = null;
function confirmAction({ title, text, ok = "Delete", danger = true }) {
  $("confirm-title").textContent = title;
  $("confirm-text").textContent = text;
  const btn = $("confirm-ok");
  btn.textContent = ok;
  btn.className = `btn ${danger ? "btn-danger" : "btn-primary"}`;
  $("confirm-dialog").showModal();
  return new Promise((resolve) => { confirmResolve = resolve; });
}
$("confirm-ok").addEventListener("click", () => {
  const r = confirmResolve; confirmResolve = null;
  $("confirm-dialog").close();
  r?.(true);
});
$("confirm-dialog").addEventListener("close", () => { const r = confirmResolve; confirmResolve = null; r?.(false); });

async function confirmDelete(c) {
  const ok = await confirmAction({ title: `Move ${c.website_name} to the Trash?`,
    text: "It disappears from the vault. You can restore it or delete it permanently from the Trash.", ok: "Move to Trash" });
  if (!ok) return;
  try { await Api.del(`/api/credentials/${c.credential_id}`); toast(`Moved ${c.website_name} to the Trash`); refreshCurrent(); }
  catch (e) { toast(e.message, "error"); }
}

/* ================================================================ generator */
function genOptions() {
  return {
    length: Number($("gen-length").value), uppercase: $("gen-upper").checked, lowercase: $("gen-lower").checked,
    digits: $("gen-digits").checked, symbols: $("gen-symbols").checked, exclude_ambiguous: $("gen-ambiguous").checked,
    count: Number($("gen-count").value),
  };
}

async function generate() {
  const o = genOptions();
  if (!o.uppercase && !o.lowercase && !o.digits && !o.symbols) {
    toast("Select at least one character type.", "error");
    return;
  }
  const g = await Api.post("/api/generator", o);
  state.generated = g.password;
  const box = $("gen-display");
  box.replaceChildren(...[...g.password].map((ch) =>
    /\d/.test(ch) ? h("span", { class: "d" }, ch) : /[A-Za-z]/.test(ch) ? ch : h("span", { class: "s" }, ch)));
  setMeter("gen-meter", "gen-meter-text", g.analysis);
  const c = g.composition;
  $("gen-composition").replaceChildren(
    h("span", {}, "Lowercase ", h("b", {}, c.lowercase)), h("span", {}, "Uppercase ", h("b", {}, c.uppercase)),
    h("span", {}, "Digits ", h("b", {}, c.digits)), h("span", {}, "Symbols ", h("b", {}, c.symbols)),
    h("span", {}, "Entropy ", h("b", {}, `${g.analysis.entropy_bits} bits`)));
  const more = g.passwords.slice(1);
  $("gen-more").hidden = more.length === 0;
  $("gen-list").replaceChildren(...more.map((x) => h("li", {},
    h("span", { class: "mono" }, x.password),
    h("span", { class: `pill ${x.analysis.label}` }, x.analysis.score),
    h("button", { class: "mini", type: "button", onclick: () => copyText(x.password, "Password") }, "Copy"),
    h("button", { class: "mini", type: "button", onclick: () => openCredentialForm(null, x.password) }, "Save"))));
}

loaders.generator = async () => { if (!state.generated) await generate(); };
$("gen-btn").addEventListener("click", () => generate().catch((e) => toast(e.message, "error")));
$("gen-copy").addEventListener("click", () => state.generated && copyText(state.generated, "Password"));
$("gen-use").addEventListener("click", () => state.generated && openCredentialForm(null, state.generated));
$("gen-length").addEventListener("input", (e) => { $("gen-length-out").textContent = e.target.value; });
$("gen-length").addEventListener("change", () => generate().catch((e) => toast(e.message, "error")));
$("gen-form").addEventListener("change", (e) => { if (e.target.type === "checkbox" || e.target.id === "gen-count") generate().catch((x) => toast(x.message, "error")); });

$("check-input").addEventListener("input", debounce(async (e) => {
  const v = e.target.value;
  if (!v) { setMeter("check-meter", "check-text", null); $("check-issues").replaceChildren(); return; }
  const a = await Api.post("/api/strength", { password: v });
  setMeter("check-meter", "check-text", a);
  $("check-issues").replaceChildren(...a.issues.map((i) => h("li", {}, i)));
}, 200));

/* ================================================================ analytics */
loaders.analytics = async () => {
  const [cat, str, ov] = await Promise.all([
    Api.get("/api/analytics/categories"), Api.get("/api/analytics/strength"), Api.get("/api/analytics/overview")]);
  const L = str.length;
  const tile = (v, label, cls = "") => h("div", { class: `stat ${cls}` }, h("b", {}, v ?? "–"), h("span", {}, label));
  $("an-tiles").replaceChildren(
    tile(str.strong, "Strong passwords", "good"),
    tile(str.moderate, "Moderate passwords", "warn"),
    tile(str.weak, "Weak passwords", str.weak ? "bad" : ""),
    tile(str.issues.reused, "Reused passwords", str.issues.reused ? "warn" : ""),
    tile(L.avg_password_length, "Average length (AVG)"),
    tile(`${L.min.shortest_password_length ?? "–"} / ${L.max.longest_password_length ?? "–"}`, "Shortest / longest (MIN / MAX)"),
    tile(cat.avg_per_category.avg_credentials_per_category, "Avg per category (AVG)"),
    tile(str.issues.total_issues, "Security issues (SUM)", str.issues.total_issues ? "bad" : ""),
    tile(str.favorites, "Favorites (COUNT … WHERE)", "good"),
    tile(str.needs_update, `Need update (${str.stale_days}+ days)`, str.needs_update ? "warn" : ""),
    tile(`${str.requirements.pct_meeting_requirements ?? 0}%`, "Meet all requirements"),
    tile(cat.per_category_counts.filter((c) => c.credentials > 0).sort((a, b) => b.credentials - a.credentials)[0]?.category_name ?? "–", "Most used category"),
  );
  const hist = ov.score_history;
  const oneDay = hist.length > 1 && new Date(hist[hist.length - 1].recorded_at) - new Date(hist[0].recorded_at) < 2 * 86400000;
  Charts.area("chart-an-score", hist.map((x) => ({
    label: oneDay ? new Date(x.recorded_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
                  : new Date(x.recorded_at).toLocaleDateString(undefined, { day: "numeric", month: "short" }),
    value: x.security_score })), { height: 200 });
  const req = str.requirements;
  Charts.donut("chart-an-req", [
    { label: "Meeting", value: req.meeting_requirements || 0, color: "#19c37d" },
    { label: "Not yet", value: (req.passwords || 0) - (req.meeting_requirements || 0), color: "#2d4038" }],
    { center: `${Math.round(req.pct_meeting_requirements || 0)}%`, centerLabel: "meet them" });
  Charts.bars("chart-an-category", cat.per_category_counts.map((c) => ({ label: c.category_name.slice(0, 11), value: c.credentials })));
  Charts.donut("chart-an-strength", str.distribution.map((s) => ({ label: s.strength_label, value: s.credentials, color: Charts.STRENGTH[s.strength_label] })));
  Charts.area("chart-an-month", ov.by_month.map((m) => ({ label: m.month, value: m.credentials_added })));
  Charts.hbars("chart-an-websites", ov.top_websites.slice(0, 8).map((w) => ({ label: w.website, value: w.credentials })));
  Charts.hbars("chart-an-catscore", cat.by_category.map((c) => ({ label: c.category_name, value: c.avg_score })),
    { max: 100, color: (d) => d.value >= 70 ? "#19c37d" : d.value >= 40 ? "#f2b544" : "#f0566a" });
  Charts.bars("chart-an-age", str.age_buckets.map((a) => ({ label: a.age_bucket.replace(/^\d\. /, "").replace(/ \(.*/, ""), value: a.credentials })),
    { color: (d, i) => ["#19c37d", "#f2b544", "#f0566a"][i] || "#19c37d" });
  const [tagList, act] = await Promise.all([Api.get("/api/tags"), Api.get("/api/activity?limit=1")]);
  Charts.hbars("chart-an-tags", tagList.slice(0, 10).map((t) => ({ label: t.tag_name, value: t.credentials })));
  const top = act.summary.slice(0, 6).map((a) => ({ label: ACTION_LABEL[a.action] || a.action, value: a.events }));
  const rest = act.summary.slice(6).reduce((n, a) => n + a.events, 0);
  Charts.donut("chart-an-activity", rest ? [...top, { label: "Other", value: rest, color: "#3a4a43" }] : top, { centerLabel: "events" });
  $("an-reused").replaceChildren(...(str.reused_groups.length
    ? str.reused_groups.map((g) => h("li", {}, h("span", {}, g.websites_sharing_a_password), h("span", { class: "pill reused" }, `${g.accounts} accounts`)))
    : [h("li", {}, "No reused passwords. Nice.")]));
};

$("reanalyze-btn").addEventListener("click", async (e) => {
  busy(e.target, true, "Analysing…");
  try { const r = await Api.post("/api/analytics/reanalyze"); toast(`Re-analysed ${r.reanalyzed} passwords`); await loaders.analytics(); }
  catch (x) { toast(x.message, "error"); }
  finally { busy(e.target, false); }
});

/* ================================================================ activity */
const ACTION_LABEL = {
  CREATE: "Added", UPDATE: "Edited", PASSWORD_CHANGE: "Password changed", DELETE: "Deleted",
  UNLOCK: "Unlocked", UNLOCK_FAILED: "Failed unlock", LOCK: "Locked", MASTER_PASSWORD_CHANGE: "Master password changed",
  COPY_USERNAME: "Username copied", COPY_PASSWORD: "Password copied", FAVORITE_ADD: "Favorite added",
  FAVORITE_REMOVE: "Favorite removed", TRASH: "Moved to Trash", RESTORE: "Restored", HISTORY_RESTORE: "History restored",
  NOTE_CREATE: "Note created", NOTE_UPDATE: "Note updated", NOTE_TRASH: "Note trashed", NOTE_RESTORE: "Note restored",
  NOTE_DELETE: "Note deleted", IMPORT: "Imported", EXPORT: "Exported", SETTINGS_CHANGE: "Settings changed",
  AUDIT_RESOLVE: "Finding resolved",
};

loaders.activity = async () => {
  const res = await Api.get("/api/activity" + Api.qs({
    action: $("activity-filter").value, q: $("activity-search").value.trim(),
    order: $("activity-order").value, page: state.actPage, page_size: 25 }));
  if (state.actPage > res.pages) { state.actPage = res.pages; return loaders.activity(); }
  const count = (k) => res.summary.find((x) => x.action === k)?.events || 0;
  const tile = (v, label, cls = "") => h("div", { class: `stat ${cls}` }, h("b", {}, v), h("span", {}, label));
  $("activity-tiles").replaceChildren(
    tile(res.summary.reduce((a, b) => a + b.events, 0), "Events logged"),
    tile(count("CREATE") + count("UPDATE") + count("TRASH") + count("DELETE"), "Password changes", "good"),
    tile(count("PASSWORD_CHANGE"), "Passwords rotated", "warn"),
    tile(count("UNLOCK_FAILED"), "Failed unlocks", count("UNLOCK_FAILED") ? "bad" : ""));
  $("activity-empty").hidden = res.events.length > 0;
  $("activity-body").replaceChildren(...res.events.map((ev) => h("tr", {},
    h("td", { title: new Date(ev.occurred_at).toLocaleString() }, `${fmtDate(ev.occurred_at)}, ${new Date(ev.occurred_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`),
    h("td", {}, h("span", { class: `ev ev-${ev.action}` }, ACTION_LABEL[ev.action] || ev.action)),
    h("td", {}, ev.website_name || "–"),
    h("td", { class: "muted" }, ev.details || ""))));
  $("act-page").textContent = `Page ${res.page} of ${res.pages} · ${res.total} events`;
  $("act-prev").disabled = res.page <= 1;
  $("act-next").disabled = res.page >= res.pages;
};
const reloadActivity = () => loaders.activity().catch((e) => toast(e.message, "error"));
["activity-filter", "activity-order"].forEach((id) => $(id).addEventListener("change", () => { state.actPage = 1; reloadActivity(); }));
$("activity-search").addEventListener("input", debounce(() => { state.actPage = 1; reloadActivity(); }, 250));
$("act-prev").addEventListener("click", () => { state.actPage = Math.max(1, state.actPage - 1); reloadActivity(); });
$("act-next").addEventListener("click", () => { state.actPage += 1; reloadActivity(); });

/* ================================================================ SQL lab */
const SQL_RE = new RegExp(
  "\\b(SELECT|FROM|WHERE|AND|OR|NOT|IN|IS|NULL|JOIN|INNER|LEFT|ON|GROUP BY|ORDER BY|HAVING|LIMIT|AS|CASE|WHEN|THEN|ELSE|END|WITH|DISTINCT|DESC|ASC|INTERVAL|ILIKE|LIKE|TRUE|FALSE|OVER|PARTITION BY|ROWS|BETWEEN|PRECEDING|CURRENT ROW|EXISTS|ANY|BIGINT|NUMERIC)\\b" +
  "|\\b(COUNT|SUM|AVG|MIN|MAX|ROUND|COALESCE|GREATEST|LEAST|date_trunc|to_char|to_date|lower|string_agg|now|LAG|RANK|DENSE_RANK|ROW_NUMBER|NTILE|PERCENT_RANK|array_agg|cardinality|string_to_array|vault_security_score)(?=\\()" +
  "|(%\\(\\w+\\)s)", "g");

function highlightSQL(sql) {
  // Builds highlighted nodes with textContent only (no innerHTML).
  const frag = document.createDocumentFragment();
  let last = 0, m;
  SQL_RE.lastIndex = 0;
  while ((m = SQL_RE.exec(sql))) {
    frag.append(sql.slice(last, m.index));
    frag.append(h("span", { class: m[1] ? "kw" : m[2] ? "fn" : "pm" }, m[0]));
    last = m.index + m[0].length;
  }
  frag.append(sql.slice(last));
  return frag;
}

loaders.sql = async () => {
  if (!state.sqlCatalogue) {
    state.sqlCatalogue = await Api.get("/api/sql/queries");
    const list = $("sql-list");
    let group = null;
    state.sqlCatalogue.forEach((q) => {
      if (q.group !== group) { group = q.group; list.appendChild(h("h4", {}, group)); }
      list.appendChild(h("button", { type: "button", dataset: { key: q.key } }, q.title));
    });
    list.addEventListener("click", (e) => {
      const b = e.target.closest("button[data-key]");
      if (b) runSql(b.dataset.key);
    });
  }
  if (state.sqlMode === "custom") openEditor(); else runSql(state.sqlKey || state.sqlCatalogue[0].key);
};

function renderResult(res) {
  const table = $("sql-result");
  table.replaceChildren(
    h("thead", {}, h("tr", {}, ...res.columns.map((c) => h("th", {}, c)))),
    h("tbody", {}, ...(res.rows.length ? res.rows.map((r) => h("tr", {}, ...r.map((v) =>
      h("td", {}, v === null ? "NULL" : typeof v === "string" && /^\d{4}-\d\d-\d\dT/.test(v) ? new Date(v).toLocaleString() : String(v))))) :
      [h("tr", {}, h("td", { colspan: res.columns.length || 1, class: "muted" }, "(0 rows)"))])));
  $("sql-meta").textContent = `${res.row_count} row${res.row_count === 1 ? "" : "s"} returned${res.truncated ? " (first 500 shown)" : ""} · ${res.elapsed_ms} ms` +
    (res.sandbox ? ` · sandbox: ${res.sandbox}` : "");
}

async function openEditor() {
  state.sqlMode = "custom";
  document.querySelectorAll("#sql-list button").forEach((b) => b.classList.remove("active"));
  $("sql-title").textContent = "Write your own SELECT";
  $("sql-explain").textContent = "Validated as a single read-only SELECT, then run in a READ ONLY transaction as the PostgreSQL role wordhoard_sqllab, which can read only the views below. They have no encrypted columns, so decrypted passwords and keys can't be reached.";
  $("sql-editor-box").hidden = false;
  $("sql-params").replaceChildren();
  $("sql-code").hidden = true;
  $("sql-meta").textContent = "";
  $("sql-result").replaceChildren();
  if (!$("sql-schema").childElementCount) {
    const sch = await Api.get("/api/sql/schema");
    $("sql-schema").replaceChildren(...sch.map((t) => h("div", {}, h("b", {}, t.table), ` (${t.columns})`)));
  }
}
$("sql-open-editor").addEventListener("click", () => openEditor().catch((e) => toast(e.message, "error")));
$("sql-run-custom").addEventListener("click", async (e) => {
  busy(e.target, true, "Running…");
  try { renderResult(await Api.post("/api/sql/custom", { sql: $("sql-editor").value })); }
  catch (err) {
    $("sql-meta").textContent = "";
    $("sql-result").replaceChildren(h("tbody", {}, h("tr", {}, h("td", { class: "form-error" }, err.message))));
  } finally { busy(e.target, false); }
});

async function runSql(key, params) {
  state.sqlKey = key;
  state.sqlMode = "predefined";
  $("sql-editor-box").hidden = true;
  $("sql-code").hidden = false;
  const q = state.sqlCatalogue.find((x) => x.key === key);
  document.querySelectorAll("#sql-list button").forEach((b) => b.classList.toggle("active", b.dataset.key === key));
  $("sql-title").textContent = q.title;
  $("sql-explain").textContent = q.explain || "";
  const values = params || q.params;
  const pbox = $("sql-params");
  pbox.replaceChildren(...Object.entries(values).map(([k, v]) =>
    h("div", {}, h("label", { for: `p-${k}` }, k.replace(/_/g, " ")), h("input", { id: `p-${k}`, name: k, value: v }))));
  if (Object.keys(values).length) {
    pbox.appendChild(h("button", { class: "btn btn-primary", type: "button", onclick: () => {
      const p = {}; pbox.querySelectorAll("input").forEach((i) => { p[i.name] = i.value; }); runSql(key, p);
    } }, "Run query"));
  }
  $("sql-code").replaceChildren(highlightSQL(q.sql));
  const table = $("sql-result");
  try {
    renderResult(await Api.get(`/api/sql/run/${key}` + Api.qs(values)));
  } catch (e) {
    $("sql-meta").textContent = "";
    table.replaceChildren(h("tbody", {}, h("tr", {}, h("td", { class: "form-error" }, e.message))));
  }
}

/* ================================================================ settings */
loaders.settings = async () => {
  const [s, hres, legacy] = await Promise.all([Api.get("/api/settings"), Api.get("/api/health"), Api.get("/api/legacy/status")]);
  $("autolock").value = String(s.auto_lock_minutes);
  if (!$("autolock").value) $("autolock").value = "10";
  state.autoLock = s.auto_lock_minutes;
  $("pref-stale").value = s.stale_days;
  $("pref-length").value = s.default_length;
  $("pref-theme").value = s.theme;
  renderDb(hres);
  $("app-info").replaceChildren(
    h("dt", {}, "Version"), h("dd", {}, hres.version),
    h("dt", {}, "Vault owner"), h("dd", {}, s.username),
    h("dt", {}, "Created"), h("dd", {}, fmtDate(s.created_at)),
    h("dt", {}, "Master changed"), h("dd", {}, fmtDate(s.password_changed_at)),
    h("dt", {}, "Hashing"), h("dd", {}, "Argon2id (64 MiB, t=3, p=4)"),
    h("dt", {}, "Encryption"), h("dd", {}, "AES-256-GCM, per-field"));
  $("legacy-panel").hidden = !legacy.exists || !legacy.rows;
  $("legacy-text").textContent = `Found ${legacy.rows} row${legacy.rows === 1 ? "" : "s"} in the old plaintext PASSWORDS table from the first version of this project. Import them into the encrypted vault; the old table is left unchanged so you can drop it yourself afterwards.`;
};

function renderDb(hres) {
  const d = hres.database;
  $("db-info").replaceChildren(
    h("dt", {}, "Status"), h("dd", {}, h("span", { class: hres.database_connected ? "ok-dot" : "bad-dot" }), hres.database_connected ? "Connected" : "Not connected"),
    ...(hres.database_connected ? [
      h("dt", {}, "Database"), h("dd", {}, d.database),
      h("dt", {}, "PostgreSQL"), h("dd", {}, d.server_version),
      h("dt", {}, "Tables"), h("dd", {}, d.public_tables)] : [h("dt", {}, "Error"), h("dd", {}, d.error)]));
}

$("db-refresh").addEventListener("click", async () => { renderDb(await Api.get("/api/health")); toast("Connection checked"); });

$("lock-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const r = await Api.put("/api/settings", { auto_lock_minutes: Number($("autolock").value) });
    state.autoLock = r.auto_lock_minutes;
    toast(r.auto_lock_minutes === 0 ? "Automatic locking is off. The vault still locks when the server restarts."
      : `The vault now locks after ${r.auto_lock_minutes} minute${r.auto_lock_minutes > 1 ? "s" : ""} without activity`);
  } catch (x) { toast(x.message, "error"); }
});

$("new-pw").addEventListener("input", debounce(async (e) => {
  setMeter("new-pw-meter", null, e.target.value ? await Api.post("/api/strength", { password: e.target.value }) : null);
}, 200));

$("master-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("master-error");
  err.textContent = "";
  const cur = $("cur-pw").value, nw = $("new-pw").value;
  if (!cur || !nw) return (err.textContent = "Fill in all three fields.");
  if (nw.length < 10) return (err.textContent = "The new master password needs at least 10 characters.");
  if (nw !== $("new-pw2").value) return (err.textContent = "The new passwords don't match.");
  const btn = e.target.querySelector("button[type=submit]");
  busy(btn, true, "Re-wrapping key…");
  try {
    await Api.post("/api/auth/change-master", { current_password: cur, new_password: nw });
    e.target.reset();
    setMeter("new-pw-meter", null, null);
    toast("Master password changed. Use the new one next time you unlock.");
  } catch (x) { err.textContent = x.message; }
  finally { busy(btn, false); }
});

$("legacy-import").addEventListener("click", async (e) => {
  busy(e.target, true, "Importing…");
  try {
    const r = await Api.post("/api/legacy/import");
    toast(`Imported ${r.imported} password${r.imported === 1 ? "" : "s"}${r.skipped ? `, skipped ${r.skipped} (already imported or incomplete)` : ""}`);
  } catch (x) { toast(x.message, "error"); }
  finally { busy(e.target, false); }
});

/* ================================================================ boot */
(async function boot() {
  buildDial();
  const dbOk = await showDbStatus();
  let st;
  try { st = await Api.get("/api/auth/status"); }
  catch (e) {
    $("unlock-error").textContent = dbOk ? e.message : "PostgreSQL isn't reachable. Start it, check .env, then reload this page.";
    $("unlock-btn").disabled = !dbOk;
    return;
  }
  if (st.setup_required) {
    $("setup-form").hidden = false;
    $("unlock-form").hidden = true;
    $("lock-sub").textContent = "Set up your encrypted vault.";
    $("setup-username").focus();
    return;
  }
  try { $("unlock-username").value = localStorage.getItem("wh_last_user") || ""; } catch { /* ignore */ }
  if (st.unlocked) { await enterApp(st.username, st.auto_lock_minutes); return; }
  showLock();
  $("unlock-error").textContent = "";
})();


/* ================================================================ preferences */
$("pref-theme").addEventListener("change", (e) => applyTheme(e.target.value));
$("prefs-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const stale = Number($("pref-stale").value), len = Number($("pref-length").value);
  if (!(stale >= 30 && stale <= 730)) return toast("Reminder age must be between 30 and 730 days.", "error");
  if (!(len >= 8 && len <= 64)) return toast("Default length must be between 8 and 64.", "error");
  try {
    const r = await Api.put("/api/settings", { stale_days: stale, default_length: len, theme: $("pref-theme").value });
    state.prefs = { stale_days: r.stale_days, default_length: r.default_length, theme: r.theme };
    applyTheme(r.theme);
    $("gen-length").value = r.default_length; $("gen-length-out").textContent = r.default_length;
    toast("Preferences saved");
  } catch (x) { toast(x.message, "error"); }
});

/* ================================================================ favorites */
loaders.favorites = async () => {
  const [sort, order] = $("fav-sort").value.split(":");
  const items = await Api.get("/api/credentials" + Api.qs({ favorites_only: true, search: $("fav-search").value.trim(), sort, order }));
  $("fav-count").textContent = `${items.length} favorite${items.length === 1 ? "" : "s"}`;
  $("fav-empty").hidden = items.length > 0;
  $("fav-grid").replaceChildren(...items.map((c) => h("div", { class: "card" },
    h("div", { class: "card-head" },
      h("h4", {}, c.website_name),
      h("button", { class: "star on", "aria-label": `Remove ${c.website_name} from favorites`, onclick: async () => {
        await Api.patch(`/api/credentials/${c.credential_id}/favorite`, { is_favorite: false });
        toast(`Removed ${c.website_name} from favorites`); loaders.favorites();
      } }, "★")),
    h("div", { class: "sub" }, c.username || "no username"),
    h("div", {}, h("span", { class: `pill ${c.strength_label}` }, c.strength_label), " ", h("span", { class: "tag" }, c.category_name)),
    h("div", { class: "cell-actions" },
      c.username ? h("button", { class: "mini", onclick: () => copyText(c.username, "Username", c.credential_id) }, "Copy user") : null,
      h("button", { class: "mini", onclick: async () => copyText((await Api.get(`/api/credentials/${c.credential_id}`)).password, "Password", c.credential_id) }, "Copy pass"),
      c.website_url ? h("a", { class: "mini", href: c.website_url, target: "_blank", rel: "noopener noreferrer" }, "Open site") : null,
      h("button", { class: "mini", onclick: () => openDetail(c.credential_id) }, "Details")))));
};
$("fav-search").addEventListener("input", debounce(() => loaders.favorites().catch((e) => toast(e.message, "error")), 220));
$("fav-sort").addEventListener("change", () => loaders.favorites().catch((e) => toast(e.message, "error")));

/* ================================================================ secure notes */
let noteCats = [];
let editingNote = null;
async function loadNoteCats() {
  noteCats = await Api.get("/api/note-categories");
  const keep = $("note-cat-filter").value;
  $("note-cat-filter").replaceChildren(h("option", { value: "" }, "All categories"),
    ...noteCats.map((c) => h("option", { value: c.category_id }, `${c.category_name} (${c.notes})`)));
  $("note-cat-filter").value = keep;
  $("n-category").replaceChildren(...noteCats.map((c) => h("option", { value: c.category_id }, c.category_name)));
}
loaders.notes = async () => {
  await loadNoteCats();
  const items = await Api.get("/api/notes" + Api.qs({ search: $("note-search").value.trim(),
    category_id: $("note-cat-filter").value, sort: $("note-sort").value }));
  const filtered = $("note-search").value.trim() || $("note-cat-filter").value;
  $("note-empty").hidden = items.length > 0;
  $("note-empty").textContent = filtered ? "No notes match." : "No secure notes yet. Click New note to add recovery codes, Wi-Fi keys or other secrets.";
  $("note-grid").replaceChildren(...items.map((n) => h("div", { class: "card note-card", tabindex: "0", role: "button",
    onclick: () => openNote(n.note_id), onkeydown: (e) => { if (e.key === "Enter") openNote(n.note_id); } },
    h("span", { class: "note-cat" }, n.category_name),
    h("div", { class: "card-head" }, h("h4", {}, n.title)),
    h("div", { class: "sub" }, "•••••• encrypted"),
    h("div", { class: "sub" }, `Updated ${relTime(n.updated_at)}`))));
};
async function openNote(id) {
  if (!noteCats.length) await loadNoteCats();
  editingNote = id;
  $("note-error").textContent = "";
  if (id) {
    const n = await Api.get(`/api/notes/${id}`);
    $("note-dialog-title").textContent = n.title;
    $("n-title").value = n.title; $("n-category").value = n.category_id; $("n-content").value = n.content;
    $("n-meta").textContent = `Created ${new Date(n.created_at).toLocaleString()} · updated ${new Date(n.updated_at).toLocaleString()}`;
  } else {
    $("note-dialog-title").textContent = "New secure note";
    $("note-form").reset();
    $("n-meta").textContent = "";
  }
  $("note-delete").hidden = !id;
  $("note-copy").hidden = !id;
  $("note-dialog").showModal();
}
$("note-new").addEventListener("click", () => openNote(null));
["note-cat-filter", "note-sort"].forEach((id) => $(id).addEventListener("change", () => loaders.notes().catch((e) => toast(e.message, "error"))));
$("note-search").addEventListener("input", debounce(() => loaders.notes().catch((e) => toast(e.message, "error")), 220));
$("note-copy").addEventListener("click", () => copyText($("n-content").value, "Note"));
$("note-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const body = { title: $("n-title").value.trim(), category_id: Number($("n-category").value), content: $("n-content").value };
  if (!body.title) return ($("note-error").textContent = "Title is required.");
  if (!body.content.trim()) return ($("note-error").textContent = "Content is required.");
  try {
    if (editingNote) await Api.put(`/api/notes/${editingNote}`, body);
    else await Api.post("/api/notes", body);
    $("note-dialog").close();
    toast(editingNote ? "Note saved" : "Note created and encrypted");
    loaders.notes();
  } catch (x) { $("note-error").textContent = x.message; }
});
$("note-delete").addEventListener("click", async () => {
  const id = editingNote, title = $("n-title").value;
  $("note-dialog").close();
  if (!(await confirmAction({ title: `Move “${title}” to the Trash?`, text: "You can restore it from the Trash.", ok: "Move to Trash" }))) return;
  await Api.del(`/api/notes/${id}`);
  toast("Note moved to the Trash");
  loaders.notes();
});

/* ================================================================ security audit */
let auditLoadedTypes = false;
loaders.audit = async () => {
  const [sort, order] = $("audit-sort").value.split(":");
  const [res, rem] = await Promise.all([
    Api.get("/api/audit" + Api.qs({ status: $("audit-status").value, issue_type: $("audit-type").value,
      severity: $("audit-severity").value, sort, order })),
    Api.get("/api/audit/reminders")]);
  if (!auditLoadedTypes) {
    $("audit-type").replaceChildren(h("option", { value: "" }, "All issue types"),
      ...res.issue_types.map((t) => h("option", { value: t.issue_type }, t.label)));
    auditLoadedTypes = true;
  }
  const sev = (k) => res.by_severity.find((x) => x.severity === k)?.findings || 0;
  const tile = (v, label, cls = "") => h("div", { class: `stat ${cls}` }, h("b", {}, v), h("span", {}, label));
  $("audit-tiles").replaceChildren(
    tile(res.open, "Open findings", res.open ? "bad" : "good"),
    tile(sev("Critical"), "Critical", sev("Critical") ? "crit" : ""), tile(sev("High"), "High", sev("High") ? "bad" : ""),
    tile(sev("Medium"), "Medium", sev("Medium") ? "warn" : ""), tile(sev("Low"), "Low"));
  $("audit-empty").hidden = res.findings.length > 0;
  $("audit-empty").textContent = $("audit-status").value === "open" ? "No open findings. Your vault passes every check." : "Nothing here.";
  $("audit-body").replaceChildren(...res.findings.map((f) => h("tr", { class: f.resolved_at ? "resolved-row" : "" },
    h("td", {}, f.label),
    h("td", { class: "site" }, h("a", { href: "#", onclick: (e) => { e.preventDefault(); openDetail(f.credential_id); } }, f.website_name)),
    h("td", {}, h("span", { class: `sev sev-${f.severity}` }, f.severity)),
    h("td", { title: new Date(f.detected_at).toLocaleString() }, fmtDate(f.detected_at)),
    h("td", {}, f.resolved_at ? `${f.resolution === "fixed" ? "Fixed" : "Dismissed"} ${fmtDate(f.resolved_at)}` : f.recommended_action),
    h("td", {}, h("div", { class: "cell-actions" },
      f.resolved_at
        ? h("button", { class: "mini", onclick: () => auditAction(f.audit_id, "reopen") }, "Reopen")
        : h("button", { class: "mini", onclick: () => auditAction(f.audit_id, "resolve") }, "Mark resolved"),
      h("button", { class: "mini", onclick: async () => openCredentialForm(await Api.get(`/api/credentials/${f.credential_id}`)) }, "Edit"))))));
  $("reminder-title").textContent = `Password-age reminders (older than ${rem.stale_days} days)`;
  $("reminder-body").replaceChildren(...(rem.items.length ? rem.items.map((r) => h("tr", {},
    h("td", { class: "site" }, r.website_name), h("td", { class: "tag" }, r.category_name),
    h("td", {}, fmtDate(r.last_password_change)), h("td", {}, h("b", {}, r.days_since_change)),
    h("td", {}, h("button", { class: "mini", onclick: async () => openCredentialForm(await Api.get(`/api/credentials/${r.credential_id}`)) }, "Change password"))))
    : [h("tr", {}, h("td", { colspan: 5, class: "muted" }, "Every password was changed recently."))]));
};
async function auditAction(id, what) {
  try { await Api.post(`/api/audit/${id}/${what}`); toast(what === "resolve" ? "Marked as resolved" : "Finding reopened"); loaders.audit(); }
  catch (e) { toast(e.message, "error"); }
}
["audit-status", "audit-type", "audit-severity", "audit-sort"].forEach((id) =>
  $(id).addEventListener("change", () => loaders.audit().catch((e) => toast(e.message, "error"))));

/* ================================================================ trash */
loaders.trash = async () => {
  const t = await Api.get("/api/trash");
  const row = (name, cat, when, restore, purge) => h("tr", {},
    h("td", { class: "site" }, name), h("td", { class: "tag" }, cat), h("td", {}, `${fmtDate(when)} (${relTime(when)})`),
    h("td", {}, h("div", { class: "cell-actions" },
      h("button", { class: "mini", onclick: restore }, "Restore"),
      h("button", { class: "mini", onclick: purge }, "Delete forever"))));
  const empty = (txt) => [h("tr", {}, h("td", { colspan: 4, class: "muted" }, txt))];
  $("trash-creds").replaceChildren(...(t.credentials.length ? t.credentials.map((c) => row(c.website_name, c.category_name, c.deleted_at,
    async () => { await Api.post(`/api/trash/credentials/${c.credential_id}/restore`); toast(`Restored ${c.website_name}`); loaders.trash(); },
    async () => {
      if (!(await confirmAction({ title: `Delete ${c.website_name} forever?`, text: "The password, its history and its tags are removed permanently. This can't be undone.", ok: "Delete forever" }))) return;
      await Api.del(`/api/trash/credentials/${c.credential_id}`); toast("Deleted permanently"); loaders.trash();
    })) : empty("No passwords in the Trash.")));
  $("trash-notes").replaceChildren(...(t.notes.length ? t.notes.map((n) => row(n.title, n.category_name, n.deleted_at,
    async () => { await Api.post(`/api/trash/notes/${n.note_id}/restore`); toast(`Restored ${n.title}`); loaders.trash(); },
    async () => {
      if (!(await confirmAction({ title: `Delete “${n.title}” forever?`, text: "The note is removed permanently. This can't be undone.", ok: "Delete forever" }))) return;
      await Api.del(`/api/trash/notes/${n.note_id}`); toast("Deleted permanently"); loaders.trash();
    })) : empty("No notes in the Trash.")));
  $("trash-empty").disabled = !t.credentials.length && !t.notes.length;
};
$("trash-empty").addEventListener("click", async () => {
  if (!(await confirmAction({ title: "Empty the Trash?", text: "Everything in the Trash is deleted permanently. This can't be undone.", ok: "Empty Trash" }))) return;
  try { const r = await Api.del("/api/trash?confirm=true"); toast(`Deleted ${r.deleted_credentials} passwords and ${r.deleted_notes} notes`); loaders.trash(); }
  catch (e) { toast(e.message, "error"); }
});

/* ================================================================ import / export */
let csvText = null;
loaders.transfer = async () => {};
$("csv-preview").addEventListener("click", async (e) => {
  const f = $("csv-file").files[0];
  if (!f) return toast("Choose a CSV file first.", "error");
  if (f.size > 2_000_000) return toast("The file is larger than 2 MB.", "error");
  csvText = await f.text();
  busy(e.target, true, "Checking…");
  try {
    const r = await Api.post("/api/import/preview", { csv: csvText });
    $("csv-result").hidden = false;
    $("csv-confirm").checked = false;
    $("csv-summary").textContent = `${r.summary.total} rows: ${r.summary.valid} ready to import, ${r.summary.rejected} rejected.`;
    $("csv-body").replaceChildren(...r.rows.map((x) => h("tr", {},
      h("td", {}, x.line), h("td", {}, x.website_name || "–"), h("td", {}, x.username || "–"),
      h("td", { class: "mono" }, x.password_length ? "•".repeat(Math.min(10, x.password_length)) : "–"),
      h("td", {}, x.category),
      h("td", { class: x.status === "ok" ? "" : "bad" }, x.status === "ok" ? "Ready" : `Rejected: ${x.reasons.join(", ")}`))));
    $("csv-commit").disabled = r.summary.valid === 0;
  } catch (x) { $("csv-result").hidden = true; toast(x.message, "error"); }
  finally { busy(e.target, false); }
});
$("csv-commit").addEventListener("click", async (e) => {
  if (!$("csv-confirm").checked) return toast("Tick the confirmation box first.", "error");
  busy(e.target, true, "Importing…");
  try {
    const r = await Api.post("/api/import/commit", { csv: csvText, confirm: true });
    toast(`Imported ${r.summary.valid} passwords${r.summary.rejected ? `, rejected ${r.summary.rejected}` : ""}`);
    $("csv-result").hidden = true; $("csv-file").value = ""; csvText = null;
    loadTags().catch(() => {});
  } catch (x) { toast(x.message, "error"); }
  finally { busy(e.target, false); }
});
$("export-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("exp-error"); err.textContent = "";
  const p1 = $("exp-pass").value;
  if (p1.length < 10) return (err.textContent = "Use a passphrase of at least 10 characters.");
  if (p1 !== $("exp-pass2").value) return (err.textContent = "The passphrases don't match.");
  if (!$("exp-confirm").checked) return (err.textContent = "Tick the confirmation box first.");
  const btn = e.target.querySelector("button[type=submit]");
  busy(btn, true, "Encrypting…");
  try {
    const res = await fetch("/api/export", { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json" }, body: JSON.stringify({ passphrase: p1, confirm: true }) });
    if (!res.ok) throw new Error(Api.message(await res.json()) || "Export failed");
    const blob = await res.blob();
    const name = (res.headers.get("Content-Disposition") || "").match(/filename="([^"]+)"/)?.[1] || "wordhoard.whbackup";
    const a = h("a", { href: URL.createObjectURL(blob), download: name });
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
    e.target.reset();
    toast(`Downloaded ${name}`);
  } catch (x) { err.textContent = x.message; }
  finally { busy(btn, false); }
});
$("restore-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("restore-error"); err.textContent = "";
  const f = $("restore-file").files[0];
  if (!f) return (err.textContent = "Choose a .whbackup file.");
  if (!$("restore-pass").value) return (err.textContent = "Enter the backup passphrase.");
  if (!$("restore-confirm").checked) return (err.textContent = "Tick the confirmation box first.");
  const btn = e.target.querySelector("button[type=submit]");
  busy(btn, true, "Decrypting…");
  try {
    const r = await Api.post("/api/import/backup", { backup: await f.text(), passphrase: $("restore-pass").value, confirm: true });
    toast(`Restored ${r.added} passwords and ${r.notes_added} notes (${r.skipped} already present)`);
    e.target.reset();
  } catch (x) { err.textContent = x.message; }
  finally { busy(btn, false); }
});
