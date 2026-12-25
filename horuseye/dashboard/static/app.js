"use strict";
/* HorusEye dashboard. No libraries and no outside requests. Names from the
   directory are untrusted: they only ever enter the page as text nodes. */

// ── Small helpers ───────────────────────────────────────────────────────────
const $ = (s, r = document) => r.querySelector(s);
function h(tag, attrs, ...kids) {
  const [name, ...cls] = tag.split(".");
  const el = document.createElement(name || "div");
  if (cls.length) el.className = cls.join(" ");
  if (attrs && (typeof attrs !== "object" || attrs instanceof Node || Array.isArray(attrs))) { kids.unshift(attrs); attrs = null; }
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "style") el.style.cssText = v;
    else if (k === "value") el.value = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...kids.flat(9).filter(x => x !== null && x !== undefined && x !== false).map(x => x instanceof Node ? x : String(x)));
  return el;
}
const fmt = n => Number(n || 0).toLocaleString("en-US");
const plural = (n, w, many) => `${fmt(n)} ${n === 1 ? w : many || w + "s"}`;
function put(el, ...kids) { el.replaceChildren(...kids.flat(9).filter(x => x !== null && x !== undefined && x !== false).map(x => x instanceof Node ? x : String(x))); return el; }
let toastT;
function toast(msg) { const t = $("#toast"); t.textContent = msg; t.classList.add("on"); clearTimeout(toastT); toastT = setTimeout(() => t.classList.remove("on"), 3200); }
function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }
const store = { get(k, d) { try { return JSON.parse(localStorage.getItem("horuseye." + k)) ?? d; } catch { return d; } },
  set(k, v) { try { localStorage.setItem("horuseye." + k, JSON.stringify(v)); } catch { /* private mode */ } } };

async function call(path, body) {
  let r;
  try {
    r = await fetch("/api/" + path, body === undefined ? {} : { method: "POST", headers: { "X-HorusEye": "1", "Content-Type": "application/json" }, body: JSON.stringify(body) });
  } catch { throw new Error("The dashboard isn't running any more. Start it again with: horuseye dashboard"); }
  const doc = await r.json().catch(() => ({ error: "The dashboard gave an unexpected answer." }));
  if (!r.ok) throw new Error(doc.error || "Something went wrong.");
  return doc;
}
const qs = o => Object.entries(o).filter(([, v]) => v !== undefined && v !== "").map(([k, v]) => k + "=" + encodeURIComponent(v)).join("&");
const get = (what, params = {}) => call(what + "?" + qs({ c: S.c, ...params }));
const send = (what, body = {}) => call(what, { c: S.c, ...body });

// ── Icons ───────────────────────────────────────────────────────────────────
const SVG = "http://www.w3.org/2000/svg";
const GLYPH = {
  user: "M12 12a4.5 4.5 0 1 0 0-9 4.5 4.5 0 0 0 0 9zm-8 9c0-4.4 3.6-7 8-7s8 2.6 8 7z",
  group: "M8.5 11a3.7 3.7 0 1 0 0-7.4 3.7 3.7 0 0 0 0 7.4zM1.5 20c0-4 3-6.5 7-6.5s7 2.500 7 6.500zM16 11.200a3.200 3.200 0 1 0-1.200-6.200 5.500 5.500 0 0 1 0 5.900c.4.200.8.300 1.200.300zM17.500 20H23c0-3.600-2.500-6-5.800-6.200a8 8 0 0 1 .3 6.200z",
  computer: "M3 4h18v12H3zM5 6v8h14V6zM9 18h6v1.500h2V21H7v-1.500h2z",
  domain: "M12 2 3 7v2h18V7zM5 11h3v7H5zM10.500 11h3v7h-3zM16 11h3v7h-3zM3 20h18v2H3z",
  gpo: "M5 2h10l4 4v16H5zM8 9v2h8V9zM8 13v2h8v-2zM8 17v2h5v-2z",
  ou: "M2 5h8l2 2.500h10V20H2z",
  template: "M3 4h18v12h-7v6l-2.500-2L9 22v-6H3zM6 7v2h12V7zM6 11v2h7v-2z",
  other: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z",
};
GLYPH.ca = GLYPH.template;
const KIND = { user: "User", group: "Group", computer: "Computer", domain: "Domain", gpo: "Policy", ou: "OU", template: "Certificate template", ca: "Certificate authority", other: "Object" };
const kcolor = k => `--k-${k === "template" || k === "ca" ? "cert" : KIND[k] ? k : "other"}`;
function svg(d, line) {
  const s = document.createElementNS(SVG, "svg"); s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(SVG, "path"); p.setAttribute("d", d);
  if (line) { p.setAttribute("fill", "none"); p.setAttribute("stroke", "currentColor"); p.setAttribute("stroke-width", "1.9"); p.setAttribute("stroke-linecap", "round"); p.setAttribute("stroke-linejoin", "round"); }
  s.append(p); return s;
}
const icon = k => h("span.ic", { style: `background:var(${kcolor(k)})`, title: KIND[k] || "Object" }, svg(GLYPH[k] || GLYPH.other));
const NAV = [
  ["overview", "Overview", "M4 13h6V4H4zM14 20h6v-9h-6zM4 20h6v-3H4zM14 7h6V4h-6z"],
  ["explore", "Explore", "M6 8a2.500 2.500 0 1 0 0-5 2.500 2.500 0 0 0 0 5zM18 12a2.500 2.500 0 1 0 0-5 2.500 2.500 0 0 0 0 5zM8 21a2.500 2.500 0 1 0 0-5 2.500 2.500 0 0 0 0 5zM8.300 6.500l7.300 2.300M16.200 11.400l-6.300 5.500"],
  ["people", "Users & groups", "M9 11a3.500 3.500 0 1 0 0-7 3.500 3.500 0 0 0 0 7zM2.500 20c0-3.700 2.900-6 6.500-6s6.500 2.300 6.500 6M16 4.500a3.200 3.200 0 0 1 0 6.200M18 14.500c2.200.700 3.500 2.700 3.500 5.500"],
  ["findings", "Findings", "M12 9v4M12 16.500v.1M10.300 4 2.500 18a2 2 0 0 0 1.700 3h15.600a2 2 0 0 0 1.700-3L13.700 4a2 2 0 0 0-3.400 0z"],
  ["fix", "Fix plan", "M9 11l3 3 8-9M20 12v7a1.500 1.500 0 0 1-1.500 1.500h-13A1.500 1.500 0 0 1 4 19V6a1.500 1.500 0 0 1 1.500-1.500H15"],
  ["progress", "Progress", "M4 4v16h16M7 15l4-5 3 3 5-7"],
  ["data", "Data", "M4 6c0-1.700 3.600-3 8-3s8 1.300 8 3-3.600 3-8 3-8-1.300-8-3zM4 6v12c0 1.700 3.600 3 8 3s8-1.300 8-3V6M4 12c0 1.700 3.600 3 8 3s8-1.300 8-3"],
];
function eye() {
  const s = document.createElementNS(SVG, "svg"); s.setAttribute("viewBox", "0 0 64 44"); s.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(SVG, "path"); p.setAttribute("d", "M4 18C16 4 44 4 60 18M8 20c12 14 34 14 46 0M30 31v11M38 30c2 8 10 12 17 8");
  for (const [k, v] of [["fill", "none"], ["stroke", "currentColor"], ["stroke-width", "3.6"], ["stroke-linecap", "round"]]) p.setAttribute(k, v);
  const c = document.createElementNS(SVG, "circle"); for (const [k, v] of [["cx", 32], ["cy", 18], ["r", 6.5], ["fill", "currentColor"]]) c.setAttribute(k, v);
  s.append(p, c); return s;
}

// ── State and routing ───────────────────────────────────────────────────────
const S = { c: "", meta: null, state: null, overview: null, cuts: new Set(), cracked: new Set() };
const X = { view: null, tab: "ask", mode: "graph", from: null, to: null, skip: new Set(), remote: false, sel: null, title: "", cond: { kind: "user", where: [] } };
const P = { kind: "user", q: "", only: "", sort: "", dir: 1, sel: "" };
const F = { q: "", sev: "", status: "", quick: false, sel: "" };
let seq = 0;

function setTheme(t) { document.documentElement.dataset.theme = t; store.set("theme", t); if (G.live) G.live.draw(); }

async function boot() {
  document.documentElement.dataset.theme = store.get("theme", matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
  try { S.state = await call("state"); } catch (e) { return put($("#app"), h("div.welcome", h("div.note.error", e.message))); }
  const want = store.get("c", ""), ready = S.state.collections.filter(c => c.state === "ready");
  const pick = ready.find(c => c.id === want) || ready[0];
  if (pick) { S.c = pick.id; S.meta = pick; }
  addEventListener("hashchange", route);
  route();
}
async function refreshState() { S.state = await call("state"); S.meta = S.state.collections.find(c => c.id === S.c) || null; if (!S.meta) S.c = ""; }
function open(cid, page = "overview") {
  S.c = cid; S.meta = S.state.collections.find(c => c.id === cid); store.set("c", cid);
  S.overview = null; S.cuts.clear(); S.cracked.clear(); X.view = null; X.from = X.to = X.sel = null; F.sel = P.sel = "";
  if (location.hash === "#/" + page) route(); else location.hash = "#/" + page;
}
const page = () => (location.hash.replace(/^#\//, "").split("?")[0] || "overview");
function go(p) { if (page() === p) route(); else location.hash = "#/" + p; }

async function route() {
  const my = ++seq; G.live = null;
  if (!S.c) return welcome();
  const p = NAV.some(n => n[0] === page()) ? page() : "overview";
  const main = shell(p);
  put(main, h("div.page", busy("Loading")));
  try {
    if (!S.overview) S.overview = await get("overview");
    if (my !== seq) return;
    await PAGES[p](main, () => my === seq);
  } catch (e) { if (my === seq) put(main, h("div.page", h("div.note.error", e.message))); }
}
const busy = text => h("div.working", h("span.spin"), text);

function shell(active) {
  const same = S.state.collections.filter(c => c.state === "ready");
  const main = h("main", { id: "main" });
  put($("#app"),
    h("div.brand", eye(), h("span", "Horus", h("b", "Eye"))),
    h("div.top",
      objectSearch("Search users, computers, groups", n => { X.sel = null; showNode(n); }, { key: "/" }),
      h("div.right.row",
        h("select", { "aria-label": "Collection", style: "max-width:270px", onchange: e => open(e.target.value, page()) },
          same.map(c => { const o = h("option", { value: c.id }, `${c.domain}, ${c.collected}`); o.selected = c.id === S.c; return o; })),
        h("button.btn.quiet", { title: "Light or dark", "aria-label": "Switch between light and dark", onclick: () => setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark") },
          svg("M12 3a9 9 0 1 0 9 9 7 7 0 0 1-9-9z", true)))),
    h("nav.side", { "aria-label": "Pages" }, NAV.map(([id, name, d]) => h("a" + (id === active ? ".on" : ""), { href: "#/" + id, "aria-current": id === active ? "page" : null }, svg(d, true), name)),
      h("div.foot", "HorusEye " + S.state.version, h("br"), "Runs only on this computer")),
    main);
  return main;
}

/* A search box with suggestions. onpick gets the chosen node. */
function objectSearch(placeholder, onpick, { key, value, kind } = {}) {
  const menu = h("div.menu", { hidden: true, role: "listbox" }); let hits = [], at = -1, n = 0;
  const input = h("input", { type: "search", placeholder, "aria-label": placeholder, value: value || "", autocomplete: "off", spellcheck: "false" });
  const close = () => { menu.hidden = true; at = -1; };
  const pick = x => { close(); input.value = key ? "" : x.name; onpick(x); };
  const paint = () => put(menu, hits.length ? hits.map((x, i) => h("button" + (i === at ? ".on" : ""), { type: "button", role: "option", onmousedown: e => { e.preventDefault(); pick(x); } }, icon(x.kind), h("span.grow.ell", x.name), tags(x))) : h("div.none", "Nothing in this collection matches."));
  const look = debounce(async () => {
    const q = input.value.trim(), my = ++n; if (!q) return close();
    try { const r = await get("search", { q, kind }); if (my !== n) return; hits = r; at = r.length ? 0 : -1; menu.hidden = false; paint(); } catch (e) { toast(e.message); }
  }, 130);
  input.addEventListener("input", look);
  input.addEventListener("focus", () => { if (input.value && !key) input.select(); });
  input.addEventListener("blur", () => setTimeout(close, 120));
  input.addEventListener("keydown", e => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); if (hits.length) { at = (at + (e.key === "ArrowDown" ? 1 : hits.length - 1)) % hits.length; paint(); } }
    else if (e.key === "Enter" && at >= 0 && !menu.hidden) { e.preventDefault(); pick(hits[at]); }
    else if (e.key === "Escape") { close(); input.blur(); }
  });
  if (key) input.dataset.key = key;
  return h("div.search", input, menu);
}
addEventListener("keydown", e => { if (e.key === "/" && !/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName)) { const i = $("[data-key='/']"); if (i) { e.preventDefault(); i.focus(); } } });

const tags = n => h("span.row", { style: "gap:4px" }, n.tier0 && h("span.tag.t0", "Tier-0"), n.owned && h("span.tag.own", "Owned"), n.disabled && h("span.tag", "Disabled"));
const pill = s => h("span.pill." + s, { }, s[0] + s.slice(1).toLowerCase());
const effort = l => l && h("span.pill." + l, l + " effort");
const nodeCell = (n, onclick) => h("span.row", icon(n.kind), h("button.linkish.grow", { type: "button", onclick: e => { e.stopPropagation(); (onclick || (() => showNode(n)))(); } }, n.name), tags(n));
function copyBox(text) {
  return h("div", h("pre", text), h("button.btn.sm.quiet", { type: "button", onclick: async () => { try { await navigator.clipboard.writeText(text); toast("Copied"); } catch { toast("Select the text to copy it"); } } }, "Copy"));
}

// ── Welcome and uploads ─────────────────────────────────────────────────────
function dropzone() {
  const input = h("input", { type: "file", multiple: true, accept: ".zip,.json", onchange: e => { const f = [...e.target.files]; e.target.value = ""; upload(f); } });
  const z = h("label.drop", input, h("b", "Drop your SharpHound zip here"), h("span.muted", "or click to choose files. Certipy JSON can be added in the same drop."));
  for (const ev of ["dragenter", "dragover"]) z.addEventListener(ev, e => { e.preventDefault(); z.classList.add("over"); });
  for (const ev of ["dragleave", "drop"]) z.addEventListener(ev, e => { e.preventDefault(); z.classList.remove("over"); });
  z.addEventListener("drop", e => upload([...e.dataTransfer.files]));
  return z;
}
function welcome() {
  const failed = S.state.collections.filter(c => c.state === "failed");
  document.title = "HorusEye";
  put($("#app"), h("main", { style: "grid-column:1/-1;grid-row:1/-1", id: "main" }, h("div.welcome",
    h("div.row", { style: "margin-bottom:26px;font-size:19px;font-weight:700;color:var(--gold)" }, h("span", { style: "width:36px;display:inline-flex" }, eye()), h("span", { style: "color:var(--fg)" }, "HorusEye")),
    h("h1", "See who can take over your domain, and the fewest changes that stop it."),
    h("p.muted", "Nothing leaves this computer."),
    dropzone(), h("div", { id: "work" }, failed.map(c => h("div.note.error", { style: "margin-bottom:8px" }, `${c.name || c.files.map(f => f.name).join(", ")}: ${c.error} `, h("button.linkish", { onclick: async () => { await call("delete", { c: c.id }); await refreshState(); route(); } }, "Remove")))),
    h("div.row.wrap", h("button.btn", { id: "sample", onclick: sample }, "Explore a sample domain"), h("span.muted.small", "An invented company with 489 users, ready in a second.")),
    h("details", { style: "margin-top:34px" }, h("summary", "How do I collect the data?"),
      h("p.muted", { style: "margin:10px 0 0" }, "With permission to assess the domain, run one of these and upload the zip or JSON files it writes."),
      h("p", { style: "margin-top:12px" }, "On a Windows computer in the domain, with SharpHound:"), copyBox("SharpHound.exe -c All"),
      h("p", { style: "margin-top:12px" }, "From Linux, with bloodhound-python:"), copyBox("bloodhound-python -d corp.local -u USER -p PASSWORD -ns DC_IP -c All --zip")))));
}
async function sample() {
  const b = $("#sample"); if (b) b.disabled = true;
  try { const r = await call("sample", {}); await refreshState(); open(r.id); } catch (e) { toast(e.message); if (b) b.disabled = false; }
}
async function upload(files) {
  if (!files.length) return;
  const work = $("#work"), say = t => put(work, busy(t));
  let id = "";
  try {
    ({ id } = await call("create", {}));
    for (const f of files) {
      say(`Copying ${f.name}`);
      const r = await fetch("/api/upload?" + qs({ c: id, name: f.name }), { method: "POST", headers: { "X-HorusEye": "1", "Content-Type": "application/octet-stream" }, body: f });
      const d = await r.json(); if (!r.ok) throw new Error(`${f.name}: ${d.error}`);
    }
    await call("analyze", { c: id });
    await waitFor(id, say);
    await refreshState(); open(id);
  } catch (e) {
    put(work, h("div.note.error", e.message || "The upload failed."));
    if (id) call("delete", { c: id }).catch(() => {});
  }
}
async function waitFor(id, say) {
  for (;;) {
    const m = await call("meta?c=" + id);
    if (m.state === "ready") return m;
    if (m.state === "failed") throw new Error(m.error);
    say((m.stage || "Working") + "…");
    await new Promise(r => setTimeout(r, 350));
  }
}

// ── Overview ────────────────────────────────────────────────────────────────
const PAGES = {};
function exposureText(x) {
  if (!x.computed) return "This collection has no user list, so exposure can't be measured.";
  return `of ${fmt(x.users_total)} users can take over ${S.meta.domain}`;
}
function trend(runs) {
  const W = 420, H = 150, L = 38, R = 14, T = 20, B = 24, n = runs.length;
  const s = document.createElementNS(SVG, "svg"); s.setAttribute("viewBox", `0 0 ${W} ${H}`); s.setAttribute("role", "img");
  s.setAttribute("aria-label", "Exposed users per collection: " + runs.map(r => `${r.date} ${r.users_exposed}`).join(", "));
  const mk = (t, a, txt) => { const e = document.createElementNS(SVG, t); for (const k in a) e.setAttribute(k, a[k]); if (txt !== undefined) e.textContent = txt; s.append(e); };
  const max = Math.max(1, ...runs.map(r => r.users_exposed)), x = i => n === 1 ? (L + W - R) / 2 : L + 20 + i * (W - L - R - 40) / (n - 1), y = v => T + (H - T - B) * (1 - v / max);
  for (const v of [0, max]) { mk("line", { x1: L, x2: W - R, y1: y(v), y2: y(v), stroke: "var(--line)" }); mk("text", { x: L - 7, y: y(v) + 4, "text-anchor": "end", "font-size": 11, fill: "var(--dim)" }, fmt(v)); }
  mk("polyline", { points: runs.map((r, i) => x(i) + "," + y(r.users_exposed)).join(" "), fill: "none", stroke: "var(--red)", "stroke-width": 2.5 });
  const step = Math.ceil(n / 5);
  runs.forEach((r, i) => {
    mk("circle", { cx: x(i), cy: y(r.users_exposed), r: 4, fill: "var(--red)" });
    if (i % step === 0 || i === n - 1) { if (r.users_exposed !== max) mk("text", { x: x(i), y: y(r.users_exposed) - 9, "text-anchor": "middle", "font-size": 12, "font-weight": 650, fill: "var(--fg)" }, fmt(r.users_exposed)); mk("text", { x: x(i), y: H - 6, "text-anchor": "middle", "font-size": 11, fill: "var(--dim)" }, r.date.slice(0, 7)); }
  });
  return s;
}
PAGES.overview = async main => {
  const o = S.overview, x = o.exposure, plan = x.plan, ch = plan ? plan.changes : [];
  document.title = `${o.domain} · HorusEye`;
  const total = Object.values(o.severity).reduce((a, b) => a + b, 0), top = Math.max(1, ...Object.values(o.severity));
  put(main, h("div.page",
    h("h1", o.domain), h("p.lead", `Collected ${o.collected}. ${plural(o.counts.users, "user")}, ${plural(o.counts.groups, "group")}, ${plural(o.counts.computers, "computer")}, ${plural(o.relationships, "relationship")}.`),
    o.warnings.map(w => h("div.note", { style: "margin-bottom:12px" }, w)),
    h("div.grid",
      h("section.card.hero.s7",
        h("div.row", { style: "align-items:baseline;gap:14px;flex-wrap:wrap" }, h("span.big" + (x.users_exposed ? "" : ".ok"), x.computed ? fmt(x.users_exposed) : "?"), h("span.say", exposureText(x))),
        h("div.bar", h("i", { style: `width:${x.percent}%` })),
        h("p.muted", x.users_exposed ? (x.via_broad_groups.length ? `A route is open to everyone through ${x.via_broad_groups.join(" and ")}.` : `They have a route from their own account to Tier-0, the accounts and systems that control the domain.`) : x.computed ? "No user has a route to Tier-0 in this data." : ""),
        h("div.row.wrap", { style: "margin-top:16px" }, ch.length > 0 && h("a.btn.primary", { href: "#/fix" }, `See the ${plural(ch.length, "change")} that bring${ch.length === 1 ? "s" : ""} it to ${fmt(plan.users_after)}`),
          h("button.btn", { onclick: () => { X.tab = "ask"; X.auto = x.via_broad_groups.length ? "anyone-to-tier0" : "last-step"; go("explore"); } }, "Show the routes"))),
      h("section.card.s5", h("h2", "Over time"), h("p.sub", o.history.length > 1 ? "Exposed users in each collection of this domain." : "Add a later collection of this domain to see the trend."), trend(o.history)),
      h("section.card.s7", h("h2", "Fix these first"), h("p.sub", "Serious problems with an easy fix."),
        o.quick_wins.length ? h("ul.list", o.quick_wins.map(f => h("li", h("div.row.wrap", h("button.linkish", { onclick: () => { F.sel = f.id; go("findings"); } }, f.title), pill(f.severity)), h("div.muted.small", f.fix))))
          : h("p.muted", "No serious finding has a low-effort fix. The fix plan is the best place to start.")),
      h("section.card.s5", h("h2", "Findings"), h("p.sub", plural(total, "finding") + " in this collection."),
        h("div.sevbar", ["CRITICAL", "HIGH", "MEDIUM", "LOW"].map(s => h("div.r." + s, h("button.linkish", { style: "color:inherit", onclick: () => { F.sev = s; F.quick = false; F.sel = ""; go("findings"); } }, s[0] + s.slice(1).toLowerCase()), h("span.t", h("i", { style: `width:${100 * o.severity[s] / top}%` })), h("span.num", { style: "color:var(--fg)" }, o.severity[s]))))),
      h("section.card.s12", h("h2", "One password away"), h("p.sub", o.cracked.summary),
        o.cracked.accounts.length > 0 && h("ul.list", o.cracked.accounts.map(a => h("li", h("div.row.wrap", nodeCell({ id: a.id, name: a.account, kind: "user", tier0: a.tier0 }), !a.tier0 && h("span.tag", plural(a.hops, "step") + " from Tier-0"), a.after_plan && h("span.tag.own", "Stays open after the fix plan")), h("div.muted.small", { style: "margin-left:30px" }, sentence(a.facts.join(", ")) + ". " + a.fix))))))));
};
const sentence = s => s ? s[0].toUpperCase() + s.slice(1) : "";

// ── Graph canvas ────────────────────────────────────────────────────────────
const G = { live: null };
class Graph {
  constructor(box, onnode, onedge) {
    this.box = box; this.onnode = onnode; this.onedge = onedge; this.nodes = new Map(); this.edges = []; this.sel = null; this.hover = null;
    this.z = 1; this.tx = 0; this.ty = 0; this.c = h("canvas", { tabindex: "0", "aria-label": "Graph. The Table view lists the same objects as text." }); this.x = this.c.getContext("2d");
    box.append(this.c); this.glyph = Object.fromEntries(Object.entries(GLYPH).map(([k, d]) => [k, new Path2D(d)]));
    this.ro = new ResizeObserver(() => this.size()); this.ro.observe(box); this.events();
  }
  size() { const r = this.box.getBoundingClientRect(), d = devicePixelRatio || 1; const first = !this.w; this.w = r.width; this.h = r.height; this.c.width = r.width * d; this.c.height = r.height * d; this.d = d; if (first || this.fitNext || !this.moved) this.fit(); this.draw(); }
  set(view, layered) { this.moved = false; this.nodes.clear(); this.edges = []; this.merge(view); this.layered = layered; layered ? this.layers() : this.force(260); this.fit(); this.draw(); }
  merge(view, near) {
    const a = near && this.nodes.get(near); let i = 0;
    for (const n of view.nodes) { const cur = this.nodes.get(n.id); if (cur) Object.assign(cur, n); else { const t = i++ * 2.4; this.nodes.set(n.id, { ...n, x: (a ? a.x : 0) + Math.cos(t) * (60 + 9 * i), y: (a ? a.y : 0) + Math.sin(t) * (60 + 9 * i), fresh: true }); } }
    const have = new Set(this.edges.map(e => e.id));
    for (const e of view.edges) if (!have.has(e.id)) this.edges.push({ ...e });
    this.bend();
  }
  bend() { const m = new Map(); for (const e of this.edges) { const k = [e.from, e.to].sort().join("\u0000"); (m.get(k) || m.set(k, []).get(k)).push(e); } for (const [k, l] of m) l.forEach((e, i) => { e.off = (i - (l.length - 1) / 2) * 34 * (k.startsWith(e.from + "\u0000") ? 1 : -1); }); }
  layers() {
    const cols = new Map(); for (const n of this.nodes.values()) (cols.get(n.depth || 0) || cols.set(n.depth || 0, []).get(n.depth || 0)).push(n);
    const keys = [...cols.keys()].sort((a, b) => a - b);
    keys.forEach((k, ci) => {
      const col = cols.get(k); if (ci) for (const n of col) { const ps = this.edges.filter(e => e.to === n.id).map(e => this.nodes.get(e.from)).filter(p => p && (p.depth || 0) < k); n.o = ps.length ? ps.reduce((s, p) => s + p.y, 0) / ps.length : 0; }
      col.sort((a, b) => (a.o || 0) - (b.o || 0) || a.id.localeCompare(b.id)); const gap = col.length > 14 ? 52 : 92;
      col.forEach((n, i) => { n.x = ci * 230; n.y = (i - (col.length - 1) / 2) * gap; });
    });
  }
  force(steps, pinned) {
    const N = [...this.nodes.values()], n = N.length; if (n < 2) { if (n) N[0].x = N[0].y = 0; return; }
    if (n > 250) steps = Math.min(steps, Math.floor(260 * 62500 / (n * n)) + 25);
    const pull = n > 80 ? .012 : .03, L = this.edges.map(e => [this.nodes.get(e.from), this.nodes.get(e.to)]), k = 105;
    for (let s = 0; s < steps; s++) {
      const heat = 26 * (1 - s / steps) + 1;
      for (const a of N) { a.fx = -a.x * pull; a.fy = -a.y * pull * 1.6; }
      for (let i = 0; i < n; i++) for (let j = i + 1; j < n; j++) { const a = N[i], b = N[j]; let dx = a.x - b.x, dy = a.y - b.y, q = dx * dx + dy * dy; if (q > 360000) continue; if (q < 1) { dx = (i - j) * .3 + .1; dy = .7; q = 1; } const f = k * k / q; a.fx += dx * f * .5; a.fy += dy * f * .5; b.fx -= dx * f * .5; b.fy -= dy * f * .5; }
      for (const [a, b] of L) { const dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1, f = (d - k) * .09; a.fx += dx / d * f; a.fy += dy / d * f; b.fx -= dx / d * f; b.fy -= dy / d * f; }
      for (const a of N) { if (pinned && !a.fresh) continue; const m = Math.hypot(a.fx, a.fy) || 1, q = Math.min(m, heat) / m; a.x += a.fx * q; a.y += a.fy * q; }
    }
    for (const a of N) a.fresh = false;
  }
  fit() {
    if (!this.w || !this.nodes.size) { this.fitNext = true; return; } this.fitNext = false;
    const N = [...this.nodes.values()], x0 = Math.min(...N.map(n => n.x)), x1 = Math.max(...N.map(n => n.x)), y0 = Math.min(...N.map(n => n.y)), y1 = Math.max(...N.map(n => n.y)) + 10;
    this.z = Math.max(.08, Math.min(1.5, Math.max(60, this.w - 140) / (x1 - x0 || 1), Math.max(60, this.h - 130) / (y1 - y0 || 1))); this.tx = this.w / 2 - this.z * (x0 + x1) / 2; this.ty = this.h / 2 - this.z * (y0 + y1) / 2;
  }
  zoom(f, px = this.w / 2, py = this.h / 2) { const z = Math.max(.06, Math.min(4, this.z * f)); f = z / this.z; this.moved = true; this.tx = px - (px - this.tx) * f; this.ty = py - (py - this.ty) * f; this.z = z; this.draw(); }
  curve(e) { const a = this.nodes.get(e.from), b = this.nodes.get(e.to), dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1; return { a, b, mx: (a.x + b.x) / 2 - dy / d * (e.off || 0), my: (a.y + b.y) / 2 + dx / d * (e.off || 0) }; }
  draw(ctx = this.x, w = this.w, H = this.h, d = this.d) {
    if (!w) return; const css = getComputedStyle(document.documentElement), v = n => css.getPropertyValue(n).trim(), z = this.z;
    ctx.setTransform(d, 0, 0, d, 0, 0); ctx.fillStyle = v("--bg"); ctx.fillRect(0, 0, w, H); ctx.translate(this.tx, this.ty); ctx.scale(z, z);
    const near = this.hover, touch = e => near && (e.id === near || e.from === near || e.to === near);
    const few = this.nodes.size <= 30, fs = b => few ? Math.min(b * 2, Math.max(b, (b - 1) / z)) : b, label = this.edges.length <= 45 && (few || z > .55); ctx.textAlign = "center"; ctx.textBaseline = "middle";
    for (const e of this.edges) {
      const { a, b, mx, my } = this.curve(e), on = touch(e), cx = 2 * mx - (a.x + b.x) / 2, cy = 2 * my - (a.y + b.y) / 2, t = Math.atan2(b.y - cy, b.x - cx), ex = b.x - Math.cos(t) * 23, ey = b.y - Math.sin(t) * 23;
      ctx.strokeStyle = ctx.fillStyle = e.id === this.sel ? v("--red") : on ? v("--fg") : v("--dim"); ctx.globalAlpha = near && !on ? .28 : .85; ctx.lineWidth = e.id === this.sel ? 2.6 : 1.5; ctx.setLineDash(e.trust === "inferred" ? [6, 5] : []);
      ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.quadraticCurveTo(cx, cy, ex, ey); ctx.stroke(); ctx.setLineDash([]);
      ctx.beginPath(); ctx.moveTo(ex + Math.cos(t) * 4, ey + Math.sin(t) * 4); ctx.lineTo(ex - Math.cos(t - .42) * 9, ey - Math.sin(t - .42) * 9); ctx.lineTo(ex - Math.cos(t + .42) * 9, ey - Math.sin(t + .42) * 9); ctx.fill();
      if (label || on) { ctx.font = fs(11.5) + "px 'Segoe UI',system-ui,sans-serif"; const tw = ctx.measureText(e.label).width + 8, th = fs(11.5) + 5; ctx.globalAlpha = near && !on ? .35 : 1; ctx.fillStyle = v("--bg"); ctx.fillRect(mx - tw / 2, my - th / 2, tw, th); ctx.fillStyle = e.id === this.sel ? v("--red") : on ? v("--fg") : v("--muted"); ctx.fillText(e.label, mx, my); }
    }
    ctx.globalAlpha = 1; const names = z > .42 || this.nodes.size < 30, big = this.nodes.size > 60;
    for (const n of this.nodes.values()) {
      ctx.globalAlpha = n.disabled ? .5 : 1; ctx.beginPath(); ctx.arc(n.x, n.y, 18, 0, 7); ctx.fillStyle = v(kcolor(n.kind)); ctx.fill();
      if (n.id === this.sel) { ctx.lineWidth = 3.5; ctx.strokeStyle = v("--red"); ctx.beginPath(); ctx.arc(n.x, n.y, 25, 0, 7); ctx.stroke(); }
      if (n.tier0) { ctx.lineWidth = 2.5; ctx.strokeStyle = v("--gold"); ctx.beginPath(); ctx.arc(n.x, n.y, 21.5, 0, 7); ctx.stroke(); }
      ctx.save(); ctx.translate(n.x - 10.5, n.y - 10.5); ctx.scale(.875, .875); ctx.fillStyle = document.documentElement.dataset.theme === "light" ? "#fff" : "#0d0e11"; ctx.fill(this.glyph[n.kind] || this.glyph.other, "evenodd"); ctx.restore();
      if (n.owned) { ctx.fillStyle = v("--red-bg"); ctx.beginPath(); ctx.arc(n.x + 14, n.y - 14, 6.5, 0, 7); ctx.fill(); }
      const key = n.tier0 || n.id === near || n.id === this.sel; if (key || (names && (!big || z > .8))) { const fs = b => few || key ? Math.min(b * 2, Math.max(b, (b - 1) / z)) : b; ctx.font = (n.id === near || n.id === this.sel ? "600 " : "") + fs(12.5) + "px 'Segoe UI',system-ui,sans-serif"; const s = n.label.length > 26 ? n.label.slice(0, 25) + "…" : n.label; ctx.lineWidth = 4; ctx.strokeStyle = v("--bg"); const ly = n.y + 24 + fs(12.5) * .75; ctx.strokeText(s, n.x, ly); ctx.fillStyle = v("--fg"); ctx.fillText(s, n.x, ly); }
    }
    ctx.globalAlpha = 1;
  }
  at(px, py) {
    const x = (px - this.tx) / this.z, y = (py - this.ty) / this.z; let best = null, bd = 24;
    for (const n of this.nodes.values()) { const d = Math.hypot(n.x - x, n.y - y); if (d < bd) { bd = d; best = n; } } if (best) return { node: best };
    bd = 11 / this.z; let hit = null; for (const e of this.edges) { const { a, b, mx, my } = this.curve(e), cx = 2 * mx - (a.x + b.x) / 2, cy = 2 * my - (a.y + b.y) / 2; for (let t = .08; t < .95; t += .04) { const u = 1 - t, d = Math.hypot(u * u * a.x + 2 * u * t * cx + t * t * b.x - x, u * u * a.y + 2 * u * t * cy + t * t * b.y - y); if (d < bd) { bd = d; hit = e; } } } return hit ? { edge: hit } : {};
  }
  events() {
    const c = this.c, pts = new Map(); let drag = null, moved = 0, pinch = 0; const pos = e => { const r = c.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
    c.addEventListener("wheel", e => { e.preventDefault(); this.zoom(Math.exp(-e.deltaY * .0014), ...pos(e)); }, { passive: false });
    c.addEventListener("pointerdown", e => { c.setPointerCapture(e.pointerId); const p = pos(e); pts.set(e.pointerId, p); moved = 0; drag = { p, node: this.at(...p).node }; });
    c.addEventListener("pointermove", e => {
      const p = pos(e); if (pts.has(e.pointerId)) pts.set(e.pointerId, p);
      if (pts.size === 2) { const [a, b] = [...pts.values()], d = Math.hypot(a[0] - b[0], a[1] - b[1]); if (pinch) this.zoom(d / pinch, (a[0] + b[0]) / 2, (a[1] + b[1]) / 2); pinch = d; moved = 9; return; }
      if (drag) { const dx = p[0] - drag.p[0], dy = p[1] - drag.p[1]; moved += Math.abs(dx) + Math.abs(dy); if (moved > 4) { this.moved = true; if (drag.node) { drag.node.x += dx / this.z; drag.node.y += dy / this.z; } else { this.tx += dx; this.ty += dy; } this.draw(); } drag.p = p; return; }
      const a = this.at(...p), id = a.node ? a.node.id : a.edge ? a.edge.id : null; c.style.cursor = id ? "pointer" : "grab"; if (id !== this.hover) { this.hover = id; this.draw(); }
    });
    const up = e => { pts.delete(e.pointerId); pinch = 0; if (drag && moved <= 4) { const a = this.at(...pos(e)); if (a.node) this.onnode(a.node); else if (a.edge) this.onedge(a.edge); } drag = null; };
    c.addEventListener("pointerup", up); c.addEventListener("pointercancel", () => { pts.clear(); drag = null; });
    c.addEventListener("pointerleave", () => { if (this.hover) { this.hover = null; this.draw(); } });
    c.addEventListener("dblclick", e => { const a = this.at(...pos(e)); if (a.node) expand(a.node.id); });
    c.addEventListener("keydown", e => { const s = { ArrowLeft: [50, 0], ArrowRight: [-50, 0], ArrowUp: [0, 50], ArrowDown: [0, -50] }[e.key]; if (s) { e.preventDefault(); this.tx += s[0]; this.ty += s[1]; this.draw(); } else if (e.key === "+" || e.key === "=") this.zoom(1.2); else if (e.key === "-") this.zoom(1 / 1.2); });
  }
  picture() { const c = document.createElement("canvas"), k = 2; c.width = this.w * k; c.height = this.h * k; this.draw(c.getContext("2d"), this.w, this.h, k); return c.toDataURL("image/png"); }
}

// ── Explore ─────────────────────────────────────────────────────────────────
let ui = {};
PAGES.explore = async main => {
  document.title = `Explore · ${S.overview.domain}`;
  ui = { left: h("div.pane"), stage: h("div.stage"), info: h("aside.pane.info", { "aria-label": "Details", hidden: true }) };
  ui.root = h("div.explore", ui.left, ui.stage, ui.info); put(main, ui.root);
  ui.head = h("div.stagebar"); ui.canvas = h("div.canvas"); ui.table = h("div.tablebox", { hidden: true });
  put(ui.stage, ui.head, ui.canvas, ui.table);
  G.live = new Graph(ui.canvas, n => select(n.id), e => selectEdge(e.id));
  ui.hint = h("div.hint", h("div", h("p", { style: "font-size:16px;font-weight:600;color:var(--fg);margin-bottom:4px" }, "Pick a question, or search for an object."), h("p", "Click an object for details. Double-click it to show what is around it.")));
  ui.canvas.append(ui.hint, h("div.legend", ["user", "group", "computer", "domain", "gpo", "ou"].map(k => h("span", h("i", { style: `background:var(${kcolor(k)})` }), KIND[k])), h("span", h("i", { style: "background:none;border:2px solid var(--gold)" }), "Tier-0"), h("span", "Dashed: inferred")),
    h("div.tools", h("button.btn.sm", { onclick: () => G.live.zoom(1.25), "aria-label": "Zoom in" }, "+"), h("button.btn.sm", { onclick: () => G.live.zoom(.8), "aria-label": "Zoom out" }, "−"), h("button.btn.sm", { onclick: () => { G.live.moved = false; G.live.fit(); G.live.draw(); } }, "Fit"),
      h("button.btn.sm", { onclick: () => { const a = h("a", { href: G.live.picture(), download: `${S.overview.domain}-graph.png` }); a.click(); } }, "Save image")));
  side();
  const auto = X.auto; X.auto = null;
  if (auto) await ask(auto); else if (X.view) { paint(); if (X.sel) await (X.sel.edge ? selectEdge(X.sel.id) : select(X.sel.id)); } else head();
};
function side() {
  const tab = (id, name) => h("button" + (X.tab === id ? ".on" : ""), { type: "button", onclick: () => { X.tab = id; side(); } }, name);
  put(ui.left, h("div.seg", { style: "margin-bottom:8px;width:100%" }, [tab("ask", "Questions"), tab("path", "Route"), tab("find", "Find")].map(b => { b.style.flex = 1; return b; })), { ask: sideAsk, path: sidePath, find: sideFind }[X.tab]());
}
function sideAsk() {
  const groups = {}; for (const q of S.state.queries) (groups[q.group] = groups[q.group] || []).push(q);
  return Object.entries(groups).map(([g, l]) => [h("h3", g), l.map(q => h("button.ask" + (X.id === q.id ? ".on" : ""), { type: "button", title: q.help, onclick: () => ask(q.id) }, q.title))]);
}
const TYPES = [["MemberOf", "Group membership"], ["AdminTo", "Local admin"], ["HasSession", "Sessions"], ["ACL", "Permissions"], ["ForceChangePassword", "Password reset"], ["AddMember", "Add members"], ["DCSync", "DCSync"], ["ADCS", "Certificates"], ["GPLink", "Group policy"], ["Contains", "OU contents"], ["Unconstrained", "Unconstrained delegation"], ["ConstrainedDeleg", "Constrained delegation"], ["AllowedToAct", "Resource-based delegation"], ["ReadLAPSPassword", "LAPS"], ["ReadGMSAPassword", "Managed passwords"], ["HasSIDHistory", "SID history"]];
function sidePath() {
  const run = () => X.from ? findPath() : toast("Choose where the route starts");
  return h("form", { onsubmit: e => { e.preventDefault(); run(); } },
    h("p.muted.small", { style: "margin:4px 0 12px" }, "Shows every shortest route between two objects."),
    h("label.field", "From", objectSearch("User, group or computer", n => { X.from = n; run(); }, { value: X.from && X.from.name })),
    h("label.field", "To", objectSearch("Any Tier-0 object", n => { X.to = n; if (X.from) run(); }, { value: X.to && X.to.name })),
    h("div.row", h("button.btn.primary.grow", "Find routes"), X.to && h("button.btn", { type: "button", onclick: () => { X.to = null; side(); if (X.from) run(); } }, "Any Tier-0")),
    h("label.check", { style: "margin:14px 0 8px" }, h("input", { type: "checkbox", checked: X.remote, onchange: e => { X.remote = e.target.checked; if (X.from) run(); } }), "Include RDP, WinRM and DCOM access"),
    h("details", { open: X.skip.size > 0 }, h("summary", "Relationships to follow"), h("div", { style: "display:grid;gap:5px;margin-top:8px" }, TYPES.map(([t, name]) => h("label.check.small", h("input", { type: "checkbox", checked: !X.skip.has(t), onchange: e => { e.target.checked ? X.skip.delete(t) : X.skip.add(t); if (X.from) run(); } }), name)))));
}
function sideFind() {
  const kinds = [["user", "Users"], ["computer", "Computers"], ["group", "Groups"], ["gpo", "Policies"], ["ou", "OUs"]], C = X.cond, usable = S.state.filters.filter(f => f.kinds === "*" || f.kinds.split(" ").includes(C.kind));
  const run = async () => { try { const r = await send("find", { kind: C.kind, where: C.where }); X.id = "find"; show(r, "table"); } catch (e) { toast(e.message); } };
  const value = (c, f) => f.type === "bool" ? h("select", { onchange: e => { c.value = e.target.value; } }, [["yes", "Yes"], ["no", "No"]].map(([v, t]) => { const o = h("option", { value: v }, t); o.selected = c.value === v; return o; }))
    : f.type === "object" ? objectSearch("Object", n => { c.value = n.name; }, { value: c.value, kind: f.id === "member_of" ? "group" : "" }) : h("input", { type: f.type === "number" ? "number" : "text", min: 0, value: c.value || "", oninput: e => { c.value = e.target.value; } });
  const saved = h("div"); get("marks").then(m => put(saved, m.searches.length > 0 && [h("h3", "Saved searches"), m.searches.map((s, i) => h("div.row", h("button.ask.grow", { type: "button", onclick: () => { X.cond = JSON.parse(JSON.stringify(s)); side(); send("find", X.cond).then(r => { X.id = "find"; show({ ...r, title: s.name }, "table"); }).catch(e => toast(e.message)); } }, s.name), h("button.btn.quiet.sm", { type: "button", "aria-label": "Delete " + s.name, onclick: async () => { m.searches.splice(i, 1); await send("searches", { searches: m.searches }); side(); } }, "×")))])).catch(() => {});
  return h("form", { onsubmit: e => { e.preventDefault(); run(); } },
    h("label.field", "Find", h("select", { onchange: e => { C.kind = e.target.value; C.where = []; side(); } }, kinds.map(([v, t]) => { const o = h("option", { value: v }, t); o.selected = C.kind === v; return o; }))),
    C.where.map((c, i) => { const f = usable.find(x => x.id === c.field) || usable[0]; return h("div.cond", h("select", { "aria-label": "Condition", onchange: e => { const nf = usable.find(x => x.id === e.target.value); C.where[i] = { field: nf.id, value: nf.type === "bool" ? "yes" : "" }; side(); } }, usable.map(x => { const o = h("option", { value: x.id }, x.label); o.selected = x.id === f.id; return o; })), h("button.btn.quiet.sm", { type: "button", "aria-label": "Remove condition", onclick: () => { C.where.splice(i, 1); side(); } }, "×"), h("div.v", value(c, f))); }),
    h("div.row.wrap", h("button.btn", { type: "button", onclick: () => { C.where.push({ field: "name", value: "" }); side(); } }, "Add condition"), h("button.btn.primary", "Search"),
      C.where.length > 0 && h("button.btn.quiet", { type: "button", onclick: async () => { const name = await askText("Save this search", "Name", ""); if (!name) return; const m = await get("marks"); await send("searches", { searches: [...m.searches, { name, kind: C.kind, where: C.where }] }); toast("Saved"); side(); } }, "Save")), saved);
}
async function ask(id) {
  try { const r = await get("query", { id }); X.id = id; X.tab = "ask"; side(); show(r, r.graph && r.graph.nodes.length ? "graph" : "table"); } catch (e) { toast(e.message); }
}
async function findPath() {
  try {
    const r = await get("path", { from: X.from.name, to: X.to ? X.to.name : "", skip: [...X.skip].join(","), remote: X.remote ? "1" : "" });
    X.id = "path"; const to = X.to ? X.to.label : "Tier-0";
    show({ title: r.hops ? `${X.from.label} reaches ${to} in ${plural(r.hops, "step")}` : r.message, help: r.hops ? (r.truncated ? "There are more routes than can be drawn; these are the first." : `${plural(r.ends, "target")} at this distance. Click a line to see what it means and how to fix it.`) : "", graph: r, layered: true, rows: r.nodes.map(n => ({ ...n, cols: [] })), columns: [], steps: r.edges, name: Object.fromEntries(r.nodes.map(n => [n.id, n])) }, "graph");
  } catch (e) { toast(e.message); }
}
function show(view, mode) { X.view = view; X.mode = mode; X.sel = null; closeInfo(); paint(); }
function head() {
  const v = X.view, both = v && v.graph && v.graph.nodes.length;
  put(ui.head, h("div.grow", h("h2", v ? v.title : "Explore"), v && v.help && h("div.muted.small", v.help)),
    v && v.rows && v.rows.length > 0 && !v.steps && h("button.btn.sm", { onclick: () => saveCsv(v) }, "Save CSV"),
    both ? h("div.seg", [["graph", "Graph"], ["table", "Table"]].map(([m, t]) => h("button" + (X.mode === m ? ".on" : ""), { onclick: () => { X.mode = m; paint(true); } }, t))) : null);
}
function paint(keep) {
  const v = X.view, g = v.graph && v.graph.nodes.length ? v.graph : null; if (!g) X.mode = "table";
  head(); ui.canvas.hidden = X.mode !== "graph"; ui.table.hidden = X.mode !== "table"; ui.hint.hidden = true;
  if (g && !(keep && G.live.nodes.size)) { G.live.sel = null; G.live.set(g, v.layered); }
  if (X.mode === "table") put(ui.table, v.steps && v.steps.length ? stepsTable(v) : rowsTable(v)); else { G.live.size(); }
}
function stepsTable(v) {
  return h("table", h("thead", h("tr", ["From", "Relationship", "To"].map(t => h("th", t)))), h("tbody", v.steps.slice().sort((a, b) => (v.name[a.from].depth || 0) - (v.name[b.from].depth || 0)).map(e => h("tr", h("td", nodeCell(v.name[e.from], () => select(e.from))), h("td", h("button.linkish", { onclick: () => selectEdge(e.id) }, e.label)), h("td", nodeCell(v.name[e.to], () => select(e.to)))))));
}
function rowsTable(v) {
  if (!v.rows.length) return h("div.empty", v.note || "Nothing found. That's a good answer for most of these questions.");
  let sort = -1, dir = 1, limit = 300; const box = h("div");
  const cmp = (a, b) => { const x = sort < 0 ? a.name : a.cols[sort], y = sort < 0 ? b.name : b.cols[sort]; return dir * (typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true })); };
  const draw = sorted => {
    const rows = sorted ? v.rows.slice().sort(cmp) : v.rows, th = (t, i) => h("th", h("button", { onclick: () => { dir = sort === i && sorted ? -dir : 1; sort = i; draw(true); } }, t));
    put(box, v.note && h("div.note", { style: "margin:12px" }, v.note), h("table", h("thead", h("tr", th(`Name (${fmt(v.total || v.rows.length)})`, -1), v.columns.map((c, i) => th(c, i)))),
      h("tbody", rows.slice(0, limit).map(r => h("tr" + (r.id ? ".click" : ""), { onclick: r.id ? () => select(r.id) : null }, h("td", r.id ? nodeCell(r, () => select(r.id)) : h("span.row", icon(r.kind), r.name)), r.cols.map(c => h("td.num", typeof c === "number" ? fmt(c) : c)))))),
      rows.length > limit && h("div.empty", h("button.btn", { onclick: () => { limit += 1000; draw(sorted); } }, `Show more (${fmt(rows.length - limit)} left)`)));
  };
  draw(false); return box;
}
function saveCsv(v, name) {
  const cell = x => { let s = String(x ?? ""); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return `"${s.replace(/"/g, '""')}"`; };
  const text = [["Name", "Type", ...v.columns], ...v.rows.map(r => [r.name, KIND[r.kind] || "", ...r.cols])].map(r => r.map(cell).join(",")).join("\r\n");
  const url = URL.createObjectURL(new Blob(["\ufeff" + text], { type: "text/csv" })); h("a", { href: url, download: (name || X.id || "search") + ".csv" }).click(); setTimeout(() => URL.revokeObjectURL(url), 5000);
}
async function showNode(n) {
  if (page() !== "explore" || !ui.root || !ui.root.isConnected) { X.view = null; location.hash = "#/explore"; await new Promise(r => { const t = setInterval(() => { if (ui.root && ui.root.isConnected) { clearInterval(t); r(); } }, 30); }); }
  try {
    if (!G.live.nodes.has(n.id)) { const v = await get("expand", { id: n.id }); X.id = ""; X.view = { title: `Around ${n.label || n.name}`, help: v.more ? `${fmt(v.more)} more are in the details on the right.` : "", graph: v, rows: v.nodes.map(x => ({ ...x, cols: [KIND[x.kind]] })), columns: ["Type"] }; X.mode = "graph"; if (X.tab === "ask") side(); paint(); }
    await select(n.id);
  } catch (e) { toast(e.message); }
}
async function expand(id) {
  try { const v = await get("expand", { id }), before = G.live.nodes.size; G.live.merge(v, id); G.live.force(120, true); if (!G.live.moved) G.live.fit(); G.live.draw(); if (X.view) X.view.graph = { nodes: [...G.live.nodes.values()], edges: G.live.edges }; toast(G.live.nodes.size === before ? "Everything around it is already shown" : `${plural(G.live.nodes.size - before, "object")} added${v.more ? `, ${fmt(v.more)} more in the details` : ""}`); } catch (e) { toast(e.message); }
}
function closeInfo() { if (!ui.info) return; ui.info.hidden = true; ui.root.classList.remove("detail"); X.sel = null; if (G.live) { G.live.sel = null; G.live.draw(); } }
function info(...kids) { ui.info.hidden = false; ui.root.classList.add("detail"); ui.info.scrollTop = 0; put(ui.info, h("button.btn.quiet.sm", { style: "float:right", "aria-label": "Close details", onclick: closeInfo }, "×"), kids); }

async function select(id) {
  X.sel = { id }; G.live.sel = id; G.live.draw();
  let d; try { d = await get("node", { id }); } catch (e) { return toast(e.message); }
  if (!X.sel || X.sel.id !== id) return; const n = d.node;
  const mark = async (kind, on) => { try { await send("mark", { kind, value: n.name, on }); S.overview = null; toast(on ? (kind === "owned" ? "Marked as owned" : "Marked as Tier-0. Numbers updated.") : "Mark removed"); S.overview = await get("overview"); const g = G.live.nodes.get(id), f = await get("node", { id }); if (g) { g.owned = f.node.owned; g.tier0 = f.node.tier0; } select(id); } catch (e) { toast(e.message); } };
  info(h("div.row", icon(n.kind), h("span.muted.small", KIND[n.kind]), tags(n)), h("h2", { style: "font-size:17px;margin:4px 0 10px;overflow-wrap:anywhere" }, n.name),
    h("div.row.wrap", !n.tier0 && h("button.btn.sm.primary", { onclick: () => { X.from = n; X.to = null; X.tab = "path"; side(); findPath(); } }, "Routes to Tier-0"),
      h("button.btn.sm", { onclick: () => { X.to = n; X.tab = "path"; side(); if (X.from && X.from.id !== n.id) findPath(); else { X.from = null; side(); toast("Now choose where the route starts"); } } }, "Route to here"),
      h("button.btn.sm", { onclick: () => expand(id) }, "Expand")),
    h("div.row.wrap", { style: "margin-top:7px" }, n.kind !== "domain" && h("button.btn.sm" + (n.owned ? ".on" : ""), { "aria-pressed": !!n.owned + "", onclick: () => mark("owned", !n.owned) }, n.owned ? "Owned ✓" : "Mark as owned"),
      (!n.tier0 || d.marked_tier0) && h("button.btn.sm" + (d.marked_tier0 ? ".on" : ""), { "aria-pressed": d.marked_tier0 + "", onclick: () => mark("tier0", !d.marked_tier0) }, d.marked_tier0 ? "Tier-0 (your mark) ✓" : "Mark as Tier-0")),
    facts(d));
}
/* The numbers, findings, properties and lists of one object. */
function facts(d) {
  const i = d.impact;
  return [h("div.stats", h("div", h("b", fmt(i.reaches)), i.tier0 ? `objects it can take over, ${fmt(i.tier0)} of them Tier-0` : "objects it can take over"), h("div", h("b", fmt(i.users_in)), `of ${fmt(i.users_total)} users can take it over`)),
    d.findings.length > 0 && h("div", h("h3", "Findings"), h("ul.list", d.findings.map(f => h("li", h("button.linkish", { onclick: () => { F.sel = f.id; go("findings"); } }, f.title), " ", pill(f.severity))))),
    h("dl.props", d.props.map(([k, v, w]) => [h("dt", k), h("dd" + (w ? ".warn" : ""), v)])),
    d.sections.map(s => section(d.node.id, s))];
}
function section(id, s) {
  const items = h("div.items", { hidden: true }); let offset = 0, q = "";
  const load = async fresh => {
    if (fresh) offset = 0; const r = await get("section", { id, key: s.key, offset, q });
    const rows = r.rows.map(x => h("button.it", { type: "button", onclick: () => showNode(x) }, icon(x.kind), h("span.grow", h("span", { style: "overflow-wrap:anywhere" }, x.name), h("span.dim.small", { style: "display:block" }, [x.rel && !/MemberOf|AdminTo|HasSession/.test(x.rel.type) ? x.rel.label : "", x.via === "nested" ? "through another group" : x.via ? "through " + x.via : ""].filter(Boolean).join(", "))), tags(x)));
    if (fresh) put(list, rows.length ? rows : h("p.muted.small", "No match.")); else list.append(...rows);
    offset += r.rows.length; more.hidden = offset >= r.total;
  };
  const list = h("div"), more = h("button.btn.sm", { hidden: true, onclick: () => load(false) }, "Show more");
  put(items, s.count > 12 && h("input", { type: "search", placeholder: "Filter", "aria-label": "Filter " + s.title, style: "margin-bottom:6px", oninput: debounce(e => { q = e.target.value; load(true).catch(x => toast(x.message)); }, 160) }), list, more);
  const b = h("button", { "aria-expanded": "false", onclick: () => { items.hidden = !items.hidden; b.setAttribute("aria-expanded", !items.hidden); if (!items.hidden && !offset) load(true).catch(e => toast(e.message)); } }, s.title, h("span.n", s.direct !== s.count ? `${fmt(s.count)} (${fmt(s.direct)} direct)` : fmt(s.count)));
  return h("div.sect", b, items);
}
async function selectEdge(id) {
  X.sel = { id, edge: true }; G.live.sel = id; G.live.draw();
  let e; try { e = await get("edge", { id }); } catch (x) { return toast(x.message); }
  if (!X.sel || X.sel.id !== id) return; const c = e.change, all = S.overview.exposure.users_exposed;
  info(h("span.muted.small", "Relationship"), h("h2", { style: "font-size:17px;margin:2px 0 8px" }, e.label),
    h("div", { style: "display:grid;gap:3px;justify-items:start" }, nodeCell(e.src, () => select(e.src.id)), h("span.dim", { style: "margin-left:5px" }, "↓"), nodeCell(e.dst, () => select(e.dst.id))),
    h("p", { style: "margin:12px 0 4px" }, e.explain), e.trust === "inferred" && h("p.muted.small", "Inferred: the data suggests this works, but it wasn't observed directly."), e.note && h("p.muted.small", e.note),
    h("h3", "How to fix it"), h("p", e.fix), c && h("div.row", { style: "margin:6px 0" }, effort(c.effort)), c && c.effort_reason && h("p.muted.small", c.effort_reason),
    c && [h("h3", "What changes"), h("p", c.effect), c.note && h("p.muted.small", c.note),
      all > 0 && h("div.stats", h("div", { style: "grid-column:1/-1" }, h("b", `${fmt(all)} → ${fmt(e.exposed_after)}`), e.cut_off ? "exposed users if you make only this change" : "exposed users: on its own this doesn't cut anyone off, because each has another route")),
      h("div.row.wrap", h("button.btn.sm" + (e.kept ? ".on" : ""), { title: "Fix plans will never remove this", onclick: async () => { try { await send("mark", { kind: "keep", value: `${e.src.name}->${e.dst.name}`, on: !e.kept }); S.overview = await get("overview"); toast(e.kept ? "Fix plans may remove it again" : "Fix plans will work around it"); selectEdge(id); } catch (x) { toast(x.message); } } }, e.kept ? "Required access ✓" : "They need this access"))],
    e.command && h("details", { style: "margin-top:16px" }, h("summary", "Validate it (authorized testing only)"), copyBox(e.command)));
}

// ── Users and groups ────────────────────────────────────────────────────────
const RISK = { roast: "Kerberoastable", asrep: "AS-REP roastable", never: "Password never expires" };
PAGES.people = async (main, live) => {
  document.title = `Users and groups · ${S.overview.domain}`;
  const all = {}, list = h("div.tablebox.people"), bar = h("div.stagebar.wrap"), drawer = h("aside.pane.info", { hidden: true, "aria-label": "Details" }), split = h("div.split", h("div.stage", bar, list), drawer); put(main, split);
  const risks = r => [r.tier0 ? "Tier-0" : r.route ? "Route to Tier-0" : "", ...(r.flags || []).map(f => RISK[f])].filter(Boolean).join(", ");
  const COLS = { user: [["Name", "name"], ["Display name", "title"], ["Risks", risks], ["Groups", "groups"], ["Password set", "pwd"], ["Last sign-in", "seen"]],
    group: [["Name", "name"], ["Members", r => r.all ? Infinity : r.members], ["Controls", "controls"], ["Risks", risks], ["Description", "title"]] };
  const ONLY = { user: { tier0: ["Tier-0", r => r.tier0], route: ["Route to Tier-0", r => r.route], roast: ["Kerberoastable", r => r.flags.includes("roast")], asrep: ["AS-REP roastable", r => r.flags.includes("asrep")], never: ["Password never expires", r => r.flags.includes("never")], owned: ["Owned", r => r.owned], off: ["Disabled", r => r.disabled] },
    group: { tier0: ["Tier-0", r => r.tier0], route: ["Route to Tier-0", r => r.route], power: ["Controls something", r => r.controls > 0], empty: ["No members in the data", r => !r.members && !r.all] } };
  const val = (r, c) => typeof c === "function" ? c(r) : r[c], shown = (r, c) => { const v = val(r, c); return v === Infinity ? "Every account" : v; };
  let limit = 200;
  const found = () => {
    const q = P.q.trim().toUpperCase(), o = ONLY[P.kind][P.only], rows = all[P.kind].filter(r => (!q || r.name.toUpperCase().includes(q) || r.title.toUpperCase().includes(q)) && (!o || o[1](r)));
    const c = COLS[P.kind].find(x => x[0] === P.sort); if (!c) return rows;
    return rows.sort((a, b) => { const x = val(a, c[1]), y = val(b, c[1]); if ((x === "") !== (y === "")) return x === "" ? 1 : -1; return P.dir * (typeof x === "number" ? (x > y) - (x < y) : String(x).localeCompare(String(y), undefined, { numeric: true })) || a.id.localeCompare(b.id); });
  };
  const top = () => put(bar, h("div.seg", [["user", "Users"], ["group", "Groups"]].map(([k, t]) => h("button" + (P.kind === k ? ".on" : ""), { "aria-pressed": (P.kind === k) + "", onclick: () => { P.kind = k; P.only = P.sort = ""; limit = 200; shut(); load(); } }, t))), h("span.muted", { id: "pcount", role: "status" }),
    h("div.right.row.wrap", h("input", { type: "search", placeholder: "Filter by name", "aria-label": "Filter by name", style: "width:190px", value: P.q, oninput: debounce(e => { P.q = e.target.value; limit = 200; draw(); }, 100) }),
      h("select", { "aria-label": "Show only", style: "width:auto", onchange: e => { P.only = e.target.value; limit = 200; draw(); } }, [["", "Everything"], ...Object.entries(ONLY[P.kind]).map(([k, v]) => [k, v[0]])].map(([v, t]) => { const o = h("option", { value: v }, t); o.selected = P.only === v; return o; })),
      h("button.btn.sm", { onclick: () => { const C = COLS[P.kind].slice(1); saveCsv({ columns: [...C.map(c => c[0]), "State"], rows: found().map(r => ({ ...r, cols: [...C.map(c => shown(r, c[1])), r.disabled ? "Disabled" : ""] })) }, P.kind + "s"); } }, "Save CSV")));
  const draw = () => {
    const rows = found(), n = all[P.kind].length, C = COLS[P.kind], cell = (r, c) => c === "title" ? h("span.muted", r.title) : c === risks ? h("span.row.wrap", { style: "gap:4px" }, !r.tier0 && r.route && h("span.tag.own", "Route to Tier-0"), (r.flags || []).map(f => h("span.tag", RISK[f]))) : typeof shown(r, c) === "number" ? fmt(shown(r, c)) : shown(r, c) || h("span.dim", "Unknown");
    $("#pcount").textContent = rows.length === n ? plural(n, P.kind) : `${fmt(rows.length)} of ${plural(n, P.kind)}`;
    put(list, rows.length ? h("table", h("thead", h("tr", C.map(([t]) => h("th", { "aria-sort": P.sort === t ? (P.dir > 0 ? "ascending" : "descending") : null }, h("button", { onclick: () => { P.dir = P.sort === t ? -P.dir : 1; P.sort = t; draw(); } }, t))))),
      h("tbody", rows.slice(0, limit).map(r => h("tr.click" + (P.sel === r.id ? ".sel" : ""), { onclick: () => pick(r.id) }, h("td", nodeCell(r, () => pick(r.id))), C.slice(1).map(([, c]) => h("td" + (c === "title" || c === risks ? "" : ".num"), cell(r, c))))))) : h("div.empty", n ? "Nothing matches these filters." : `This collection has no ${P.kind}s.`),
      rows.length > limit && h("div.empty", h("button.btn", { onclick: () => { limit += 1000; draw(); } }, `Show more (${fmt(rows.length - limit)} left)`)));
  };
  const shut = () => { P.sel = ""; drawer.hidden = true; split.classList.remove("open"); };
  const pick = async id => {
    P.sel = id; draw(); let d; try { d = await get("node", { id }); } catch (e) { return toast(e.message); } if (P.sel !== id || !live()) return;
    const n = d.node; drawer.hidden = false; split.classList.add("open"); drawer.scrollTop = 0;
    put(drawer, h("button.btn.quiet.sm", { style: "float:right", "aria-label": "Close details", onclick: () => { shut(); draw(); } }, "×"), h("div.row", icon(n.kind), h("span.muted.small", KIND[n.kind]), tags(n)), h("h2", { style: "font-size:17px;margin:4px 0 10px;overflow-wrap:anywhere" }, n.name),
      h("div.row.wrap", h("button.btn.sm.primary", { onclick: () => showNode(n) }, "Show on the graph"), !n.tier0 && h("button.btn.sm", { onclick: async () => { X.from = n; X.to = null; X.tab = "path"; await showNode(n); findPath(); } }, "Routes to Tier-0")),
      facts(d));
  };
  const load = async () => {
    top(); if (!all[P.kind]) { put(list, h("div.empty", busy("Loading"))); const kind = P.kind; try { all[kind] = (await get("directory", { kind })).rows; } catch (e) { return put(list, h("div.note.error", e.message)); } if (!live() || P.kind !== kind) return; } draw();
  };
  await load(); if (P.sel && live()) pick(P.sel);
};

// ── Findings ────────────────────────────────────────────────────────────────
const STATUS = { open: "Open", in_progress: "In progress", fixed: "Fixed", accepted_risk: "Accepted risk", false_positive: "False positive" };
PAGES.findings = async (main, live) => {
  const data = await get("findings"); if (!live()) return; document.title = `Findings · ${S.overview.domain}`;
  const list = h("div.tablebox"), drawer = h("aside.pane.info", { hidden: true, "aria-label": "Finding" }), split = h("div.split", h("div.stage", bar(), list), drawer); put(main, split);
  function bar() {
    const sel = (label, key, opts) => h("select", { "aria-label": label, style: "width:auto", onchange: e => { F[key] = e.target.value; draw(); } }, opts.map(([v, t]) => { const o = h("option", { value: v }, t); o.selected = F[key] === v; return o; }));
    return h("div.stagebar.wrap", h("h2", { id: "fcount" }), h("div.right.row.wrap", h("input", { type: "search", placeholder: "Filter by name", "aria-label": "Filter by name", style: "width:190px", value: F.q, oninput: e => { F.q = e.target.value; draw(); } }),
      sel("Severity", "sev", [["", "All severities"], ["CRITICAL", "Critical"], ["HIGH", "High"], ["MEDIUM", "Medium"], ["LOW", "Low"]]), sel("Status", "status", [["", "Any status"], ...Object.entries(STATUS)]),
      h("label.check", h("input", { type: "checkbox", checked: F.quick, onchange: e => { F.quick = e.target.checked; draw(); } }), "Easy fixes only"), h("a.btn.sm", { href: dl("csv"), download: "" }, "Save CSV")));
  }
  const draw = () => {
    const q = F.q.toUpperCase(), rows = data.findings.filter(f => (!q || (f.title + f.affected).toUpperCase().includes(q)) && (!F.sev || f.severity === F.sev) && (!F.status || f.status === F.status) && (!F.quick || f.quick_win));
    $("#fcount").textContent = rows.length === data.findings.length ? plural(rows.length, "finding") : `${fmt(rows.length)} of ${plural(data.findings.length, "finding")}`;
    put(list, rows.length ? h("table", h("thead", h("tr", ["Severity", "Finding", "Users cut off", "Effort", "Status"].map(t => h("th", t)))), h("tbody", rows.map(f => h("tr.click" + (F.sel === f.id ? ".sel" : ""), { onclick: () => pick(f.id) }, h("td", pill(f.severity)), h("td", h("button.linkish", { style: "color:var(--fg)" }, f.title), h("div.muted.small", f.fix)), h("td.num", (f.impact && f.impact.users_cut_off) ? fmt(f.impact.users_cut_off) : "–"), h("td", f.effort && h("span." + f.effort, f.effort)), h("td", STATUS[f.status])))))
      : h("div.empty", data.findings.length ? "No finding matches these filters." : "No findings in this collection."));
  };
  const pick = async id => {
    F.sel = id; draw(); let f; try { f = await get("finding", { id }); } catch (e) { return toast(e.message); }
    const save = async patch => { Object.assign(f, patch); try { await send("status", { entries: { [id]: { status: f.status, notes: f.notes || "", changed: new Date().toISOString().slice(0, 10) } } }); const r = data.findings.find(x => x.id === id); Object.assign(r, { status: f.status, notes: f.notes }); draw(); S.overview = null; get("overview").then(o => { S.overview = o; }); } catch (e) { toast(e.message); } };
    drawer.hidden = false; split.classList.add("open"); drawer.scrollTop = 0;
    const lines = (t, l) => l && l.length > 0 && [h("h3", t), h("ul", { style: "margin:4px 0;padding-left:18px" }, l.map(x => h("li", typeof x === "string" ? x : JSON.stringify(x))))];
    const opts = (f.fix_options || []).filter(o => o.fix);
    put(drawer, h("button.btn.quiet.sm", { style: "float:right", "aria-label": "Close", onclick: () => { F.sel = ""; drawer.hidden = true; split.classList.remove("open"); draw(); } }, "×"),
      h("div.row", pill(f.severity), f.quick_win && h("span.tag", "Easy fix")), h("h2", { style: "font-size:17px;margin:6px 0 10px;overflow-wrap:anywhere" }, f.title),
      h("div.row.wrap", f.objects.slice(0, 4).map(n => h("button.btn.sm", { onclick: () => showNode(n) }, `Show ${n.label}`))),
      h("h3", "Why it matters"), h("p", f.why_critical), h("p.muted.small", { style: "margin-top:4px" }, f.description),
      h("h3", "What to do"), opts.length ? h("ul.list", opts.map(o => h("li", o.fix, " ", effort(o.effort), o.effort_reason && h("div.muted.small", o.effort_reason)))) : lines("", f.remediation),
      h("h3", "Status"), h("div.row", h("select", { "aria-label": "Status", onchange: e => save({ status: e.target.value }) }, Object.entries(STATUS).map(([v, t]) => { const o = h("option", { value: v }, t); o.selected = v === (f.status || "open"); return o; }))),
      h("textarea", { rows: 3, placeholder: "Notes for your team", "aria-label": "Notes", style: "margin-top:7px", onchange: e => save({ notes: e.target.value }) }, f.notes || ""),
      opts.length > 0 && lines("Also recommended", f.remediation), lines("How to detect it", f.detection),
      f.mitre && f.mitre.length > 0 && [h("h3", "MITRE ATT&CK"), h("p", f.mitre.map(m => typeof m === "string" ? m : [m.id, m.name].filter(Boolean).join(" ")).join(", "))],
      f.commands && f.commands.length > 0 && h("details", { style: "margin-top:14px" }, h("summary", "Validate it (authorized testing only)"), copyBox(f.commands.join("\n"))),
      f.evidence && f.evidence.length > 0 && h("details", { style: "margin-top:10px" }, h("summary", `Evidence (${f.evidence.length})`), h("pre", JSON.stringify(f.evidence.slice(0, 50), null, 1))));
  };
  draw(); if (F.sel && data.findings.some(f => f.id === F.sel)) pick(F.sel);
};
const dl = kind => "/export?" + qs({ c: S.c, kind });

// ── Fix plan ────────────────────────────────────────────────────────────────
PAGES.fix = async (main, live) => {
  document.title = `Fix plan · ${S.overview.domain}`; const x = S.overview.exposure, ch = x.plan ? x.plan.changes : [], cr = S.overview.cracked.accounts;
  const num = h("span.big"), say = h("span.say"), barI = h("i"), who = h("p.muted"), steps = h("ol.steps"), cracks = h("ul.steps");
  const run = async () => {
    const r = await send("whatif", { cuts: [...S.cuts], cracked: [...S.cracked] }); if (!live()) return;
    num.textContent = fmt(r.exposed); num.className = "big" + (r.exposed ? "" : " ok"); say.textContent = `of ${fmt(r.total)} users can take over ${S.overview.domain}`; barI.style.width = r.percent + "%";
    who.textContent = !r.exposed ? "Nobody has a route left in this data." : r.everyone ? (S.cracked.size ? "Any domain user can request the ticket, so one cracked password exposes everyone." : "A route is open to every user.") : "Still exposed: " + r.sample.join(", ") + (r.exposed > r.sample.length ? ` and ${fmt(r.exposed - r.sample.length)} more.` : ".");
  };
  const toggle = (set, id) => { set.has(id) ? set.delete(id) : set.add(id); paintSteps(); run().catch(e => toast(e.message)); };
  const paintSteps = () => {
    put(steps, ch.map((c, i) => h("li" + (S.cuts.has(c.id) ? ".done" : ""), h("button.btn.sm" + (S.cuts.has(c.id) ? ".on" : ""), { "aria-pressed": S.cuts.has(c.id) + "", onclick: () => toggle(S.cuts, c.id) }, S.cuts.has(c.id) ? "Undo" : "Try it"),
      h("div.grow", h("div.what", `${i + 1}. ${c.fix}`), h("div.muted.small", c.effect), h("div.row.wrap", { style: "margin-top:5px" }, effort(c.effort), h("button.linkish.small", { onclick: () => { X.view = null; edgePage(c); } }, "Show on the graph"))), h("div.left", h("b", fmt(c.users_after)), "users left"))));
    put(cracks, cr.map(a => h("li", h("button.btn.sm" + (S.cracked.has(a.account) ? ".on" : ""), { "aria-pressed": S.cracked.has(a.account) + "", onclick: () => toggle(S.cracked, a.account) }, S.cracked.has(a.account) ? "Undo" : "Assume cracked"), h("div.grow", h("div", { style: "font-weight:550" }, a.account), h("div.muted.small", sentence(a.facts.join(", ")) + ". " + a.fix)), a.after_plan && h("div.left", "Stays open", h("br"), "after the plan"))));
  };
  paintSteps(); const alt = h("div", busy("Comparing options"));
  const reports = [["fixes", "Fix script (PowerShell)", "Dry run by default, with backup and rollback. Read it and test it in a lab first."], ["html", "Report (HTML)", "Everything on one page, for reading or printing."], ["explorer", "Interactive report (HTML)", "One file you can send. It works offline."], ["csv", "Spreadsheet (CSV)", "One row per finding."], ["markdown", "Markdown", "For a wiki or a ticket."], ["json", "JSON", "For scripts and CI."]];
  put(main, h("div.page", h("h1", "Fix plan"), h("p.lead", ch.length ? `The fewest changes that leave no user a route to Tier-0. Try them here first: nothing in your domain is touched.` : x.users_exposed ? x.plan_note : "No user has a route to Tier-0 in this data."),
    h("div.grid", h("section.card.hero.s12", { style: "position:sticky;top:0;z-index:5" }, h("div.row", { style: "align-items:baseline;gap:14px;flex-wrap:wrap" }, num, say, ch.length > 0 && h("div.right.row", h("button.btn", { onclick: () => { ch.forEach(c => S.cuts.add(c.id)); paintSteps(); run(); } }, "Try all"), h("button.btn.quiet", { onclick: () => { S.cuts.clear(); S.cracked.clear(); paintSteps(); run(); } }, "Reset"))), h("div.bar", barI), who),
      ch.length > 0 && h("section.card.s7", h("h2", "Changes, in order"), h("p.sub", "The count is what is left after each change and the ones above it."), steps, x.plan_note && h("p.muted", x.plan_note)),
      h("div" + (ch.length ? ".s5" : ".s12"), { style: "display:grid;grid-template-columns:minmax(0,1fr);gap:16px;align-content:start" },
        cr.length > 0 && h("section.card", h("h2", "Then the passwords"), h("p.sub", "The changes on the left don't help if one of these is cracked."), cracks),
        h("section.card", h("h2", "Take it with you"), h("ul.list", reports.map(([k, t, d]) => h("li", h("a", { href: dl(k), download: "", style: "font-weight:550" }, t), h("div.muted.small", d)))))),
      h("section.card.s12", h("h2", S.overview.owned ? "Options for your owned accounts" : "Other ways to do it"), h("p.sub", S.overview.owned ? "Each option breaks every route from the accounts you marked as owned." : "Each option breaks every route open to every domain user. Mark accounts as owned in Explore to compare options for them."), alt))));
  run().catch(e => toast(e.message));
  const p = await get("plans"); if (!live()) return;
  put(alt, p.plans.length ? h("div.grid", p.plans.map(o => h("div.s4", h("h3", { style: "font-size:14px;margin-bottom:2px" }, o.title), h("p.muted.small", o.summary), h("ul.list", o.changes.map(c => h("li", c.fix, " ", effort(c.effort), h("div.muted.small", c.effect))))))) : h("p.muted", S.overview.owned ? "Your owned accounts have no route to Tier-0." : "No route is open to every user, so there is nothing to compare here."));
};
async function edgePage(c) { const from = { name: c.from, id: "" }; location.hash = "#/explore"; const s = await get("search", { q: c.from }).catch(() => []); await showNode(s.find(n => n.name === from.name) || s[0]); selectEdge(c.id); }

// ── Progress ────────────────────────────────────────────────────────────────
PAGES.progress = async (main, live) => {
  const runs = S.overview.history, others = runs.filter(r => r.id !== S.c); document.title = `Progress · ${S.overview.domain}`;
  const out = h("div"), before = others.filter(r => r.date <= S.overview.collected).pop() || others[0];
  const compare = async id => {
    put(out, busy("Comparing")); let r; try { r = await get("compare", { with: id }); } catch (e) { return put(out, h("div.note.error", e.message)); } if (!live()) return;
    const e = r.exposure, d = (e.after ?? 0) - (e.before ?? 0), names = l => (l || []).slice(0, 12).map(n => h("li", n)), extra = l => (l || []).length > 12 && h("li.muted", `and ${fmt(l.length - 12)} more`);
    const col = (t, l, cls) => h("section.card.s4", h("h2." + cls, `${t}: ${fmt(l.length)}`), l.length ? h("ul.list", l.slice(0, 40).map(f => h("li", h("span", f.title), " ", pill(f.severity)))) : h("p.muted", "None."));
    put(out, h("div.grid", h("section.card.s12", h("div.row.wrap", { style: "gap:26px" }, h("div", h("div.delta" + (d > 0 ? ".up" : d < 0 ? ".down" : ""), d === 0 ? "No change" : (d > 0 ? "+" : "−") + fmt(Math.abs(d))), h("div.muted", "exposed users")), h("div.muted", `From ${r.old.name} (${r.old.date}) to ${r.new.name} (${r.new.date}).`, h("br"), `${fmt(r.relationships.removed)} relationships gone, ${fmt(r.relationships.added)} new.`))),
      col("New findings", r.findings.new, r.findings.new.length ? "up" : ""), col("Gone since then", r.findings.fixed, "down"), col("Still there", r.findings.unchanged, ""),
      (e.newly_exposed || []).length > 0 && h("section.card.s6", h("h2.up", `Newly exposed: ${fmt(e.newly_exposed.length)}`), h("ul.list", names(e.newly_exposed), extra(e.newly_exposed))),
      (e.no_longer_exposed || []).length > 0 && h("section.card.s6", h("h2.down", `No longer exposed: ${fmt(e.no_longer_exposed.length)}`), h("ul.list", names(e.no_longer_exposed), extra(e.no_longer_exposed)))));
  };
  put(main, h("div.page", h("h1", "Progress"), h("p.lead", "Is the domain getting better, and did a change bring something back?"),
    h("div.grid", { style: "margin-bottom:16px" }, h("section.card.s7", h("h2", "Exposed users"), h("p.sub", "Each collection of " + S.overview.domain + "."), trend(runs)),
      h("section.card.s5", { style: "align-self:start" }, h("h2", "Compare with"), others.length ? h("select", { style: "margin-top:10px", "aria-label": "Earlier collection", onchange: e => compare(e.target.value) }, others.slice().reverse().map(r => { const o = h("option", { value: r.id }, `${r.name} (${r.date})`); o.selected = before && r.id === before.id; return o; })) : h("p.muted", { style: "margin-top:6px" }, "Upload another collection of this domain, on the Data page, to compare the two."))), out));
  if (before) compare(before.id);
};

// ── Data ────────────────────────────────────────────────────────────────────
PAGES.data = async (main, live) => {
  await refreshState(); if (!S.c) return route(); const m = await get("marks"); if (!live()) return; document.title = "Data · HorusEye";
  const card = c => h("tr", h("td", h("div.row", h("b", c.name || "Unnamed"), c.id === S.c && h("span.tag", "Viewing")), h("div.muted.small", c.files.map(f => f.name).join(", ")), c.state === "failed" && h("div.up.small", c.error)),
    h("td", c.domains && c.domains.length > 1 ? h("select", { "aria-label": "Domain", onchange: async e => { try { await call("update", { c: c.id, domain: e.target.value }); await call("analyze", { c: c.id }); await waitFor(c.id, t => toast(t)); await refreshState(); open(c.id); } catch (x) { toast(x.message); } } }, c.domains.map(d => { const o = h("option", { value: d.name }, `${d.name} (${fmt(d.users)} users)`); o.selected = d.name === c.domain; return o; })) : c.domain),
    h("td", h("input", { type: "date", value: c.collected || "", "aria-label": "Collected on", onchange: async e => { try { await call("update", { c: c.id, collected: e.target.value }); await call("analyze", { c: c.id }); await waitFor(c.id, () => {}); S.overview = null; route(); } catch (x) { toast(x.message); } } })),
    h("td.num", c.summary ? `${fmt(c.summary.users_exposed)} of ${fmt(c.summary.users_total)}` : "–"),
    h("td", h("div.row", c.state === "ready" && c.id !== S.c && h("button.btn.sm", { onclick: () => open(c.id) }, "Open"), h("button.btn.sm.quiet", { onclick: async () => { const n = await askText("Rename collection", "Name", c.name); if (n) { await call("update", { c: c.id, name: n }); route(); } } }, "Rename"),
      h("button.btn.sm.quiet", { onclick: async () => { if (await confirmBox(`Delete ${c.name || "this collection"}?`, "The uploaded files and results are removed from this computer. Marks and notes for the domain stay.", "Delete")) { await call("delete", { c: c.id }); if (c.id === S.c) { S.c = ""; S.overview = null; } await refreshState(); if (!S.c) { const r = S.state.collections.find(x => x.state === "ready"); if (r) return open(r.id, "data"); } route(); } } }, "Delete"))));
  const un = (kind, value) => h("button.btn.sm.quiet", { "aria-label": "Remove " + value, onclick: async () => { await send("mark", { kind, value, on: false }).catch(e => toast(e.message)); S.overview = null; route(); } }, "Remove");
  const marks = (title, text, items) => h("section.card.s4", h("h2", title), h("p.sub", text), items.length ? h("ul.list", items) : h("p.muted", "None yet."));
  put(main, h("div.page", h("h1", "Data"), h("p.lead", "Everything stays in ", h("span.mono", S.state.folder), " on this computer."),
    dropzone(), h("div", { id: "work" }), S.state.collections.every(c => c.domain !== "LUXOR.LAB") && h("button.btn", { id: "sample", onclick: sample, style: "margin-bottom:16px" }, "Add the sample domain"),
    h("section.card", { style: "padding:4px 8px;overflow:auto;margin-bottom:16px" }, h("table", h("thead", h("tr", ["Collection", "Domain", "Collected on", "Exposed users", ""].map(t => h("th", t)))), h("tbody", S.state.collections.map(card)))),
    h("div.grid", marks("Owned", "Accounts and computers you control in a test. Routes can start here.", m.owned.map(n => h("li.row", nodeCell(n), h("span.right", un("owned", n.name))))),
      marks("Extra Tier-0", "Objects you added to the ones that control the domain.", m.tier0.map(n => h("li.row", nodeCell(n), h("span.right", un("tier0", n.name))))),
      marks("Required access", "Fix plans never remove these.", m.keep.map(k => h("li.row", h("span.grow", { style: "overflow-wrap:anywhere" }, k.replace("->", " → ")), un("keep", k)))))));
};

// ── Dialogs ─────────────────────────────────────────────────────────────────
function dialog(build) { return new Promise(res => { const d = h("dialog"); const done = v => { d.close(); d.remove(); res(v); }; put(d, build(done)); d.addEventListener("cancel", () => { d.remove(); res(null); }); document.body.append(d); d.showModal(); }); }
const askText = (title, label, value) => dialog(done => { const i = h("input", { type: "text", value: value || "", maxlength: 80 }); return h("form", { onsubmit: e => { e.preventDefault(); done(i.value.trim() || null); } }, h("h2", title), h("label.field", label, i), h("div.row", h("button.btn.primary", "Save"), h("button.btn", { type: "button", onclick: () => done(null) }, "Cancel"))); });
const confirmBox = (title, text, yes) => dialog(done => [h("h2", title), h("p.muted", { style: "margin-bottom:16px" }, text), h("div.row", h("button.btn.primary", { onclick: () => done(true) }, yes), h("button.btn", { onclick: () => done(null) }, "Cancel"))]);

for (const ev of ["dragover", "drop"]) addEventListener(ev, e => { if (!e.target.closest || !e.target.closest(".drop")) e.preventDefault(); });
boot();
