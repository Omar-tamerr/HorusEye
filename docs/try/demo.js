"use strict";
/* Answers the dashboard's requests from recorded data, so the real page runs on
   a website with no server. Answers come from the real engine, recorded by
   scripts/build_dashboard_demo.py. Route search, object search and the search
   builder are computed here the same way the engine does it, and checked
   against it by tests/test_dashboard_demo.py. Nothing you do leaves the page. */
(function () {
  const web = window.fetch.bind(window), INSTALL = "Install HorusEye to do this. It's free.";
  const file = async name => { const r = await web(name); if (!r.ok) throw new Error("The demo's data didn't load. Reload the page."); return r.json(); };
  const once = {}; const load = name => once[name] || (once[name] = file(name).catch(e => { delete once[name]; throw e; }));
  const notes = {}, searches = [];                           // kept until the page is closed

  class Collection {
    constructor(d) { this.d = d; this.at = new Map(d.nodes.map((n, i) => [n.id, i])); this.rel = new Map(d.edges.map((e, i) => [e.id, i])); this.remote = new Set(d.remote); this.weak = new Set(d.conditional); }
    open(x) {                                                // numbers back to nodes and relationships
      if (Array.isArray(x)) return x.map(v => this.open(v));
      if (!x || typeof x !== "object") return x;
      const out = "$n" in x ? { ...this.d.nodes[x.$n] } : "$e" in x ? { ...this.d.edges[x.$e] } : {};
      for (const [k, v] of Object.entries(x)) if (k !== "$n" && k !== "$e") out[k] = this.open(v);
      return out;
    }
    id(name) { return String(name || "").trim().toUpperCase().split("@")[0]; }
    index(name) { const u = String(name || "").trim().toUpperCase(); return this.at.has(u) ? this.at.get(u) : this.at.get(this.id(name)); }
    need(name, what) { const i = this.index(name); if (i === undefined) throw new Error(what || "This object isn't in the collection."); return i; }

    search(q, kind) {
      q = (q || "").trim().toUpperCase(); if (!q) return [];
      const hits = [];
      this.d.nodes.forEach((n, i) => {
        if (kind && n.kind !== kind) return;
        const name = n.name.toUpperCase(), f = this.d.facts[i];
        const rank = name.includes(q) ? (n.id === q || name === q ? 0 : n.id.startsWith(q) ? 1 : 2) : f[15].includes(q) || (q.length > 2 && f[16].includes(q)) ? 3 : -1;
        if (rank >= 0) hits.push([rank, n.tier0 ? 0 : 1, name.length, name, n.id, i]);
      });
      hits.sort((a, b) => { for (let k = 0; k < 5; k++) if (a[k] !== b[k]) return a[k] < b[k] ? -1 : 1; return 0; });
      return hits.slice(0, 20).map(h => ({ ...this.d.nodes[h[5]] }));
    }

    path(from, to, skip, remote) {
      const { nodes, edges, out, every } = this.d, LIMIT = 400;
      const a = this.need(from, `${from} isn't in this collection.`), b = to ? this.need(to, `${to} isn't in this collection.`) : -1;
      const goal = i => to ? i === b : !!nodes[i].tier0, label = nodes[a].label;
      if (goal(a)) return { nodes: [{ ...nodes[a] }], edges: [], hops: 0, message: to ? "The start and the end are the same object." : `${label} is already Tier-0.` };
      const dist = new Map([[a, 0]]), parents = new Map(), queue = [a]; let best = null;
      for (let k = 0; k < queue.length; k++) {
        const n = queue[k]; if (best !== null && dist.get(n) >= best) break;
        for (const e of every[n].concat(out[n])) {
          if (skip.has(edges[e].type) || this.weak.has(e) || (!remote && this.remote.has(e))) continue;
          const t = this.at.get(edges[e].to);
          if (!dist.has(t)) { dist.set(t, dist.get(n) + 1); queue.push(t); if (goal(t) && best === null) best = dist.get(t); }
          if (dist.get(t) === dist.get(n) + 1) { if (!parents.has(t)) parents.set(t, []); parents.get(t).push(e); }
        }
      }
      if (best === null) return { nodes: [{ ...nodes[a] }].concat(to ? [{ ...nodes[b] }] : []), edges: [], hops: null, message: "No route in this data" + (skip.size ? " with those relationship types left out." : ".") };
      const todo = [...dist].filter(([i, d]) => d === best && goal(i)).map(([i]) => i).sort((x, y) => nodes[x].id < nodes[y].id ? -1 : 1), ends = todo.length, seen = new Set(), used = []; let total = 0;
      while (todo.length) {
        const n = todo.pop(); if (seen.has(n)) continue; seen.add(n);
        for (const e of parents.get(n) || []) { total++; if (used.length < LIMIT) { used.push(e); todo.push(this.at.get(edges[e].from)); } }
      }
      const order = new Set([a]), rel = new Map();
      for (const e of used) { if (rel.has(edges[e].id)) continue; rel.set(edges[e].id, e); order.add(this.at.get(edges[e].from)); order.add(this.at.get(edges[e].to)); }
      return { nodes: [...order].map(i => ({ ...nodes[i], depth: dist.get(i) || 0 })), edges: [...rel.values()].map(e => ({ ...edges[e] })), hops: best, ends, truncated: total > used.length, message: "" };
    }

    upstream(t) {                                            // everything that can take control of t
      const { edges, out } = this.d;
      if (!this.into) { this.into = this.d.nodes.map(() => []); out.forEach((l, i) => l.forEach(e => { if (!this.remote.has(e) && !this.weak.has(e)) this.into[this.at.get(edges[e].to)].push(i); })); }
      const seen = new Set([t]), todo = [t];
      while (todo.length) for (const i of this.into[todo.pop()]) if (!seen.has(i)) { seen.add(i); todo.push(i); }
      seen.delete(t); return seen;
    }

    find(spec, filters) {
      const { nodes, facts } = this.d, kind = spec.kind || "user", yes = v => v === true || v === "true" || v === "yes" || v === 1;
      const text = k => v => { const u = v.toUpperCase(); return i => facts[i][k].toUpperCase().includes(u); }, flag = k => v => i => !!facts[i][k] === v, over = k => v => i => facts[i][k] > v;
      const tests = {
        name: v => { const u = v.toUpperCase(); return i => nodes[i].name.toUpperCase().includes(u); }, description: text(0), location: text(1), os: text(2),
        enabled: flag(3), tier0: flag(4), owned: v => i => !!nodes[i].owned === v, own_route: flag(5), route: v => i => (!!facts[i][5] || (this.d.broad_hit && nodes[i].kind === "user")) === v,
        spn: flag(6), preauth: flag(7), never: flag(8), pwd_age: over(9), last_logon: over(10), unconstrained: flag(11), laps: v => i => facts[i][12] >= 0 && !!facts[i][12] === v,
        member_of: v => { const g = this.index(v); return i => facts[i][13].includes(g); }, can_reach: v => { const up = this.upstream(this.index(v)); return i => up.has(i); }, members: v => i => facts[i][14] >= v,
      };
      const all = (spec.where || []).map(c => {
        const f = filters.find(x => x.id === c.field); if (!f) throw new Error("Unknown condition: " + c.field);
        if (f.kinds !== "*" && !f.kinds.split(" ").includes(kind)) throw new Error(`'${f.label}' doesn't apply to a ${kind}.`);
        let v = c.value;
        if (f.type === "bool") v = yes(v);
        else if (f.type === "number") { if (String(v ?? "").trim() === "" || !isFinite(v)) throw new Error(`'${v ?? ""}' is not a number`); v = Number(v); }
        else { v = String(v || "").trim(); if (!v) throw new Error(`Enter a value for '${f.label}'.`); if (f.type === "object" && this.index(v) === undefined) throw new Error(`${v} isn't in this collection.`); }
        return tests[f.id](v);
      });
      const hits = nodes.map((n, i) => i).filter(i => nodes[i].kind === kind && all.every(t => t(i)));
      hits.sort((a, b) => (nodes[a].tier0 ? 0 : 1) - (nodes[b].tier0 ? 0 : 1) || facts[b][5] - facts[a][5] || (nodes[a].id < nodes[b].id ? -1 : 1));
      return { columns: ["Route to Tier-0", "State"], rows: hits.slice(0, 1000).map(i => ({ ...nodes[i], cols: [nodes[i].tier0 ? "Tier-0" : facts[i][5] ? "Yes" : "", nodes[i].disabled ? "Disabled" : ""] })), total: hits.length, title: "Search results", help: "" };
    }
  }

  const spaces = {};
  const space = async c => { if (!/^(sep|dec)$/.test(c || "")) throw new Error("This collection isn't in the demo."); return spaces[c] || (spaces[c] = new Collection(await load(`data-${c}.json`))); };
  const noted = f => notes[f.id] ? { ...f, ...notes[f.id] } : f;

  async function answer(what, q, b) {
    if (what === "state") return load("state.json");
    if (/^(create|upload|analyze)$/.test(what)) throw new Error("This online demo doesn't take files, so nobody's domain data ends up on a website. " + INSTALL);
    if (/^(mark|update|delete|sample)$/.test(what)) throw new Error("The online demo can't save this. " + INSTALL);
    const w = await space(b ? b.c : q.c), d = w.d;
    switch (what) {
      case "overview": case "plans": return w.open(d[what]);
      case "marks": return { ...w.open(d.marks), searches: searches.slice() };
      case "directory": { const kind = q.kind || "user"; if (!d.directory[kind]) throw new Error("Choose users or groups."); return { kind, rows: w.open(d.directory[kind]) }; }
      case "findings": { const r = w.open(d.findings); r.findings = r.findings.map(noted); return r; }
      case "finding": if (!d.finding[q.id]) throw new Error("This finding is no longer in the collection."); return noted(w.open(d.finding[q.id]));
      case "search": return w.search(q.q, q.kind);
      case "node": return w.open(d.node[w.need(q.id)]);
      case "expand": return w.open(d.expand[w.need(q.id)]);
      case "section": { const s = (q.q || "").toUpperCase(), at = Number(q.offset || 0), rows = (d.section[`${w.need(q.id)}/${q.key}`] || []).filter(r => !s || d.nodes[r.$n].name.toUpperCase().includes(s)); return { total: rows.length, rows: w.open(rows.slice(at, at + 100)) }; }
      case "edge": { const i = w.rel.get(q.id); if (i === undefined || !d.edge[i]) throw new Error("This relationship isn't in the collection."); return w.open(d.edge[i]); }
      case "query": if (!d.query[q.id]) throw new Error("Unknown question."); return w.open(d.query[q.id]);
      case "compare": if (!d.compare[q.with]) throw new Error("Pick the other collection."); return w.open(d.compare[q.with]);
      case "path": return w.path(q.from, q.to, new Set((q.skip || "").split(",").filter(Boolean)), q.remote === "1");
      case "find": return w.find(b, (await load("state.json")).filters);
      case "whatif": return d.whatif[d.plan.map(c => +(b.cuts || []).includes(c)).join("") + "/" + d.cracked.map(c => +(b.cracked || []).includes(c)).join("")];
      case "status": Object.assign(notes, b.entries); return { saved: Object.keys(b.entries || {}).length };
      case "searches": searches.splice(0, searches.length, ...(b.searches || [])); return { searches };
    }
    throw new Error("Not found.");
  }

  window.fetch = async (url, opt) => {
    if (typeof url !== "string" || !url.startsWith("/api/")) return web(url, opt);
    const u = new URL(url, "http://demo"), what = u.pathname.slice(5);
    try {
      const body = opt && opt.method === "POST" ? (what === "upload" ? {} : JSON.parse(opt.body)) : null;
      return new Response(JSON.stringify(await answer(what, Object.fromEntries(u.searchParams), body)), { status: 200 });
    } catch (e) { return new Response(JSON.stringify({ error: e.message }), { status: 400 }); }
  };
  if (typeof document === "undefined") return;

  const say = t => { if (typeof toast === "function") toast(t); };
  addEventListener("unhandledrejection", e => { if (e.reason && e.reason.message) { e.preventDefault(); say(e.reason.message); } });
  // Downloads are the real reports for the sample domain.
  document.addEventListener("click", async e => {
    const a = e.target.closest && e.target.closest('a[href^="/export?"]'); if (!a) return;
    e.preventDefault();
    const q = new URLSearchParams(a.getAttribute("href").split("?")[1]);
    if (q.get("c") !== "dec") return say("In the online demo, downloads are for the December collection.");
    try { const name = (await load("files.json"))[q.get("kind")], l = document.createElement("a"); l.href = "files/" + name; l.download = name; document.body.append(l); l.click(); l.remove(); } catch (x) { say(x.message); }
  }, true);
  const mark = () => document.querySelectorAll("#demobar nav a").forEach(a => a.classList.toggle("on", a.getAttribute("href") === (location.hash || "#/overview")));
  addEventListener("hashchange", mark); mark();
})();
