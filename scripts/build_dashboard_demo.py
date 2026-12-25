#!/usr/bin/env python3
"""
Rebuild docs/try/, the dashboard that runs on the website with nothing to install.

It is the real page (horuseye/dashboard/static) with the real engine's answers
for the invented sample domain recorded in data-*.json. docs/try/demo.js hands
those answers to the page. It never takes files and never sends anything.

    python scripts/build_dashboard_demo.py
"""
import itertools
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("SOURCE_DATE_EPOCH", "1796083200")          # 2026-12-01, so reports rebuild the same

from horuseye.dashboard import queries                            # noqa: E402
from horuseye.dashboard.engine import _CONDITIONAL_TRUST          # noqa: E402
from horuseye.dashboard.sample import load_sample                 # noqa: E402
from horuseye.dashboard.server import STATIC, Api                 # noqa: E402
from horuseye.dashboard.store import Store                        # noqa: E402

OUT = ROOT / "docs" / "try"
NAMES = ("sep", "dec")


def record(api, cid, others):
    """Every answer the page can ask for about one collection."""
    w, q = api.store.workspace(cid), {"c": cid}
    ids = sorted(w.obj)
    at = {n: i for i, n in enumerate(ids)}
    nodes = [w.node(n) for n in ids]
    edges, edge_at, raw = [], {}, []

    def edge(e):
        v = w.edge(e)
        if v["id"] not in edge_at:
            edge_at[v["id"]] = len(edges)
            edges.append(v)
            raw.append(e)
        return edge_at[v["id"]]

    out = [[edge(e) for e in w.out(n) if e.kind != "implicit"] for n in ids]
    every = [[edge(e) for e in w._everyone_groups(n)] for n in ids]
    w._implied = {w.g.rel_id(e): e for e in raw if e.kind == "implicit"}
    remote = [i for i, e in enumerate(raw) if e.kind == "access"]
    conditional = [i for i, e in enumerate(raw) if e.trust in _CONDITIONAL_TRUST]

    def pack(x):
        """Nodes and relationships are stored once and referred to by number."""
        if isinstance(x, dict):
            i = at.get(x.get("id")) if isinstance(x.get("id"), str) else None
            if i is not None and all(x.get(k) == v for k, v in nodes[i].items()):
                return dict({"$n": i}, **{k: pack(v) for k, v in x.items() if k not in nodes[i]})
            i = edge_at.get(x.get("id")) if isinstance(x.get("id"), str) else None
            if i is not None and all(x.get(k) == v for k, v in edges[i].items()):
                return dict({"$e": i}, **{k: pack(v) for k, v in x.items() if k not in edges[i]})
            return {k: pack(v) for k, v in x.items()}
        return [pack(v) for v in x] if isinstance(x, (list, tuple)) else x

    plan = [c["id"] for c in w.exposure["plan"]["changes"]]
    cracked = [a["account"] for a in (w.cracked or {}).get("accounts", []) if a["reaches_target"]]
    whatif = {}
    for a in itertools.product((0, 1), repeat=len(plan)):
        for b in itertools.product((0, 1), repeat=len(cracked)):
            whatif["".join(map(str, a)) + "/" + "".join(map(str, b))] = w.whatif(
                list(itertools.compress(plan, a)), list(itertools.compress(cracked, b)))

    facts = []                                                   # what the search builder tests
    for n in ids:
        o = w.obj[n]
        p, r = o.get("props") or {}, o["o"]
        facts.append([str(p.get("description") or ""), str(p.get("distinguishedname") or ""), str(r.get("operatingsystem") or ""),
                      int(r.get("enabled") is not False), int(n in w.goals), int(n in w.reach),
                      int(bool(r.get("hasspn"))), int(bool(r.get("dontreqpreauth"))), int(bool(r.get("pwdneverexpires"))),
                      w._days(r.get("pwdlastset") or p.get("pwdlastset")) or 0, w._days(p.get("lastlogontimestamp")) or 0,
                      int(bool(r.get("unconstrained_delegation"))), int(bool(p["haslaps"])) if "haslaps" in p else -1,
                      [at[g] for g in sorted(w.g._groups_of(n)) if g in at], len(w.g._members(n)),
                      str(o.get("sid") or r.get("sid") or "").upper(), str(p.get("displayname") or "").upper()])

    doc = {
        "nodes": nodes, "out": out, "every": every, "remote": remote, "conditional": conditional,
        "broad_hit": bool(w.broad_hit), "facts": facts, "plan": plan, "cracked": cracked, "whatif": whatif,
        "overview": pack(api.get_overview(q)), "findings": pack(api.get_findings(q)), "marks": pack(api.get_marks(q)),
        "plans": pack(api.get_plans(q)),
        "directory": {k: pack(w.directory(k)) for k in ("user", "group")},
        "finding": {f["id"]: pack(api.get_finding(dict(q, id=f["id"]))) for f in w.findings_view()},
        "query": {x["id"]: pack(queries.run(w, x["id"])) for x in queries.catalog()},
        "compare": {o: pack(api.get_compare(dict(q, **{"with": o}))) for o in others},
        "node": [pack(w.details(n)) for n in ids],
        "expand": [pack(w.expand(n)) for n in ids],
        "section": {}, "edge": [],
    }
    for i, n in enumerate(ids):
        for s in w.details(n).get("sections") or []:
            doc["section"][f"{i}/{s['key']}"] = pack(w.section(n, s["key"], 0, 10 ** 6)["rows"])
    doc["edge"] = [pack(w.relationship(e["id"])) for e in list(edges)]
    doc["edges"] = edges
    return doc


def main():
    tmp = tempfile.mkdtemp()
    try:
        api = Api(Store(tmp))
        load_sample(api.store)
        metas = sorted(api.store.list(), key=lambda m: m["collected"])
        new_id = {m["id"]: name for m, name in zip(metas, NAMES)}
        OUT.mkdir(parents=True, exist_ok=True)

        def write(name, doc):
            text = json.dumps(doc, ensure_ascii=False, separators=(",", ":"))
            for old, new in new_id.items():
                text = text.replace(old, new)
            (OUT / name).write_text(text, encoding="utf-8", newline="\n")
            print(f"{name}: {len(text.encode()) / 1e6:.2f} MB")

        state = api.get_state({})
        state["folder"] = "this browser tab"
        write("state.json", state)
        for m in metas:
            write(f"data-{new_id[m['id']]}.json", record(api, m["id"], [x["id"] for x in metas if x is not m]))
        files = OUT / "files"
        shutil.rmtree(files, ignore_errors=True)
        files.mkdir()
        names = {}
        for kind in ("html", "explorer", "markdown", "json", "csv", "fixes"):
            name, _, body = api.export({"c": metas[-1]["id"], "kind": kind})
            names[kind] = name + (".txt" if kind == "fixes" else "")   # shown as text: nobody should run the sample's script
            (files / names[kind]).write_bytes(body)
        write("files.json", names)
        for name in ("app.js", "app.css"):
            shutil.copyfile(Path(STATIC) / name, OUT / name)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
