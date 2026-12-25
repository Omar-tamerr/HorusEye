"""The dashboard on the website (docs/try) gives the same answers as the tool."""
import json
import os
import random
import re
import shutil
import subprocess

import pytest

from horuseye import __version__
from horuseye.dashboard import queries
from horuseye.dashboard.sample import load_sample
from horuseye.dashboard.server import STATIC, Api
from horuseye.dashboard.store import Store, StoreError

TRY = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "try")
REBUILD = "run: python scripts/build_dashboard_demo.py"

RUNNER = """
const fs = require("fs"), dir = process.argv[2] + "/";
globalThis.window = { fetch: async n => ({ ok: true, json: async () => JSON.parse(fs.readFileSync(dir + n, "utf8")) }) };
eval(fs.readFileSync(dir + "demo.js", "utf8").replace("typeof document", '"undefined"'));
(async () => {
  const out = [];
  for (const [url, body] of JSON.parse(fs.readFileSync(0, "utf8"))) {
    const r = await window.fetch(url, body ? { method: "POST", body: JSON.stringify(body) } : {});
    out.push([r.status, await r.json()]);
  }
  fs.writeFileSync(process.argv[3], JSON.stringify(out));
})();
"""


def _read(name):
    with open(os.path.join(TRY, name), encoding="utf-8") as fh:
        return fh.read()


def test_the_demo_is_the_current_dashboard():
    for name in ("app.js", "app.css"):
        with open(os.path.join(STATIC, name), encoding="utf-8") as fh:
            assert fh.read() == _read(name), REBUILD
    assert json.loads(_read("state.json"))["version"] == __version__, REBUILD


def test_the_demo_page_loads_nothing_from_outside_and_takes_no_files():
    page, code = _read("index.html"), _read("demo.js")
    assert "default-src 'none'; script-src 'self';" in page and "connect-src 'self'" in page
    assert not re.search(r"<script(?![^>]*\bsrc=)", page) and not re.search(r"\son\w+=", page)
    assert not re.search(r"https?://(?!demo\b)", code)
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function", code)
    assert re.search(r"\.drop,[^{]*\{display:none!important\}", _read("demo.css"))


@pytest.fixture(scope="module")
def tool(tmp_path_factory):
    api = Api(Store(str(tmp_path_factory.mktemp("demo"))))
    load_sample(api.store)
    ids = [m["id"] for m in sorted(api.store.list(), key=lambda m: m["collected"])]
    return api, dict(zip(("sep", "dec"), ids))


def _questions(api, ids):
    """The same requests the page makes, for every page and many random objects."""
    r, ask = random.Random(7), []
    for c in ("sep", "dec"):
        w = api.store.workspace(ids[c])
        names = [w.obj[n]["name"] for n in sorted(w.obj)]
        for what in ("overview", "findings", "marks", "plans"):
            ask.append((what, {"c": c}, None))
        ask += [("directory", {"c": c, "kind": k}, None) for k in ("user", "group", "x")]
        ask.append(("compare", {"c": c, "with": "sep" if c == "dec" else "dec"}, None))
        ask += [("query", {"c": c, "id": q["id"]}, None) for q in queries.catalog()]
        ask += [("finding", {"c": c, "id": f["id"]}, None) for f in w.findings_view()]
        for n in r.sample(sorted(w.obj), 60):
            ask += [("node", {"c": c, "id": n}, None), ("expand", {"c": c, "id": n}, None)]
            ask += [("section", {"c": c, "id": n, "key": s["key"], "q": r.choice(["", "", "SVC", "a"])}, None)
                    for s in w.details(n).get("sections") or []]
        ask += [("search", {"c": c, "q": q, "kind": k}, None)
                for q in ("svc", "a", "ADMIN", "dc01", "zzz", "S-1-5-21", "helpdesk@luxor.lab", " ws-00 ") for k in ("", "user", "group")]
        for _ in range(220):
            ask.append(("path", {"c": c, "from": r.choice(names), "to": r.choice(["", "", r.choice(names)]),
                                 "skip": r.choice(["", "", "MemberOf", "HasSession,ACL", "DCSync"]), "remote": r.choice(["", "1"])}, None))
        routes = [api.get_path({"c": ids[c], "from": n}) for n in r.sample(names, 40)]
        ask += [("edge", {"c": c, "id": e["id"]}, None) for p in routes for e in p["edges"][:6]]
        plan = [x["id"] for x in w.exposure["plan"]["changes"]]
        weak = [a["account"] for a in w.cracked["accounts"] if a["reaches_target"]]
        for _ in range(25):
            ask.append(("whatif", None, {"c": c, "cuts": [x for x in plan if r.random() < .6], "cracked": [x for x in weak if r.random() < .3]}))
        for f in queries.filters():
            for kind in ("user", "computer", "group"):
                for v in {"bool": ("yes", "no"), "number": ("0", "3", "365", "x"), "object": ("HELPDESK@LUXOR.LAB", "LUXOR.LAB", "NOBODY"),
                          "text": ("svc", "LUXOR", "2016", "")}[f["type"]]:
                    ask.append(("find", None, {"c": c, "kind": kind, "where": [{"field": f["id"], "value": v}, {"field": "name", "value": "S"}]}))
        ask += [("node", {"c": c, "id": "NOBODY"}, None), ("path", {"c": c, "from": "NOBODY"}, None), ("edge", {"c": c, "id": "x"}, None)]
    return ask


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js isn't installed")
def test_the_demo_answers_like_the_tool(tool, tmp_path):
    from urllib.parse import urlencode
    api, ids = tool
    ask = _questions(api, ids)
    (tmp_path / "run.js").write_text(RUNNER, encoding="utf-8")
    subprocess.run([shutil.which("node"), str(tmp_path / "run.js"), TRY, str(tmp_path / "out.json")], check=True, timeout=90,
                   input=json.dumps([[f"/api/{w}?{urlencode(q or {})}", b] for w, q, b in ask]).encode("utf-8"))
    answers = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert len(answers) == len(ask) > 1500

    def own(d):
        return {k: ids.get(v, v) if k in ("c", "with") else v for k, v in d.items()}

    wrong = []
    for (what, q, b), (code, got) in zip(ask, answers):
        try:
            want = getattr(api, ("get_" if b is None else "post_") + what)(own(q if b is None else b))
            want = json.loads(json.dumps(want).replace(ids["sep"], "sep").replace(ids["dec"], "dec"))
        except StoreError as e:
            want = {"error": str(e)}
        if (code == 200) != ("error" not in want) or (got != want and not ("error" in want and what == "find")):
            wrong.append((what, q or b, str(got)[:300], str(want)[:300]))
    assert not wrong, f"{len(wrong)} of {len(ask)} differ ({REBUILD}):\n" + "\n".join(map(str, wrong[:6]))


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js isn't installed")
def test_the_demo_refuses_files_and_marks(tmp_path):
    (tmp_path / "run.js").write_text(RUNNER, encoding="utf-8")
    ask = [["/api/create", {}], ["/api/upload?c=dec", {}], ["/api/mark", {"c": "dec"}], ["/api/delete", {"c": "dec"}], ["/api/overview?c=../x", None]]
    subprocess.run([shutil.which("node"), str(tmp_path / "run.js"), TRY, str(tmp_path / "out.json")], check=True, timeout=60,
                   input=json.dumps(ask).encode())
    got = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert [c for c, _ in got] == [400] * 5 and "doesn't take files" in got[0][1]["error"] and "doesn't take files" in got[1][1]["error"]


def test_groups_every_user_is_in_count_on_the_whole_route(tool):
    """In September every user can enroll in a template that gives Domain Admin."""
    api, ids = tool
    w = api.store.workspace(ids["sep"])
    known = set(w._rel)
    user = next(n for n, o in sorted(w.obj.items()) if o["kind"] == "user" and n not in w.goals)
    pc = next(e.src for n in sorted(w.into) for e in w.into[n] if e.type == "HasSession" and n not in w.goals)
    assert w.path(user, "LUXOR.LAB")["hops"] == 2
    route = w.path(pc, "LUXOR.LAB")
    assert route["hops"] <= 3 and all(w.relationship(e["id"])["explain"] for e in route["edges"])
    assert set(w._rel) == known, "looking at a route must not change the comparison of two collections"
