"""The dashboard: parsing for it, questions, storage, the web server and the page."""
import http.client
import io
import json
import os
import re
import threading
import time
import zipfile

import pytest

from horuseye.core.attack_detector import AttackDetector
from horuseye.core.crack import if_cracked
from horuseye.core.graph import AttackGraph
from horuseye.core.knowledge import enrich
from horuseye.core.principals import norm
from horuseye.dashboard import queries, server as server_mod
from horuseye.dashboard.engine import select_domain
from horuseye.dashboard.sample import DATES, build, load_sample, sample_zip
from horuseye.dashboard.server import CSP, STATIC, Server, add_files
from horuseye.dashboard.store import Store, StoreError
from horuseye.parsers.bloodhound_parser import BloodHoundParser

S = "S-1-5-21-1-2-3"


def _write(path, docs, bom=False):
    for kind, rows in docs.items():
        body = json.dumps({"meta": {"type": kind, "version": 6}, "data": rows}).encode("utf-8")
        (path / f"x_{kind}.json").write_bytes((b"\xef\xbb\xbf" if bom else b"") + body)
    return str(path)


def _obj(sid, name, **k):
    props = k.pop("props", {})
    return dict({"ObjectIdentifier": sid, "Properties": dict({"name": name}, **props), "Aces": []}, **k)


def _ace(sid, right):
    return {"PrincipalSID": sid, "RightName": right, "IsInherited": False}


def _add(store, body, name="20261201090000_BloodHound.zip"):
    cid = store.create()
    store.add_file(cid, name, io.BytesIO(body), len(body))
    return cid


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    store = Store(str(tmp_path_factory.mktemp("dash")))
    new = load_sample(store)
    old = next(c["id"] for c in store.list() if c["id"] != new)
    return store, old, new, store.workspace(new)


# ── Reading exports ──────────────────────────────────────────────────────────
def _ca(tmp_path, tpl_aces, ca_aces, **tpl):
    props = dict(enrolleesuppliessubject=True, authenticationenabled=True, requiresmanagerapproval=False,
                 authorizedsignatures=0, schemaversion=2)
    props.update(tpl)
    return BloodHoundParser(_write(tmp_path, {
        "groups": [_obj(f"{S}-512", "DOMAIN ADMINS@T.LAB", Members=[]), _obj(f"{S}-1200", "PKI TEAM@T.LAB", Members=[])],
        "certtemplates": [_obj("T-1", "VPN@T.LAB", props=props, Aces=tpl_aces)],
        "enterprisecas": [_obj("C-1", "T-CA@T.LAB", props={"caname": "T-CA"}, Aces=[],
                               EnabledCertTemplates=[{"ObjectIdentifier": "T-1"}],
                               CARegistryData={"CASecurity": {"Collected": True, "Data": ca_aces}})]})).parse()["adcs"]


def _escs(adcs):
    return {(v["esc"], tuple(v["principals"])) for v in adcs["vulnerabilities"]}


def test_adcs_from_sharphound_reports_only_people_outside_tier0(tmp_path):
    everyone = [_ace("T.LAB-S-1-5-11", "Enroll")]
    by_design = [_ace(f"{S}-512", "GenericAll"), _ace("T.LAB-S-1-5-32-544", "WriteDacl")]
    assert _escs(_ca(tmp_path, by_design, everyone + [_ace(f"{S}-512", "ManageCA")])) == set()
    found = _escs(_ca(tmp_path, by_design + [_ace(f"{S}-513", "Enroll"), _ace(f"{S}-1200", "WriteOwner")],
                      everyone + [_ace(f"{S}-1200", "ManageCertificates")]))
    assert found == {("ESC1", (f"{S}-513",)), ("ESC4", ("PKI TEAM@T.LAB",)), ("ESC7", ("PKI TEAM@T.LAB",))}


@pytest.mark.parametrize("change", [{"requiresmanagerapproval": True}, {"authenticationenabled": False},
                                    {"enrolleesuppliessubject": False}, {"authorizedsignatures": 1}])
def test_esc1_needs_every_condition(tmp_path, change):
    adcs = _ca(tmp_path, [_ace(f"{S}-513", "Enroll")], [_ace("T.LAB-S-1-5-11", "Enroll")], **change)
    assert _escs(adcs) == set()


def test_enrolling_also_needs_the_right_on_the_ca(tmp_path):
    assert _escs(_ca(tmp_path, [_ace(f"{S}-513", "Enroll")], [_ace(f"{S}-512", "Enroll")])) == set()


def test_primary_group_admins_remote_access_and_bom(tmp_path):
    local = {"Collected": True, "Results": [{"ObjectIdentifier": f"{S}-1101", "ObjectType": "User"}]}
    d = BloodHoundParser(_write(tmp_path, {
        "users": [_obj(f"{S}-1101", "HIDDEN@T.LAB", PrimaryGroupSID=f"{S}-512")],
        "groups": [_obj(f"{S}-512", "DOMAIN ADMINS@T.LAB", Members=[])],
        "computers": [_obj(f"{S}-1001", "WS1.T.LAB", LocalGroups=[
            dict(local, ObjectIdentifier=f"{S}-1001-555", Name="REMOTE DESKTOP USERS@WS1.T.LAB")])]}, bom=True)).parse()
    assert d["groups"][0]["members"] == ["HIDDEN@T.LAB"]
    assert [(r["principal"], r["computer"], r["type"]) for r in d["remote_access"]] == [("HIDDEN@T.LAB", "WS1.T.LAB", "CanRDP")]


def test_ou_control_reaches_what_the_ou_holds_unless_protected(tmp_path):
    child = [{"ObjectIdentifier": f"{S}-{r}", "ObjectType": "User"} for r in (1101, 1102)]
    d = BloodHoundParser(_write(tmp_path, {
        "users": [_obj(f"{S}-1101", "BOB@T.LAB"), _obj(f"{S}-1102", "ADM@T.LAB", props={"admincount": True}),
                  _obj(f"{S}-1103", "EVE@T.LAB")],
        "ous": [_obj("OU-1", "STAFF@T.LAB", Aces=[_ace(f"{S}-1103", "GenericAll")], ChildObjects=child)]})).parse()
    d["domain"] = "T.LAB"
    edges = [(e.src, e.type, e.dst) for es in AttackGraph(d).adj.values() for e in es]
    assert ("STAFF", "Contains", "BOB") in edges and ("STAFF", "Contains", "ADM") not in edges


def test_two_domains_are_analyzed_one_at_a_time():
    d = {"users": [{"name": "ANN@ONE.LAB"}, {"name": "ANN@TWO.LAB"}], "computers": [{"name": "PC.TWO.LAB"}],
         "groups": [{"name": "OPS@TWO.LAB", "members": ["ANN@ONE.LAB", "ANN@TWO.LAB"]}], "sessions": [], "acls": [
             {"principal": "ANN@ONE.LAB", "target": "ANN@TWO.LAB", "right": "GenericAll"}]}
    assert select_domain(d, "TWO.LAB") >= 1
    assert [u["name"] for u in d["users"]] == ["ANN@TWO.LAB"] and d["acls"] == []


# ── What is normal in Active Directory isn't a finding ────────────────────────
def test_domain_controllers_and_krbtgt_are_not_findings():
    d = {"domain": "T.LAB", "users": [{"name": "KRBTGT@T.LAB", "admincount": True, "enabled": False}],
         "groups": [{"name": "DOMAIN CONTROLLERS@T.LAB", "members": ["DC1.T.LAB"]}],
         "computers": [{"name": n, "unconstrained_delegation": True} for n in ("DC1.T.LAB", "WEB1.T.LAB")],
         "spns": [{"user": "KRBTGT@T.LAB", "spns": ["kadmin/changepw"]}]}
    found = [(f["type"], f["affected"]) for f in AttackDetector(d).detect_all()]
    assert found == [("UNCONSTRAINED_DELEGATION", "WEB1.T.LAB")]
    assert {e.src for es in AttackGraph(d).adj.values() for e in es if e.type == "Unconstrained"} == {"WEB1.T.LAB"}


def test_adcs_problems_on_one_template_have_their_own_id_and_advice():
    d = {"domain": "T.LAB", "adcs": {"vulnerabilities": [{"esc": "ESC1", "template": "VPN"}, {"esc": "ESC4", "template": "VPN"}]}}
    one, four = enrich(AttackDetector(d).detect_all())
    assert one["id"] != four["id"]
    assert one["remediation"][0].startswith("ESC1/") and four["remediation"][0].startswith("ESC4:")
    assert not any(s.startswith("ESC8") for s in one["remediation"] + four["remediation"])


def test_a_foothold_search_does_not_change_the_cracked_count(lab):
    """A search from an owned account adds "every user is a member" steps to the
    graph. They belong to that search and must not count for the others."""
    w = lab[3]
    fresh = AttackGraph(w.data)
    before = if_cracked(w.data, fresh, w.exposure, when="2026-12-01")
    fresh.shortest_paths(owned=["SVC-WEB@LUXOR.LAB"])
    fresh.shortest_paths(owned=["DALIA.ELSAYED@LUXOR.LAB"])
    assert if_cracked(w.data, fresh, w.exposure, when="2026-12-01") == before


# ── The analyzed collection ──────────────────────────────────────────────────
def test_sample_is_deterministic_and_improves():
    assert sample_zip(DATES[0], True) == sample_zip(DATES[0], True)
    assert build(DATES[0], True) != build(DATES[1], False)


def test_sample_numbers_agree_everywhere(lab):
    store, old, new, w = lab
    o = w.overview()
    assert (o["exposure"]["users_exposed"], o["exposure"]["users_total"]) == (64, 457)
    assert [r["users_exposed"] for r in store.history("LUXOR.LAB")] == [457, 64]
    changes = o["exposure"]["plan"]["changes"]
    assert w.whatif([], [])["exposed"] == 64
    done = []
    for c in changes:                      # the page's live number follows the plan step by step
        done.append(c["id"])
        assert w.whatif(done, [])["exposed"] == c["users_after"]
    assert w.whatif(done, ["SVC-SCCM@LUXOR.LAB"])["exposed"] == 457
    for c in changes:
        assert w.relationship(c["id"])["exposed_after"] == w.whatif([c["id"]], [])["exposed"]


def test_every_question_answers_and_points_at_real_objects(lab):
    w = lab[3]
    for q in queries.catalog():
        r = queries.run(w, q["id"])
        assert r["title"].endswith("?"), q
        for row in r["rows"]:
            assert len(row["cols"]) == len(r["columns"]), q["id"]
            assert not row["id"] or w.details(row["id"]), q["id"]
        ids = {n["id"] for n in (r.get("graph") or {}).get("nodes", [])}
        assert all(e["from"] in ids and e["to"] in ids and w.relationship(e["id"])
                   for e in (r.get("graph") or {}).get("edges", [])), q["id"]
    assert queries.run(w, "nope") is None
    names = lambda q: {r["name"].split("@")[0] for r in queries.run(w, q)["rows"]}
    assert "KRBTGT" not in names("tier0-stale") and "ADMINISTRATORS" not in names("last-step") | names("gpo-editors")


def test_paths_between_any_two_objects(lab):
    w = lab[3]
    r = w.path("HELPDESK", "LUXOR.LAB", [], False)
    assert r["hops"] == 2 and [e["label"] for e in sorted(r["edges"], key=lambda e: e["to"] == "LUXOR.LAB")][-1] == "DCSync"
    assert not w.path("HELPDESK", "", ["ForceChangePassword"], False)["hops"]
    assert not w.path("SVC-WEB", "JUMP01.LUXOR.LAB", [], False)["hops"]
    assert w.path("SVC-WEB", "JUMP01.LUXOR.LAB", [], True)["hops"]          # RDP counts only when asked for
    assert w.path("NOBODY", "", [], False)["error"]


def test_directory_lists_every_user_and_group(lab):
    w = lab[3]
    for kind, key in (("user", "users"), ("group", "groups")):
        rows = w.directory(kind)
        ids = [r["id"] for r in rows]
        assert len(set(ids)) == len(ids) and {norm(o["name"]) for o in w.data[key]} == set(ids)
        assert [bool(r.get("tier0")) for r in rows] == sorted((bool(r.get("tier0")) for r in rows), reverse=True)
    groups = {r["id"]: r for r in w.directory("group")}
    for n, r in groups.items():
        sec = w.section(n, "members")
        assert r["members"] == sec["total"], n
    users = {r["id"]: r for r in w.directory("user")}
    assert "roast" not in users["KRBTGT"]["flags"]
    assert {n for n, r in users.items() if "roast" in r["flags"]} == {
        r["id"] for r in queries.run(w, "kerberoastable")["rows"]}


def test_search_builder(lab):
    w = lab[3]
    hits = queries.find(w, {"kind": "user", "where": [{"field": "name", "value": "svc"}]})
    assert {r["name"] for r in hits["rows"]} == {f"SVC-{n}@LUXOR.LAB" for n in ("BACKUP", "REPORTS", "SCCM", "WEB")}
    for f in queries.filters():
        for kind in ("user", "group", "computer", "gpo", "ou"):
            if f["kinds"] == "*" or kind in f["kinds"].split():
                value = {"bool": "yes", "number": "90", "object": "DOMAIN ADMINS"}.get(f["type"], "a")
                assert "rows" in queries.find(w, {"kind": kind, "where": [{"field": f["id"], "value": value}]})
    with pytest.raises(ValueError):
        queries.find(w, {"kind": "user", "where": [{"field": "bogus", "value": "x"}]})


# ── Storage ──────────────────────────────────────────────────────────────────
def test_store_refuses_what_it_cannot_read(tmp_path):
    s = Store(str(tmp_path))
    cid = s.create()
    for name, body in (("a.exe", b"MZ"), ("a.json", b"{}"), ("a.zip", b"not a zip")):
        with pytest.raises(StoreError):
            s.add_file(cid, name, io.BytesIO(body), len(body))
    with pytest.raises(StoreError):
        s.add_file(cid, "a.json", io.BytesIO(b"{"), 50)                       # cut off
    assert s.meta(cid)["files"] == [] and os.listdir(os.path.join(s._dir(cid), "files")) == []
    for bad in ("../x", "", "ZZ", "a" * 12 + "/.."):
        with pytest.raises(StoreError):
            s.meta(bad)
    empty = json.dumps({"meta": {"type": "users"}, "data": []}).encode()
    s.add_file(cid, "..\\..\\up.json", io.BytesIO(empty), len(empty))
    assert os.listdir(os.path.join(s._dir(cid), "files")) == ["up.json"] and not (tmp_path / "up.json").exists()
    with pytest.raises(StoreError, match="No users"):
        s.workspace(cid)
    evil = io.BytesIO()                                                       # zips are read, never unpacked
    with zipfile.ZipFile(evil, "w") as z:
        z.writestr("../../../outside.json", json.dumps({"meta": {"type": "users"}, "data": [_obj(f"{S}-1101", "ANN@T.LAB")]}))
    s.workspace(_add(s, evil.getvalue()))
    assert not [f for _, _, files in os.walk(str(tmp_path)) for f in files if f == "outside.json"]


def test_marks_follow_the_domain_and_survive_a_restart(tmp_path):
    s = Store(str(tmp_path))
    cid = _add(s, sample_zip(DATES[1], False))
    s.workspace(cid)
    assert s.meta(cid)["collected"] == "2026-12-01"
    s.set_marks("LUXOR.LAB", owned=["SVC-WEB@LUXOR.LAB"], tier0=["FILE01.LUXOR.LAB"])
    again = Store(str(tmp_path))
    w = again.workspace(_add(again, sample_zip(DATES[0], True), "20260901090000_BloodHound.zip"))
    assert w.owned == {"SVC-WEB"} and "FILE01.LUXOR.LAB" in w.goals


def test_files_on_the_command_line(tmp_path, capsys):
    f = tmp_path / "20261201090000_BloodHound.zip"
    f.write_bytes(sample_zip(DATES[1], False))
    s = Store(str(tmp_path / "d"))
    add_files(s, [str(f)])
    assert "64 of 457" in capsys.readouterr().out
    (tmp_path / "x.json").write_text("{}")
    with pytest.raises(StoreError):
        add_files(s, [str(tmp_path / "x.json")])
    assert len(s.list()) == 1                                                 # nothing half-made is left


# ── The web server ───────────────────────────────────────────────────────────
class Client:
    def __init__(self, srv):
        self.srv, self.port = srv, srv.server_address[1]
        self.cookie = f"horuseye_{self.port}={srv.key}"

    def ask(self, method, path, body=None, **headers):
        h = {"Cookie": self.cookie, "Host": f"127.0.0.1:{self.port}"}
        if method == "POST":
            h.update({"X-HorusEye": "1", "Origin": f"http://127.0.0.1:{self.port}"})
        h.update({k.replace("_", "-"): v for k, v in headers.items()})
        h = {k: v for k, v in h.items() if v is not None}
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            c.request(method, path, body if body is None or isinstance(body, bytes) else json.dumps(body), h)
            r = c.getresponse()
            return r.status, dict(r.getheaders()), r.read()
        finally:
            c.close()

    def json(self, method, path, body=None):
        code, _, raw = self.ask(method, path, body)
        assert code == 200, raw
        return json.loads(raw)


@pytest.fixture(scope="module")
def web(lab):
    srv = Server(lab[0], 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield Client(srv)
    srv.shutdown()
    srv.server_close()


def test_server_listens_on_this_computer_only(web):
    assert web.srv.server_address[0] == "127.0.0.1"


def test_nothing_is_served_without_the_key(web):
    for path in ("/", "/app.js", "/api/state", "/export?kind=json"):
        assert web.ask("GET", path, Cookie=None)[0] == 403
        assert web.ask("GET", path, Cookie=f"horuseye_{web.port}=wrong")[0] == 403
    assert web.ask("GET", "/open?key=wrong", Cookie=None)[0] == 403
    code, head, _ = web.ask("GET", f"/open?key={web.srv.key}", Cookie=None)
    assert code == 303 and head["Location"] == "/"
    assert "HttpOnly" in head["Set-Cookie"] and "SameSite=Strict" in head["Set-Cookie"]


def test_other_websites_cannot_read_or_change_anything(web):
    assert web.ask("GET", "/api/state", Host="evil.example")[0] == 403                     # DNS rebinding
    assert web.ask("GET", "/api/state", Host=f"evil.example:{web.port}")[0] == 403
    for bad in ({"X_HorusEye": None}, {"Origin": "http://evil.example"}, {"Origin": "null"}, {"Host": "evil.example"}):
        assert web.ask("POST", "/api/create", {}, **bad)[0] == 403
        assert web.ask("POST", "/api/upload?name=a.json", b"{}", **bad)[0] == 403


def test_a_refused_upload_still_gets_the_reason(web):
    # Closing with unread data makes Windows drop the reply: the page then shows
    # a connection error instead of what is wrong.
    big = b"x" * (3 << 20)
    for _ in range(15):
        code, head, raw = web.ask("POST", "/api/upload?name=a.json", big, Origin="http://evil.example")
        assert code == 403 and head["Connection"] == "close" and json.loads(raw)["error"]
        code, _, raw = web.ask("POST", "/api/upload?c=nope&name=a.json", big)
        assert code == 400 and json.loads(raw)["error"]


def test_page_headers_and_no_outside_requests(web):
    code, head, body = web.ask("GET", "/")
    assert code == 200 and head["Content-Security-Policy"] == CSP and head["Cache-Control"] == "no-store"
    assert "script-src 'self';" in CSP and "default-src 'none'" in CSP
    page = body.decode()
    assert not re.search(r"<script(?![^>]*\bsrc=)", page) and not re.search(r"\son\w+=", page)
    for name in os.listdir(STATIC):
        with open(os.path.join(STATIC, name), encoding="utf-8") as fh:
            text = fh.read()
        urls = set(re.findall(r"https?://[^\s'\"`)]+", text)) - {"http://www.w3.org/2000/svg"}
        assert urls == set(), name
        # Names in a directory are untrusted, so the page never builds HTML from text.
        assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function", text), name


def test_bad_requests_get_an_answer_not_a_crash(web, lab):
    new = lab[2]
    for method, path, body in (
            ("GET", "/api/nope", None), ("GET", "/../store.py", None), ("GET", "/api/overview?c=zz", None),
            ("GET", f"/api/node?c={new}&id=NOBODY", None), ("GET", f"/api/edge?c={new}&id=x", None),
            ("GET", f"/api/query?c={new}&id=x", None), ("GET", f"/export?c={new}&kind=../x", None),
            ("POST", "/api/create", b"[1]"), ("POST", "/api/create", b"{"), ("POST", "/api/mark", {"c": new, "kind": "x"}),
            ("POST", "/api/mark", {"c": new, "kind": "owned", "value": "NOBODY", "on": True}),
            ("POST", "/api/update", {"c": new, "collected": "yesterday"}), ("POST", "/api/update", {"c": new, "domain": "X"})):
        code, _, raw = web.ask(method, path, body)
        assert 400 <= code < 500 and json.loads(raw)["error"], (path, code, raw)


def test_upload_to_result_over_http(web):
    cid = web.json("POST", "/api/create", {})["id"]
    code, _, raw = web.ask("POST", f"/api/upload?c={cid}&name=notes.json", b'{"a": 1}')
    assert code == 400 and "SharpHound" in json.loads(raw)["error"]
    assert web.ask("POST", f"/api/upload?c={cid}&name=20260901090000_BloodHound.zip", sample_zip(DATES[0], True))[0] == 200
    web.json("POST", "/api/analyze", {"c": cid})
    for _ in range(200):
        m = web.json("GET", f"/api/meta?c={cid}")
        if m["state"] in ("ready", "failed"):
            break
        time.sleep(.05)
    assert m["state"] == "ready" and m["summary"]["users_exposed"] == 457
    web.json("POST", "/api/delete", {"c": cid})
    assert cid not in [c["id"] for c in web.json("GET", "/api/state")["collections"]]


def test_marks_status_and_searches_over_http(web, lab):
    _, old, new, _ = lab
    mark = lambda kind, value, on: web.json("POST", "/api/mark", {"c": new, "kind": kind, "value": value, "on": on})
    exposed = lambda: web.json("GET", f"/api/overview?c={new}")["exposure"]["users_exposed"]
    assert mark("owned", "svc-web", True) == {"owned": ["SVC-WEB@LUXOR.LAB"]}
    assert web.json("GET", f"/api/overview?c={old}")["owned"] == 1                        # shared by the domain
    assert mark("owned", "SVC-WEB", False) == {"owned": []}
    before = exposed()
    mark("tier0", "FILE01.LUXOR.LAB", True)
    assert exposed() > before
    mark("tier0", "FILE01.LUXOR.LAB", False)
    assert exposed() == before
    keep = "SVC-BACKUP->LUXOR.LAB"
    mark("keep", keep, True)                         # the backup account itself then always has a route
    x = web.json("GET", f"/api/overview?c={new}")["exposure"]
    assert x["plan"] is None and "has to stay" in x["plan_note"]
    mark("keep", keep, False)
    f = web.json("GET", f"/api/findings?c={new}")["findings"][0]
    web.json("POST", "/api/status", {"c": new, "entries": {f["id"]: {"status": "accepted_risk", "notes": "<b>ok</b>"}}})
    got = web.json("GET", f"/api/finding?c={new}&id={f['id']}")
    assert (got["status"], got["notes"]) == ("accepted_risk", "<b>ok</b>")
    q = {"name": "Mine", "kind": "user", "where": [{"field": "name", "value": "svc"}]}
    assert web.json("POST", "/api/searches", {"c": new, "searches": [q]})["searches"] == [q]


def test_compare_and_exports(web, lab):
    _, old, new, _ = lab
    r = web.json("GET", f"/api/compare?c={new}&with={old}")
    assert (r["exposure"]["before"], r["exposure"]["after"]) == (457, 64)
    assert [f["title"] for f in r["findings"]["fixed"]] == ["ADCS ESC1: LUXORVPN"]
    assert len(r["findings"]["new"]) == 1
    for kind, (name, _) in server_mod.Api.EXPORTS.items():
        code, head, body = web.ask("GET", f"/export?c={new}&kind={kind}")
        assert code == 200 and len(body) > 50 and head["Content-Disposition"].endswith(name), kind
        assert b"MITRE" in body or b"LUXOR" in body or kind == "status"


def test_a_hostile_name_stays_text(tmp_path):
    """Object names come from the directory being tested, so treat them as hostile."""
    bad = "</SCRIPT><IMG SRC=X ONERROR=ALERT(1)>@T.LAB"
    d = {"users": [_obj(f"{S}-1101", bad)], "groups": [_obj(f"{S}-512", "DOMAIN ADMINS@T.LAB", Members=[
        {"ObjectIdentifier": f"{S}-1200"}]), _obj(f"{S}-1200", "=cmd|x@T.LAB", Members=[{"ObjectIdentifier": f"{S}-1101"}])]}
    _write(tmp_path, d)
    s = Store(str(tmp_path / "d"))
    cid = s.create()
    for k in d:
        body = (tmp_path / f"x_{k}.json").read_bytes()
        s.add_file(cid, f"x_{k}.json", io.BytesIO(body), len(body))
    api = server_mod.Api(s)
    assert api.get_search({"c": cid, "q": "onerror"})[0]["name"] == bad
    for kind in ("html", "explorer"):
        page = api.export({"c": cid, "kind": kind})[2].decode("utf-8")
        assert "</SCRIPT>" not in page                                        # can't close the data block
        assert "<IMG SRC=X" not in re.sub(r"(?s)<script.*?</script>", "", page)


def test_closed_browser_connections_are_not_printed(tmp_path, capsys):
    srv = Server(Store(str(tmp_path)), 0)
    try:
        for error, printed in ((ConnectionResetError(10054, "reset"), False), (ValueError("a real bug"), True)):
            try:
                raise error
            except Exception:
                srv.handle_error(None, ("127.0.0.1", 1))
            assert bool(capsys.readouterr().err) is printed
    finally:
        srv.server_close()


# ── Files that Windows locks for a moment ────────────────────────────────────
def _locked(monkeypatch, target, times):
    """Refuse the first ``times`` calls, as Windows does while a file is in use."""
    from horuseye.dashboard import store as mod
    real, left = getattr(target, "replace") if target is mod.os else open, [times]

    def call(*a, **k):
        if left[0] > 0 and (target is mod.os or "w" not in (a[1] if len(a) > 1 else k.get("mode", "r"))):
            left[0] -= 1
            raise PermissionError(13, "The process cannot access the file")
        return real(*a, **k)
    monkeypatch.setattr(mod.time, "sleep", lambda s: None)
    if target is mod.os:
        monkeypatch.setattr(mod.os, "replace", call)
    else:
        monkeypatch.setattr(mod, "open", call, raising=False)


def test_a_briefly_locked_file_is_read_and_saved(tmp_path, monkeypatch):
    from horuseye.dashboard import store as mod
    s = mod.Store(str(tmp_path))
    cid = s.create("x")
    _locked(monkeypatch, mod, 3)
    assert s.meta(cid)["name"] == "x"
    _locked(monkeypatch, mod.os, 3)
    s.update(cid, name="y")
    assert s.meta(cid)["name"] == "y"


def test_a_file_that_stays_locked_never_costs_the_saved_marks(tmp_path, monkeypatch):
    from horuseye.dashboard import store as mod
    s = mod.Store(str(tmp_path))
    s.set_marks("CORP.LAB", owned=["BOB@CORP.LAB"])
    with monkeypatch.context() as m:
        _locked(m, mod, 10 ** 6)
        with pytest.raises(mod.StoreError, match="another program has it open"):
            s.set_marks("CORP.LAB", keep=["A->B"])
    with monkeypatch.context() as m:
        _locked(m, mod.os, 10 ** 6)
        with pytest.raises(mod.StoreError, match="another program has it open"):
            s.set_marks("CORP.LAB", keep=["A->B"])
    assert s.marks("CORP.LAB")["owned"] == ["BOB@CORP.LAB"]
    assert not [f for f in os.listdir(tmp_path / "domains") if f.endswith(".tmp")]


def test_reading_while_saving_never_sees_a_missing_file(tmp_path):
    from horuseye.dashboard import store as mod
    s = mod.Store(str(tmp_path))
    cid, errors = s.create("x"), []

    def poll():
        for _ in range(300):
            try:
                s.meta(cid)
            except mod.StoreError as e:
                errors.append(str(e))
    threads = [threading.Thread(target=poll) for _ in range(3)]
    for t in threads:
        t.start()
    for i in range(150):
        s.update(cid, name=str(i))
    for t in threads:
        t.join()
    assert errors == []
