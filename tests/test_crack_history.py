""""If cracked" accounts and exposure over time."""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from horuseye import api
from horuseye.core import history
from horuseye.core.crack import if_cracked, roastable_accounts, summary, tier0_groups_of
from horuseye.core.effort import LEVELS
from horuseye.core.graph import AttackGraph
from horuseye.reports.explorer import build_explorer

ROOT = Path(__file__).resolve().parent.parent
KARNAK = ROOT / "examples" / "karnak-lab"
CERTIPY = KARNAK / "adcs" / "karnak_Certipy.json"


def _u(name, **kw):
    return dict({"name": f"{name}@CORP.LAB", "enabled": True}, **kw)


def _data(**kw):
    base = {"domain": "CORP.LAB", "users": [
        _u("BOB"), _u("CAROL"),
        _u("SVC-DCS", hasspn=True, pwdlastset=1489449600, pwdneverexpires=True,
           supportedencryptiontypes=["RC4-HMAC-MD5"]),
        _u("SVC-DA", hasspn=True, admincount=True),
        _u("SVC-DEAD", hasspn=True), _u("LEGACY", dontreqpreauth=True)],
        "acls": [{"principal": "SVC-DCS@CORP.LAB", "target": "CORP.LAB", "right": "DCSync"}]}
    base.update(kw)
    return base


def _cracked(data, **kw):
    g = AttackGraph(data)
    return if_cracked(data, g, g.exposure(), when="2026-12-25", **kw)


def _karnak():
    return api.parse_sources(bloodhound=str(KARNAK), certipy=str(CERTIPY), domain="KARNAK.LAB", dc="10.20.0.10")


# ── If cracked ───────────────────────────────────────────────────────────────
def test_accounts_that_lead_to_tier0_and_what_the_plan_leaves():
    data = _data()
    c = _cracked(data)
    by = {a["account"].split("@")[0]: a for a in c["accounts"]}
    assert (c["roastable"], c["reaching"], c["after_plan"]) == (4, 2, 1)
    assert by["SVC-DA"]["tier0"] and by["SVC-DA"]["after_plan"]      # the plan cuts routes; it is already there
    dcs = by["SVC-DCS"]
    assert dcs["hops"] == 1 and not dcs["after_plan"] and dcs["route"][0]["type"] == "DCSync"
    assert dcs["facts"] == ["password is 9 years old", "never expires", "RC4 allowed"]
    assert dcs["password_set"] == "2017-03-14"
    assert not by["SVC-DEAD"]["reaches_target"]
    assert by["LEGACY"]["requested_by"].startswith("anyone") and dcs["requested_by"] == "any domain user"
    # Only SVC-DCS itself is exposed; one cracked password exposes every counted user.
    assert c["users_exposed"] == 1 and c["users_exposed_if_cracked"] == c["users_total"] == 5
    assert c["accounts"][0]["account"].startswith("SVC-DA")          # most urgent first


def test_roastable_leaves_out_what_cannot_be_cracked():
    data = _data(users=[_u("KRBTGT", hasspn=True), _u("GMSA01$", hasspn=True), _u("SVC-M", hasspn=True, gmsa=True),
                        _u("OLD", hasspn=True, enabled=False), _u("SVC-OK", hasspn=True)])
    assert [a["name"] for a in roastable_accounts(data)] == ["SVC-OK@CORP.LAB"]


@pytest.mark.parametrize("value,text", [(None, "password age unknown"), (0, "password age unknown"),
                                        (-1, "password age unknown"), ("junk", "password age unknown"),
                                        (float("inf"), "password age unknown"), (1766534400, "password is 366 days old")])
def test_password_age_is_only_claimed_when_known(value, text):
    c = _cracked(_data(users=[_u("SVC", hasspn=True, pwdlastset=value)]))
    assert c["accounts"][0]["facts"] == [text]


def _fix_for(user, groups=()):
    c = _cracked(_data(users=[user], groups=list(groups), acls=[]))
    return c["accounts"][0]["fix"]


def test_a_tier0_service_account_is_told_to_leave_its_group_first():
    da = {"name": "DOMAIN ADMINS@CORP.LAB", "admincount": True, "members": ["SVC@CORP.LAB"]}
    fix = _fix_for(_u("SVC", hasspn=True, admincount=True), [da])
    assert fix.startswith("Remove SVC from DOMAIN ADMINS and give it only the rights its service needs")
    assert fix.index("clear its adminCount") < fix.index("group Managed Service Account")
    k = api.if_cracked(_karnak(), collected="2026-12-25")["accounts"][0]
    assert k["account"].startswith("SVC-SCCM") and k["fix"].startswith("Remove SVC-SCCM from DOMAIN ADMINS")


def test_tier0_groups_are_found_through_nesting_and_loops():
    data = {"groups": [
        {"name": "DOMAIN ADMINS@CORP.LAB", "members": ["SQL-OPS@CORP.LAB"]},
        {"name": "SQL-OPS@CORP.LAB", "members": ["SVC@CORP.LAB", "LOOP@CORP.LAB"]},
        {"name": "LOOP@CORP.LAB", "members": ["SQL-OPS@CORP.LAB"]},
        {"name": "BACKUP OPERATORS@CORP.LAB", "members": ["SVC@CORP.LAB"]},
        {"name": "STAFF@CORP.LAB", "members": ["SVC@CORP.LAB", None]}, None]}
    assert tier0_groups_of(data, "SVC@CORP.LAB") == ["BACKUP OPERATORS", "SQL-OPS (which is in DOMAIN ADMINS)"]
    assert tier0_groups_of(data, "BOB@CORP.LAB") == [] == tier0_groups_of({}, "SVC")


def test_other_accounts_are_not_told_to_leave_a_group():
    # Not Tier-0, no known group, and the built-in Administrator.
    assert _fix_for(_u("SVC", hasspn=True)).startswith("Move SVC to a group Managed Service Account")
    unknown = _fix_for(_u("SVC", hasspn=True, admincount=True))
    assert unknown.startswith("Move SVC") and "shows no Tier-0 group" in unknown
    da = {"name": "DOMAIN ADMINS@CORP.LAB", "members": ["ADMINISTRATOR@CORP.LAB", "OLD@CORP.LAB"]}
    builtin = _fix_for(_u("ADMINISTRATOR", hasspn=True, admincount=True, sid="S-1-5-21-1-2-3-500"), [da])
    assert builtin.startswith("Remove the SPN from ADMINISTRATOR") and "DOMAIN ADMINS" not in builtin
    # Pre-authentication first: that closes it today for a person's account too.
    asrep = _fix_for(_u("OLD", dontreqpreauth=True), [da])
    assert asrep.startswith("Turn Kerberos pre-authentication back on") and "remove it from DOMAIN ADMINS" in asrep


def test_roasting_never_changes_exposure():
    data = _data()
    plain = _data(users=[dict(u, hasspn=False, dontreqpreauth=False) for u in _data()["users"]])
    a, b = AttackGraph(data).exposure(), AttackGraph(plain).exposure()
    assert (a["users_exposed"], a["percent"]) == (b["users_exposed"], b["percent"])


def test_summary_wording():
    assert summary(_cracked(_data(users=[_u("BOB")], acls=[]))) == "No roastable accounts in the data."
    one = summary(_cracked(_data(users=[_u("BOB"), _u("SVC", hasspn=True)])))
    assert one == "1 roastable account, none with a route of its own to Tier-0."
    assert "1 of them stays one password away" in summary(_cracked(_data()))
    k = summary(api.if_cracked(_karnak(), collected="2026-12-25"))
    assert k.endswith("exposes all 1,211 users. It stays one password away even after the exposure plan is applied.")


def test_target_option_is_respected():
    c = _cracked(_data(), targets=["FILE01.CORP.LAB"])
    assert c["reaching"] == 0                                # Tier-0 isn't the target here


def test_cards_say_when_an_account_is_already_tier0_and_plan_changes_carry_effort():
    data = _karnak()
    findings = api.detect(data)
    x = api.exposure(data)
    api.triage(findings, data, exposure_result=x)
    sccm = next(f for f in findings if f["affected"].startswith("SVC-SCCM") and f["type"] == "KERBEROASTING")
    assert sccm["why_critical"] == "SVC-SCCM is itself Tier-0: whoever takes it over is already there."
    assert all(c["effort"] in LEVELS for c in x["plan"]["changes"] + x["top_fixes"])


# ── History ──────────────────────────────────────────────────────────────────
def _run(date, exposed, total=100):
    return history.entry(date, [{"severity": "HIGH", "quick_win": True}],
                         {"users_total": total, "users_exposed": exposed, "percent": 1.0 * exposed}, {"reaching": 2})


def test_history_records_sorts_and_replaces(tmp_path):
    p = tmp_path / "h.json"
    history.record(str(p), "CORP.LAB", ["Tier-0"], _run("2026-11-01", 80))
    history.record(str(p), "CORP.LAB", ["Tier-0"], _run("2026-10-01", 100))
    runs = history.record(str(p), "CORP.LAB", ["Tier-0"], _run("2026-11-01", 60))
    assert [(r["date"], r["users_exposed"], r["percent"]) for r in runs] == [
        ("2026-10-01", 100, 100.0), ("2026-11-01", 60, 60.0)]
    runs = history.record(str(p), "CORP.LAB", ["Tier-0"], _run("2026-12-01", 65))
    assert history.trend(runs) == ("5 more exposed users since 2026-11-01; 35 fewer exposed users since "
                                   "2026-10-01 (3 collections).")
    assert set(runs[0]) == {"date", "percent", *history._COUNTS}     # counts and dates, no names


@pytest.mark.parametrize("text,why", [
    ("{broken", "cannot read"), ('{"schema": "x"}', "not a horuseye.history/1"),
    ('{"schema": "horuseye.history/1", "domain": "OTHER.LAB", "runs": []}', "is for OTHER.LAB"),
    ('{"schema": "horuseye.history/1", "domain": "CORP.LAB", "targets": ["SQL01"], "runs": []}', "measures exposure to SQL01")])
def test_a_bad_history_is_refused_and_left_alone(tmp_path, text, why):
    p = tmp_path / "h.json"
    p.write_text(text, encoding="utf-8")
    with pytest.raises(history.HistoryError, match=re.escape(why)):
        history.record(str(p), "CORP.LAB", ["Tier-0"], _run("2026-12-01", 1))
    assert p.read_text(encoding="utf-8") == text


def test_history_values_are_cleaned():
    r = history._clean({"date": "2026-01-01", "users_total": 10, "users_exposed": "<b>", "percent": 999, "x": 1})
    assert r["users_exposed"] == 0 and r["percent"] == 0.0 and "x" not in r
    assert history._clean({"date": "<script>"}) is None


# ── End to end ───────────────────────────────────────────────────────────────
def _cli(*args):
    return subprocess.run([sys.executable, "-m", "horuseye", "--bloodhound", str(ROOT / "examples" / "acme-lab"),
                           "--domain", "ACME.LAB", *args], cwd=ROOT, capture_output=True, text=True,
                          encoding="utf-8", env=dict(os.environ, PYTHONIOENCODING="utf-8"), timeout=90)


def test_cli_writes_every_new_output(tmp_path):
    f = {k: tmp_path / k for k in ("h.json", "f.ps1", "r.json", "r.html", "r.md")}
    run = _cli("--collected", "2026-12-01", "--history", str(f["h.json"]), "--fix-script", str(f["f.ps1"]),
               "--json", str(f["r.json"]), "--report", str(f["r.html"]), "--markdown", str(f["r.md"]))
    assert run.returncode == 0, run.stdout[-1500:]
    report = json.loads(f["r.json"].read_text(encoding="utf-8"))
    assert report["history"][0]["date"] == "2026-12-01" and report["if_cracked"]["roastable"] == 2
    html, md = (f[k].read_text(encoding="utf-8") for k in ("r.html", "r.md"))
    for part in ("If Cracked", "Exposure Over Time"):
        assert part in html and part in md
    assert f["f.ps1"].read_bytes().startswith(b"\xef\xbb\xbf# HorusEye")


def test_cli_stops_on_a_bad_date_or_history(tmp_path):
    assert _cli("--collected", "yesterday").returncode == 1
    bad = tmp_path / "h.json"
    bad.write_text("{", encoding="utf-8")
    out = tmp_path / "r.json"
    assert _cli("--history", str(bad), "--json", str(out)).returncode == 1
    assert not out.exists()                                  # refused before writing reports


def _browser():
    for name in ("google-chrome", "chromium", "chromium-browser", "chrome", "msedge"):
        if shutil.which(name):
            return shutil.which(name)
    for p in (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
              r"C:\Program Files\Google\Chrome\Application\chrome.exe"):
        if os.path.exists(p):
            return p
    return None


@pytest.mark.skipif(_browser() is None, reason="no headless Chrome/Edge available")
def test_explorer_fix_everything_then_crack_one_password(tmp_path):
    data = _karnak()
    findings = api.detect(data)
    x = api.exposure(data)
    api.triage(findings, data, exposure_result=x)
    runs = [history._clean({"date": f"2026-{m:02d}-01", "users_total": 1211, "users_exposed": n})
            for m, n in ((10, 1211), (11, 165), (12, 49))]
    page = build_explorer(findings, [], [], data, "2026-12-25", exposure=x,
                          cracked=api.if_cracked(data, collected="2026-12-25"), history=runs)
    probe = """<script>
var out=[xState().n];document.querySelector('[data-xall]').click();out.push(xState().n);
document.querySelector('[data-crack]').click();out.push(xState().n);out.push(document.getElementById('xstill').textContent);
document.querySelector('[data-xreset]').click();out.push(xState().n);
out.push(document.querySelectorAll('#histcard circle').length);
document.title='PROBE'+JSON.stringify(out);</script></body>"""
    f = tmp_path / "x.html"
    f.write_text(page.replace("</body>", probe), encoding="utf-8")
    run = subprocess.run([_browser(), "--headless=new", "--disable-gpu", "--no-sandbox",
                          f"--user-data-dir={tmp_path / 'p'}", "--virtual-time-budget=1500", "--dump-dom",
                          f.resolve().as_uri()], capture_output=True, text=True, encoding="utf-8", timeout=90)
    got = json.loads(re.search(r"<title>PROBE(.*?)</title>", run.stdout, re.S).group(1))
    assert got[:3] == [1211, 0, 1211] and got[4:] == [1211, 3]
    assert got[3].startswith("Assuming SVC-SCCM is cracked: any domain user can request the ticket")
