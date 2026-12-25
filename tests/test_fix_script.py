"""The generated PowerShell fix script: what it automates, that directory names
can't become code, and (on Windows) a real run against a simulated directory:
dry run, apply, second run, rollback, and refusing to undo over newer edits."""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from horuseye import api
from horuseye.core.graph import AttackGraph
from horuseye.reports import fix_script

HERE = Path(__file__).resolve().parent
D = "S-1-5-21-1-2-3"
POWERSHELL = shutil.which("powershell") if os.name == "nt" else None
windows_only = pytest.mark.skipif(POWERSHELL is None, reason="needs Windows PowerShell")


def _user(name, rid, **kw):
    return dict({"name": f"{name}@CORP.LAB", "enabled": True, "sid": f"{D}-{rid}"}, **kw)


def _data(evil="O'BRIEN"):
    """Every automated change type, plus a sign-in and a GPO right (manual)."""
    return {
        "domain": "CORP.LAB", "domain_sid": D,
        "users": [_user(evil, 1101), _user("SVC", 1104), _user("ADA", 1105, admincount=True)],
        "groups": [{"name": "HELPDESK@CORP.LAB", "members": [f"{evil}@CORP.LAB"], "sid": f"{D}-1200"},
                   {"name": "OPS@CORP.LAB", "members": [f"{evil}@CORP.LAB"], "sid": f"{D}-1500"},
                   {"name": "DELEGATES@CORP.LAB", "members": [], "sid": f"{D}-1400"}],
        "computers": [{"name": "WEB01.CORP.LAB", "sid": f"{D}-2001", "unconstrained_delegation": True}],
        "gpos": [{"name": "BASELINE@CORP.LAB"}],
        "acls": [{"principal": "HELPDESK@CORP.LAB", "target": "SVC@CORP.LAB", "right": "ForceChangePassword"},
                 {"principal": "DELEGATES@CORP.LAB", "target": "SVC@CORP.LAB", "right": "WriteDacl"},
                 {"principal": "OPS@CORP.LAB", "target": "BASELINE@CORP.LAB", "right": "GenericWrite"}],
        "sessions": [{"UserName": "ADA@CORP.LAB", "ComputerName": "WEB01.CORP.LAB"}],
        "rbcd": [{"principal": "HELPDESK@CORP.LAB", "computer": "WEB01.CORP.LAB"}],
    }


def _all_changes(data):
    """An 'exposure plan' made of every relationship, to cover each action."""
    g = AttackGraph(data)
    order = ["ACL", "ForceChangePassword", "MemberOf", "Unconstrained", "AllowedToAct", "HasSession"]
    edges = sorted((e for es in g.adj.values() for e in es
                    if not (e.type == "MemberOf" and e.dst != "OPS")),
                   key=lambda e: (order.index(e.type), g.rel_id(e)))
    return g, {"plan": {"changes": [{"id": g.rel_id(e), "effort": "Low"} for e in edges]}}


def _script(data=None, **kw):
    g, exposure = _all_changes(data or _data(**kw))
    return fix_script.build_script(data or _data(**kw), g, exposure, [], "2026-12-25", "v2.6.0")


def _embedded(script):
    raw = re.search(r"ConvertFrom-Json '([^']*)'", script).group(1)
    return json.loads(raw)


def test_only_well_defined_changes_are_automated():
    steps = {s["id"]: s for s in _embedded(_script())["steps"]}
    actions = {i.split(":")[0] + (":" + i.split(":")[1] if i.startswith("ACL") else ""): s["action"]
               for i, s in steps.items()}
    assert actions == {"ForceChangePassword": "remove-ace", "ACL:writedacl": "remove-ace",
                       "ACL:genericwrite": "manual", "MemberOf": "remove-member",
                       "Unconstrained": "clear-unconstrained", "AllowedToAct": "clear-rbcd",
                       "HasSession": "manual"}
    assert "SYSVOL" in steps["ACL:genericwrite:OPS->BASELINE"]["manual"]
    assert all(s["manual"] for s in steps.values() if s["action"] == "manual")


def test_objects_without_a_real_sid_are_never_automated():
    data = _data()
    data["users"][1]["sid"] = "S-1-5-21-CORP-1104"          # not a SID: a lab placeholder
    step = next(s for s in _embedded(_script(data))["steps"] if s["id"].startswith("ForceChange"))
    assert step["action"] == "manual" and "no SID" in step["manual"]


@pytest.mark.parametrize("evil", [
    "X'; Remove-Item C:\\ -Recurse; '", "X\u2019; calc; \u2018", "X\r\ncalc\r\n#", "X$(calc)", "X`n#>calc",
    "X\u2028calc", "X\x00calc"])
def test_directory_names_cannot_become_code(evil):
    script = _script(evil=evil)
    body = script.lstrip("\ufeff")
    assert all(ord(c) < 127 for c in body)
    head, literal, tail = re.match(r"(?s)(.*?ConvertFrom-Json ')([^']*)('.*)", body).groups()
    assert "calc" not in tail and "Remove-Item C:" not in tail
    # Before the literal a name appears only on comment lines.
    assert all(ln.startswith("#") for ln in head.splitlines() if "calc" in ln or "Remove-Item C:" in ln)
    names = {s["principalName"] for s in json.loads(literal)["steps"]}
    assert any("calc" in n or "Remove-Item" in n for n in names)          # kept intact, as data


def test_plan_then_quick_wins_and_kept_access_is_skipped():
    data = _data()
    g = AttackGraph(data)
    ids = {e.type: g.rel_id(e) for es in g.adj.values() for e in es}
    exposure = {"plan": {"changes": [{"id": ids["Unconstrained"]}]}}
    wins = [{"fix_options": [{"id": ids["ForceChangePassword"]}, {"id": ids["Unconstrained"]},
                             {"id": ids["AllowedToAct"], "kept": True}]}]
    steps = fix_script.build_steps(data, g, exposure, wins)
    assert [(s["n"], s["part"], s["id"]) for s in steps] == [
        (1, "Exposure plan", ids["Unconstrained"]), (2, "Quick Win", ids["ForceChangePassword"])]


def test_bundled_lab_script():
    lab = HERE.parent / "examples" / "karnak-lab"
    data = api.parse_sources(bloodhound=str(lab), domain="KARNAK.LAB", dc="10.0.0.1",
                             certipy=str(lab / "adcs" / "karnak_Certipy.json"))
    findings = api.detect(data)
    g = AttackGraph(data)
    x = g.exposure()
    steps = fix_script.build_steps(data, g, x, api.triage(findings, data, exposure_result=x))
    assert [s["action"] for s in steps] == ["manual", "manual", "remove-ace", "manual", "remove-ace"]
    dcsync = steps[2]
    assert dcsync["target"] == data["domain_sid"] and len(dcsync["rights"]) == 3


# ── A real run in Windows PowerShell ─────────────────────────────────────────
def _run(tmp_path, scenario):
    script = tmp_path / "fixes.ps1"
    script.write_bytes(_script().encode("utf-8"))
    run = subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                          str(HERE / "fix_script_mock.ps1"), "-Script", str(script),
                          "-Backup", str(tmp_path / "b.json"), "-Scenario", scenario],
                         capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90)
    line = next((ln for ln in run.stdout.splitlines() if ln.startswith("JSON:")), None)
    assert line, run.stdout[-1500:] + run.stderr[-1500:]
    return json.loads(line[5:]), run


@windows_only
def test_dry_run_changes_nothing(tmp_path):
    out, _ = _run(tmp_path, "dry-run")
    assert out["end"] == out["before"]
    text = "\n".join(out["text"])
    assert text.count("WOULD CHANGE") == 6 and "WOULD CHANGE: 5" in text and "MANUAL: 2" in text
    assert not (tmp_path / "b.json").exists()


@windows_only
def test_apply_removes_only_the_named_rights_then_rolls_back(tmp_path):
    out, _ = _run(tmp_path, "apply")
    b, a = out["before"], out["after"]
    reset, none = "00299570-246d-11d0-a768-00aa006e0529", "00000000-0000-0000-0000-000000000000"
    assert f"1200|256|{reset}" in b["acl"] and f"1200|256|{reset}" not in a["acl"]
    # Everything else stays: HELPDESK's read, the other group's reset right...
    assert f"1300|256|{reset}" in a["acl"]
    assert [r for r in a["acl"] if r.startswith("1200|")] == [r for r in b["acl"] if r.startswith("1200|") and reset not in r]
    # ...and the combined entry loses WriteDacl (0x40000) but keeps its other rights.
    was, now = (int(next(r for r in s["acl"] if r.startswith("1400|")).split("|")[1]) for s in (b, a))
    assert was & 0x40000 and now == was & ~0x40000 and now
    assert none in next(r for r in a["acl"] if r.startswith("1400|"))
    assert a["ops"] == ["CN=OTHER,DC=corp,DC=lab"] and a["rbcd"] == ["CN=OTHER,DC=corp,DC=lab"]
    assert a["unconstrained"] is False
    assert "SDProp" in "\n".join(out["text"])               # protected target: warned
    assert "ALREADY DONE: 5" in "\n".join(out["again"])     # running twice is safe
    assert "RESTORED: 5" in "\n".join(out["rollback"])
    assert out["end"]["sddl"] == b["sddl"] and out["end"]["unconstrained"] is True
    assert sorted(out["end"]["ops"]) == sorted(b["ops"]) and out["end"]["rbcd"] == b["rbcd"]


@windows_only
def test_rollback_refuses_to_overwrite_newer_edits(tmp_path):
    out, run = _run(tmp_path, "edited-since")
    rolled = "\n".join(ln for ln in run.stdout.splitlines() if ln.startswith("ROLL:"))
    assert "were edited since" in rolled and run.returncode == 1


@windows_only
def test_wrong_domain_is_refused_before_anything_changes(tmp_path):
    out, _ = _run(tmp_path, "wrong-domain")
    assert "was made for CORP.LAB" in out["error"] and out["end"] == out["before"]
