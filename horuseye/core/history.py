"""
HorusEye: exposure over time.

``--history FILE`` keeps one small JSON file with a line of numbers per
collection, so a team can show whether the domain is getting better. It stores
counts and dates only: no account, group or host names, so the file is safe to
keep in a ticket or a repository. The domain name is kept, to refuse mixing two
domains in one trend.

Running again for the same collection date replaces that entry instead of
adding a second one.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Optional

SCHEMA = "horuseye.history/1"
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_COUNTS = ("users_total", "users_exposed", "findings", "critical", "high", "quick_wins",
           "crackable")
MAX_RUNS = 1000


class HistoryError(ValueError):
    """The history file can't be used (damaged, wrong format, other domain)."""


def entry(date: str, findings: List[Dict], exposure: Optional[Dict], cracked: Optional[Dict]) -> Dict:
    if not _DATE.match(date or ""):
        raise HistoryError(f"collection date must be YYYY-MM-DD, got {date!r}")
    x = exposure or {}
    sev = [str(f.get("severity") or "").upper() for f in findings]
    return {"date": date, "users_total": x.get("users_total", 0),
            "users_exposed": x.get("users_exposed", 0), "percent": x.get("percent", 0.0),
            "findings": len(findings), "critical": sev.count("CRITICAL"), "high": sev.count("HIGH"),
            "quick_wins": sum(1 for f in findings if f.get("quick_win")),
            "crackable": (cracked or {}).get("reaching", 0)}


def _clean(run) -> Optional[Dict]:
    if not isinstance(run, dict) or not _DATE.match(str(run.get("date") or "")):
        return None
    out = {"date": run["date"]}
    for k in _COUNTS:
        v = run.get(k, 0)
        out[k] = v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 0
    out["percent"] = round(100.0 * out["users_exposed"] / out["users_total"], 1) if out["users_total"] else 0.0
    return out


def load(path: str, domain: str, targets: List[str]) -> List[Dict]:
    """Past runs, oldest first. A missing file is an empty history; a damaged
    one is an error, never silently overwritten."""
    p = Path(path)
    if not p.exists():
        return []
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise HistoryError(f"{path}: cannot read history ({e})") from e
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA or not isinstance(doc.get("runs"), list):
        raise HistoryError(f"{path}: not a {SCHEMA} file")
    if str(doc.get("domain", "")).upper() != str(domain or "").upper():
        raise HistoryError(f"{path}: this history is for {doc.get('domain')}, not {domain}")
    if doc.get("targets", ["Tier-0"]) != targets:
        raise HistoryError(f"{path}: this history measures exposure to {', '.join(doc['targets'])}, "
                           f"not {', '.join(targets)}; use another file")
    return sorted((r for r in map(_clean, doc["runs"]) if r), key=lambda r: r["date"])


def record(path: str, domain: str, targets: List[str], run: Dict) -> List[Dict]:
    """Add (or replace) this collection's entry and write the file. Returns
    every run, oldest first."""
    runs = [r for r in load(path, domain, targets) if r["date"] != run["date"]] + [_clean(run)]
    runs = sorted(runs, key=lambda r: r["date"])[-MAX_RUNS:]
    doc = {"schema": SCHEMA, "domain": domain, "targets": targets, "runs": runs}
    tmp = Path(str(path) + ".tmp")
    tmp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)                         # never leave a half-written history
    return runs


def trend(runs: List[Dict]) -> str:
    """The change since the previous and the first collection, in one line."""
    if len(runs) < 2:
        return "First collection recorded. Run again after the next one to see the trend."
    a, prev, now = runs[0], runs[-2], runs[-1]

    def delta(old):
        d = now["users_exposed"] - old["users_exposed"]
        return "no change" if not d else f"{abs(d):,} {'more' if d > 0 else 'fewer'} exposed users"
    s = f"{delta(prev)} since {prev['date']}"
    if len(runs) > 2:
        s += f"; {delta(a)} since {a['date']}"
    return s[0].upper() + s[1:] + f" ({len(runs)} collections)."
