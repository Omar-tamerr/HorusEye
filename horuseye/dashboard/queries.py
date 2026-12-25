"""Ready-made questions and the search builder. No query language to learn.

Each question returns rows (objects, with a few columns) and, when a picture
helps, the relationships to draw.
"""
from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional

from horuseye.core.principals import norm
from horuseye.dashboard.engine import _SECRET, REMOTE, Workspace, _old_os

QUERIES: List[Dict] = []


def query(qid: str, group: str, title: str, help_: str):
    def add(fn: Callable):
        QUERIES.append({"id": qid, "group": group, "title": title, "help": help_, "fn": fn})
        return fn
    return add


def _rows(w: Workspace, items, columns=()) -> Dict:
    """``items``: (node id, extra column values...)."""
    rows = []
    for it in items:
        n, extra = (it[0], it[1:]) if isinstance(it, tuple) else (it, ())
        rows.append(dict(w.node(n), cols=["" if x is None else x for x in extra]))
    return {"columns": list(columns), "rows": rows}


def _users(w, test, *cols):
    out = []
    for u in w.data.get("users") or []:
        n = norm(u.get("name", ""))
        if n and test(u, w.obj[n]["props"]):
            out.append((n,) + tuple(c(u, w.obj[n]["props"]) for c in cols))
    return sorted(out, key=lambda r: (r[0] not in w.goals, r[0]))


def _outsider(w, n):
    """Not Tier-0 and not a system identity: someone a route could start from."""
    return n not in w.goals and w.g.idx.classify(w.obj[n]["name"]) not in ("noise", "tier0")


def _enabled(u):
    return u.get("enabled") is not False


def _roast(w, flag):
    def reach(u, p):
        n = norm(u["name"])
        return "Is Tier-0" if n in w.goals else "Leads to Tier-0" if n in w.reach else "No route of its own"
    rows = _users(w, lambda u, p: _enabled(u) and u.get(flag) and not u.get("gmsa") and norm(u["name"]) != "KRBTGT",
                  reach, lambda u, p: w._day(u.get("pwdlastset")) or "Unknown",
                  lambda u, p: "Never" if u.get("pwdneverexpires") else "")
    order = {"Is Tier-0": 0, "Leads to Tier-0": 1}
    return _rows(w, sorted(rows, key=lambda r: (order.get(r[1], 2), r[2])), ("If cracked", "Password set", "Expires"))


# ── Routes to Tier-0 ─────────────────────────────────────────────────────────
@query("anyone-to-tier0", "Routes", "What can every user use to reach Tier-0?",
       "Routes open to Domain Users, Authenticated Users or Everyone.")
def _anyone(w):
    edges, rows = [], []
    for b in sorted(w.broad):
        if b in w.reach and b not in w.goals:
            p = w.path(b)
            edges += p["edges"]
            rows.append((b, p["hops"]))
    out = _rows(w, rows, ("Steps",))
    out["graph"] = _merge(w, edges)
    return out


@query("owned-to-tier0", "Routes", "How far can my owned accounts get?",
       "Shortest routes from the accounts and computers you marked as owned.")
def _owned(w):
    edges, rows = [], []
    for n in sorted(w.owned):
        if n in w.obj:
            p = w.path(n)
            edges += p["edges"]
            rows.append((n, p["hops"] if p["hops"] is not None else "No route", len(w._reachable(n))))
    out = _rows(w, rows, ("Steps to Tier-0", "Objects reached"))
    out["graph"] = _merge(w, edges)
    if not rows:
        out["note"] = "Nothing is marked as owned yet. Open an account and press Mark as owned."
    return out


@query("last-step", "Routes", "Who is one step from Tier-0?",
       "Relationships that lead straight to a Tier-0 object from something that isn't.")
def _last(w):
    edges = [e for g in sorted(w.goals) for e in w.into.get(g, [])
             if e.kind not in ("access", "implicit") and _outsider(w, e.src)]
    rows = [(e.src, w.edge(e)["label"], w.obj[e.dst]["name"]) for e in edges]
    out = _rows(w, rows, ("How", "Tier-0 object"))
    out["graph"] = w.graph(edges[:200])
    return out


@query("roast-to-tier0", "Routes", "Which crackable accounts lead to Tier-0?",
       "Roastable accounts that are Tier-0 or have a route to it.")
def _crack(w):
    acc = [a for a in w.cracked["accounts"] if a["reaches_target"]]
    return _rows(w, [(norm(a["account"]), "Is Tier-0" if a["tier0"] else f"{a['hops']} steps away",
                      ", ".join(a["facts"]), "Yes" if a["after_plan"] else "No") for a in acc],
                 ("Position", "Password", "Still open after the fix plan"))


@query("biggest-reach", "Routes", "Which groups give the most control?",
       "Groups outside Tier-0 ranked by how many objects their members can end up controlling.")
def _reach(w):
    rows = []
    for g in w.data.get("groups") or []:
        n = norm(g["name"])
        if n not in w.goals and w.g.adj.get(n):
            rows.append((n, len(w._reachable(n)), len(w.g._members(n)), "Yes" if n in w.reach else "No"))
    rows.sort(key=lambda r: (-r[1], r[0]))
    return _rows(w, rows[:100], ("Objects reached", "Members", "Route to Tier-0"))


# ── Tier-0 ───────────────────────────────────────────────────────────────────
@query("tier0", "Tier-0", "Who and what is Tier-0?",
       "Accounts, groups and computers that control the domain, including those you marked.")
def _tier0(w):
    rows = [(n, w.obj[n]["kind"].capitalize()) for n in sorted(w.goals) if n in w.obj and w.obj[n]["kind"] != "domain"]
    return _rows(w, sorted(rows, key=lambda r: (r[1], r[0])), ("Type",))


@query("domain-admins", "Tier-0", "Who is a Domain Admin, and how?",
       "Direct and nested members of Domain Admins, Enterprise Admins and Administrators.")
def _das(w):
    edges, rows, seen = [], [], set()
    for g in ("DOMAIN ADMINS", "ENTERPRISE ADMINS", "ADMINISTRATORS"):
        stack = [g] if g in w.obj else []
        while stack:
            cur = stack.pop()
            for n, e, via in w._section(cur, "members"):
                if e is None:
                    continue
                edges.append(e)
                rows.append((n, w.obj[cur]["name"], "Disabled" if w.obj[n]["o"].get("enabled") is False else ""))
                if w.obj[n]["kind"] == "group" and n not in seen:
                    seen.add(n)
                    stack.append(n)
    out = _rows(w, rows, ("Through", "State"))
    out["graph"] = w.graph(edges[:250])
    return out


@query("tier0-sessions", "Tier-0", "Where are admins signed in who shouldn't be?",
       "Tier-0 accounts with a session on a computer that isn't Tier-0.")
def _t0s(w):
    edges = [e for n in sorted(w.goals) for e in w.into.get(n, []) if e.type == "HasSession" and e.src not in w.goals]
    out = _rows(w, [(e.dst, w.obj[e.src]["name"], len(w._section(e.src, "admins"))) for e in edges],
                ("Signed in at", "Admins of that computer"))
    out["graph"] = w.graph(edges[:200])
    return out


@query("dcsync", "Tier-0", "Who can copy every password in the domain?",
       "Accounts with DCSync rights that are not expected to have them.")
def _dcs(w):
    edges = [e for e in w.into.get(w.g.domain_node, []) if e.type == "DCSync"]
    out = _rows(w, [(e.src, len(w.g._members(e.src)) or "") for e in edges], ("Members",))
    out["graph"] = w.graph(edges)
    return out


@query("tier0-stale", "Tier-0", "Which admin accounts look forgotten?",
       "Tier-0 users that are disabled, or haven't signed in or changed their password for a year.")
def _stale(w):
    def test(u, p):
        if norm(u["name"]) not in w.goals or norm(u["name"]) == "KRBTGT":
            return False
        days = [d for d in (w._days(p.get("lastlogontimestamp")), w._days(u.get("pwdlastset"))) if d is not None]
        return not _enabled(u) or any(d > 365 for d in days)
    return _rows(w, _users(w, test, lambda u, p: "" if _enabled(u) else "Disabled",
                           lambda u, p: w._day(p.get("lastlogontimestamp")) or "Unknown",
                           lambda u, p: w._day(u.get("pwdlastset")) or "Unknown"),
                 ("State", "Last sign-in", "Password set"))


# ── Accounts ─────────────────────────────────────────────────────────────────
@query("kerberoastable", "Accounts", "Which accounts are Kerberoastable?",
       "Any domain user can request a ticket for these and try to crack the password offline.")
def _kerb(w):
    return _roast(w, "hasspn")


@query("asrep", "Accounts", "Which accounts are AS-REP roastable?",
       "Anyone who can reach a domain controller can try to crack these, without an account.")
def _asrep(w):
    return _roast(w, "dontreqpreauth")


@query("description-secrets", "Accounts", "Are there passwords in descriptions?",
       "Descriptions that look like they contain a password. Every domain user can read them.")
def _desc(w):
    rows = []
    for n, o in sorted(w.obj.items()):
        text = str((o.get("props") or {}).get("description") or "")
        if _SECRET.search(text):
            rows.append((n, text[:160]))
    return _rows(w, rows, ("Description",))


@query("old-passwords", "Accounts", "Which passwords are more than two years old?",
       "Enabled users, oldest first.")
def _oldpw(w):
    rows = _users(w, lambda u, p: _enabled(u) and (w._days(u.get("pwdlastset")) or 0) > 730,
                  lambda u, p: w._day(u.get("pwdlastset")), lambda u, p: "Never" if u.get("pwdneverexpires") else "")
    return _rows(w, sorted(rows, key=lambda r: r[1]), ("Password set", "Expires"))


@query("never-expires", "Accounts", "Which passwords never expire?", "Enabled users with a password that never expires.")
def _never(w):
    return _rows(w, _users(w, lambda u, p: _enabled(u) and u.get("pwdneverexpires"),
                           lambda u, p: w._day(u.get("pwdlastset")) or "Unknown"), ("Password set",))


@query("no-password", "Accounts", "Which accounts may have no password?",
       "Enabled users flagged 'password not required'. The password may still be set.")
def _nopw(w):
    return _rows(w, _users(w, lambda u, p: _enabled(u) and p.get("passwordnotreqd")))


@query("inactive", "Accounts", "Which accounts haven't been used for 90 days?", "Enabled users by last sign-in.")
def _inactive(w):
    rows = _users(w, lambda u, p: _enabled(u) and (w._days(p.get("lastlogontimestamp")) or 0) > 90,
                  lambda u, p: w._day(p.get("lastlogontimestamp")))
    return _rows(w, sorted(rows, key=lambda r: r[1]), ("Last sign-in",))


# ── Computers ────────────────────────────────────────────────────────────────
def _computers(w, test, *cols):
    out = []
    for c in w.data.get("computers") or []:
        n = norm(c.get("name", ""))
        if n and c.get("enabled") is not False and test(c, w.obj[n]["props"]):
            out.append((n,) + tuple(x(c, w.obj[n]["props"]) for x in cols))
    return sorted(out, key=lambda r: (r[0] not in w.goals, r[0]))


@query("old-os", "Computers", "Which computers run an unsupported Windows?",
       "By the operating system name in the directory.")
def _oldos(w):
    return _rows(w, _computers(w, lambda c, p: _old_os(c.get("operatingsystem")),
                               lambda c, p: c.get("operatingsystem")), ("Operating system",))


@query("no-laps", "Computers", "Which computers have no LAPS password?",
       "Without LAPS the local administrator password is often the same everywhere.")
def _laps(w):
    out = _rows(w, _computers(w, lambda c, p: p.get("haslaps") is False and norm(c["name"]) not in w.goals,
                              lambda c, p: c.get("operatingsystem")), ("Operating system",))
    if not any("haslaps" in o["props"] for o in w.obj.values() if o["kind"] == "computer"):
        out["note"] = "This collection has no LAPS information."
    return out


@query("unconstrained", "Computers", "What is trusted for unconstrained delegation?",
       "Domain controllers are expected; anything else is a risk.")
def _unc(w):
    rows = _computers(w, lambda c, p: c.get("unconstrained_delegation"), lambda c, p: c.get("operatingsystem"))
    rows += _users(w, lambda u, p: u.get("unconstrained_delegation"), lambda u, p: "")
    return _rows(w, rows, ("Operating system",))


@query("broad-admins", "Computers", "Where is every user a local admin?",
       "Computers where Domain Users or a similar group has administrator rights.")
def _badm(w):
    edges = [e for b in sorted(w.broad) for e in w.out(b) if e.type == "AdminTo"]
    out = _rows(w, [(e.dst, w.obj[e.src]["name"]) for e in edges], ("Granted to",))
    out["graph"] = w.graph(edges[:200])
    return out


@query("broad-remote", "Computers", "Where can every user sign in remotely?",
       "RDP, WinRM or DCOM access granted to Domain Users or a similar group.")
def _brem(w):
    edges = [e for b in sorted(set(w.broad) | {x for x in w.remote if w.g.idx.classify(x) == "broad"})
             for e in w.remote.get(b, [])]
    return _rows(w, [(e.dst, w.obj[e.src]["name"], REMOTE[e.type]) for e in edges], ("Granted to", "Access"))


@query("most-admins", "Computers", "Which computers have the most administrators?",
       "Users with local admin rights, directly or through groups.")
def _madm(w):
    rows = []
    for c in w.data.get("computers") or []:
        n = norm(c["name"])
        who = set()
        for e in w.into.get(n, []):
            if e.type == "AdminTo":
                who |= set(w.g._members(e.src)) or {e.src}
        if who:
            rows.append((n, len(who)))
    rows.sort(key=lambda r: (-r[1], r[0]))
    return _rows(w, rows[:100], ("Administrators",))


# ── Permissions ──────────────────────────────────────────────────────────────
@query("broad-control", "Permissions", "What can every user control?",
       "Permissions held by Domain Users, Authenticated Users or Everyone.")
def _bctl(w):
    edges = [e for b in sorted(w.broad) for e in w.g.adj.get(b, []) if e.type != "MemberOf"]
    out = _rows(w, [(e.dst, w.edge(e)["label"], w.obj[e.src]["name"]) for e in edges], ("How", "Granted to"))
    out["graph"] = w.graph(edges[:200])
    return out


@query("gpo-editors", "Permissions", "Who can edit group policies?",
       "Accounts outside Tier-0 that can change a policy, and what it applies to.")
def _gpo(w):
    edges = [e for n, o in sorted(w.obj.items()) if o["kind"] == "gpo" for e in w.into.get(n, [])
             if e.type == "ACL" and _outsider(w, e.src)]
    out = _rows(w, [(e.src, w.obj[e.dst]["name"], len(w._section(e.dst, "controls"))) for e in edges],
                ("Policy", "Applies to"))
    out["graph"] = w.graph(edges[:200])
    return out


@query("certificates", "Permissions", "Which certificate templates are dangerous?",
       "Certificate problems found in the SharpHound or Certipy data.")
def _certs(w):
    edges = [e for edges in w.g.adj.values() for e in edges if e.type == "ADCS"]
    out = _rows(w, [(e.src, w.edge(e)["label"], w.g.meta.get(w.g.edge_key(e), {}).get("template")
                     or w.g.meta.get(w.g.edge_key(e), {}).get("ca")) for e in edges], ("Problem", "Template or CA"))
    out["graph"] = w.graph(edges[:200])
    return out


@query("laps-readers", "Permissions", "Who can read local admin passwords?",
       "Accounts outside Tier-0 that can read LAPS or managed account passwords.")
def _lr(w):
    edges = [e for n, edges in sorted(w.g.adj.items()) if n not in w.goals for e in edges
             if e.type in ("ReadLAPSPassword", "ReadGMSAPassword")]
    return _rows(w, [(e.src, w.obj[e.dst]["name"], w.edge(e)["label"]) for e in edges], ("Object", "How"))


@query("trusts", "Permissions", "Which domains does this one trust?", "Domain and forest trusts in the data.")
def _trusts(w):
    out = _rows(w, [])
    out["columns"] = ["Direction", "Type", "Transitive"]
    out["rows"] = [{"id": "", "name": t.get("target_domain") or "Unknown", "label": t.get("target_domain") or "Unknown",
                    "kind": "domain", "cols": [str(t.get("direction") or ""), str(t.get("type") or ""),
                                               "Yes" if t.get("transitive") else "No"]} for t in w.data.get("trusts") or []]
    return out


def _merge(w: Workspace, views: List[Dict]) -> Dict:
    ids, edges, seen = [], [], set()
    for v in views:
        if v["id"] not in seen:
            seen.add(v["id"])
            edges.append(v)
            ids += [n for n in (v["from"], v["to"]) if n not in ids]
    return {"nodes": [w.node(n) for n in ids], "edges": edges}


def catalog() -> List[Dict]:
    return [{k: q[k] for k in ("id", "group", "title", "help")} for q in QUERIES]


def run(w: Workspace, qid: str) -> Optional[Dict]:
    q = next((q for q in QUERIES if q["id"] == qid), None)
    return dict(q["fn"](w), title=q["title"], help=q["help"], id=qid) if q else None


# ── Search builder ───────────────────────────────────────────────────────────
def _num(v) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        raise ValueError(f"{v!r} is not a number")


# id -> (label, object kinds, value type, test(workspace, node id, object, properties, value))
FILTERS = {
    "name": ("Name contains", "*", "text", lambda w, n, o, p, v: v.upper() in w.obj[n]["name"].upper()),
    "description": ("Description contains", "*", "text",
                    lambda w, n, o, p, v: v.upper() in str(p.get("description") or "").upper()),
    "location": ("Location (DN) contains", "*", "text",
                 lambda w, n, o, p, v: v.upper() in str(p.get("distinguishedname") or "").upper()),
    "os": ("Operating system contains", "computer", "text",
           lambda w, n, o, p, v: v.upper() in str(o.get("operatingsystem") or "").upper()),
    "enabled": ("Enabled", "user computer", "bool", lambda w, n, o, p, v: (o.get("enabled") is not False) == v),
    "tier0": ("Is Tier-0", "*", "bool", lambda w, n, o, p, v: (n in w.goals) == v),
    "owned": ("Marked as owned", "*", "bool", lambda w, n, o, p, v: (n in w.owned) == v),
    "route": ("Has a route to Tier-0", "*", "bool", lambda w, n, o, p, v: (n in w.reach or (
        w.broad_hit and w.obj[n]["kind"] == "user")) == v),
    "own_route": ("Has a route of its own (not one every user has)", "*", "bool",
                  lambda w, n, o, p, v: (n in w.reach) == v),
    "spn": ("Kerberoastable", "user", "bool", lambda w, n, o, p, v: bool(o.get("hasspn")) == v),
    "preauth": ("AS-REP roastable", "user", "bool", lambda w, n, o, p, v: bool(o.get("dontreqpreauth")) == v),
    "never": ("Password never expires", "user", "bool", lambda w, n, o, p, v: bool(o.get("pwdneverexpires")) == v),
    "pwd_age": ("Password older than (days)", "user computer", "number",
                lambda w, n, o, p, v: (w._days(o.get("pwdlastset") or p.get("pwdlastset")) or 0) > _num(v)),
    "last_logon": ("No sign-in for (days)", "user computer", "number",
                   lambda w, n, o, p, v: (w._days(p.get("lastlogontimestamp")) or 0) > _num(v)),
    "unconstrained": ("Unconstrained delegation", "user computer", "bool",
                      lambda w, n, o, p, v: bool(o.get("unconstrained_delegation")) == v),
    "laps": ("Has LAPS", "computer", "bool", lambda w, n, o, p, v: "haslaps" in p and bool(p["haslaps"]) == v),
    "member_of": ("Member of group (nested too)", "user computer group", "object",
                  lambda w, n, o, p, v: norm(v) in w.g._groups_of(n)),
    "can_reach": ("Can take control of", "*", "object", lambda w, n, o, p, v: n in _upstream(w, v)),
    "members": ("Has at least this many members", "group", "number", lambda w, n, o, p, v: len(w.g._members(n)) >= _num(v)),
}


def _upstream(w: Workspace, target: str):
    cache = w.__dict__.setdefault("_up", {})
    t = norm(target)
    if t not in cache:
        cache[t] = w.g._can_reach({t}) - {t}
    return cache[t]


def filters() -> List[Dict]:
    return [{"id": k, "label": v[0], "kinds": v[1], "type": v[2]} for k, v in FILTERS.items()]


def find(w: Workspace, spec: Dict, limit: int = 1000) -> Dict:
    """Objects of ``kind`` that match every condition ({"field", "value"})."""
    kind = str(spec.get("kind") or "user")
    conds = []
    for c in spec.get("where") or []:
        f = FILTERS.get(str(c.get("field")))
        if not f:
            raise ValueError(f"Unknown condition: {c.get('field')}")
        if f[1] != "*" and kind not in f[1].split():
            raise ValueError(f"'{f[0]}' doesn't apply to a {kind}.")
        v = c.get("value")
        if f[2] == "bool":
            v = v in (True, "true", "yes", 1)
        elif f[2] == "number":
            _num(v)
        elif not str(v or "").strip():
            raise ValueError(f"Enter a value for '{f[0]}'.")
        else:
            v = str(v).strip()
        if f[2] == "object" and norm(v) not in w.obj:
            raise ValueError(f"{v} isn't in this collection.")
        conds.append((f[3], v))
    hits = [n for n, o in w.obj.items() if o["kind"] == kind
            and all(test(w, n, o["o"], o.get("props") or {}, v) for test, v in conds)]
    hits.sort(key=lambda n: (n not in w.goals, n not in w.reach, n))
    out = _rows(w, [(n, "Tier-0" if n in w.goals else "Yes" if n in w.reach else "", "Disabled"
                     if w.obj[n]["o"].get("enabled") is False else "") for n in hits[:limit]], ("Route to Tier-0", "State"))
    return dict(out, total=len(hits), title="Search results", help="")


def safe_name(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(text or ""))[:80].strip("._") or "file"
