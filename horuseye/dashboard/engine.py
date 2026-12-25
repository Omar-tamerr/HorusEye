"""One analyzed collection, and every question the dashboard can ask about it.

Built once per collection and marks (owned, Tier-0, required access), then read
by many requests. All pathfinding and numbers come from ``AttackGraph``; this
module only adds what a browser needs: lookups, lists and small views.
"""
from __future__ import annotations

import re
from collections import deque
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Set, Tuple

from horuseye.core import status as status_mod
from horuseye.core.attack_detector import AttackDetector
from horuseye.core.crack import _epoch, as_of, if_cracked, summary as crack_summary
from horuseye.core.effort import EffortContext, rate_changes
from horuseye.core.graph import _CONDITIONAL_TRUST, AttackGraph, Edge
from horuseye.core.history import entry as history_entry
from horuseye.core.knowledge import enrich, mitre_coverage
from horuseye.core.path_scorer import PathScorer
from horuseye.core.principals import BROAD_NAMES, TIER0_GROUPS, norm, short
from horuseye.core.triage import triage

KIND = {"users": "user", "groups": "group", "computers": "computer", "domains": "domain",
        "gpos": "gpo", "ous": "ou", "containers": "ou", "certtemplates": "template",
        "enterprisecas": "ca", "rootcas": "ca", "aiacas": "ca", "ntauthstores": "ca",
        "issuancepolicies": "template"}
REMOTE = {"CanRDP": "sign in over RDP", "CanPSRemote": "open a PowerShell session (WinRM)",
          "ExecuteDCOM": "run code over DCOM, if DCOM access allows it"}
CONTROL = {"ACL", "ForceChangePassword", "AddMember", "ReadLAPSPassword", "ReadGMSAPassword", "DCSync",
           "ADCS", "AllowedToAct", "ConstrainedDeleg", "HasSIDHistory", "Unconstrained", "GPLink", "Contains"}
EXPLAIN = {
    "MemberOf": "{a} is a member of {b} and holds everything {b} is allowed to do.",
    "AdminTo": "{a} is a local administrator on {b}: full control of the computer, including any "
               "credentials in its memory.",
    "HasSession": "{b} was signed in to {a}. Whoever controls {a} can take over {b}'s session.",
    "ForceChangePassword": "{a} can set a new password for {b} without knowing the current one.",
    "AddMember": "{a} can add any account to {b}, including their own.",
    "DCSync": "{a} can copy every password hash in the domain by acting as a domain controller.",
    "Unconstrained": "{a} is trusted for unconstrained delegation: it receives reusable tickets from "
                     "accounts that connect to it, including a domain controller made to connect.",
    "ConstrainedDeleg": "{a} may act as other users when it connects to {b}.",
    "AllowedToAct": "{b} accepts {a} acting as any user (resource-based delegation).",
    "HasSIDHistory": "{a} carries the SID of {b}, so it holds the same rights.",
    "ReadLAPSPassword": "{a} can read the local administrator password of {b}.",
    "ReadGMSAPassword": "{a} can read the password of the managed account {b}.",
    "GPLink": "The policy {a} applies to {b}: whoever can edit it can run code there.",
    "Contains": "{b} is inside {a}: a permission set on {a} is inherited by it.",
    "ADCS": "{a} can get a certificate that signs in as someone else ({d}).",
    "CanRDP": "{a} can sign in to {b} over Remote Desktop. This is access, not administrator control.",
    "CanPSRemote": "{a} can open a PowerShell session on {b}. This is access, not administrator control.",
    "ExecuteDCOM": "{a} is in the Distributed COM Users group on {b}.",
    "Reaches": "{b} can be reached from {a}.",
    "ExecutesAs": "{a} runs as {b}.",
}
ACL_EXPLAIN = {
    "genericall": "{a} has full control of {b}.",
    "genericwrite": "{a} can change most settings of {b}, enough to take it over.",
    "writedacl": "{a} can change who has permissions on {b}, so can grant itself full control.",
    "writeowner": "{a} can make itself the owner of {b}, then grant itself full control.",
    "owns": "{a} owns {b} and can grant itself full control.",
    "allextendedrights": "{a} holds every extended right on {b}, including resetting its password.",
    "addkeycredentiallink": "{a} can add a sign-in key to {b} and authenticate as it.",
    "writespn": "{a} can set a service name on {b}, then request a ticket to crack offline.",
    "addallowedtoact": "{a} can choose who may act as other users on {b}.",
    "writeaccountrestrictions": "{a} can choose who may act as other users on {b}.",
}
_RIGHT = {"genericall": "Full control", "genericwrite": "Can write", "writedacl": "Can change permissions",
          "writeowner": "Can take ownership", "owns": "Owns", "allextendedrights": "All extended rights",
          "addkeycredentiallink": "Can add sign-in key", "writespn": "Can set service name",
          "addallowedtoact": "Can set delegation", "writeaccountrestrictions": "Can set delegation"}
LABEL = {"MemberOf": "Member of", "AdminTo": "Admin of", "HasSession": "Has session of",
         "ForceChangePassword": "Can reset password", "AddMember": "Can add members", "DCSync": "DCSync",
         "Unconstrained": "Unconstrained delegation", "ConstrainedDeleg": "Can delegate to",
         "AllowedToAct": "Can act as anyone on", "HasSIDHistory": "SID history of",
         "ReadLAPSPassword": "Reads LAPS password", "ReadGMSAPassword": "Reads managed password",
         "GPLink": "Policy applies to", "Contains": "Contains", "ADCS": "Certificate abuse",
         "CanRDP": "Can RDP to", "CanPSRemote": "Can PowerShell to", "ExecuteDCOM": "DCOM access to",
         "Reaches": "Reaches", "ExecutesAs": "Runs as"}
SEV = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


# ── Several domains in one export ────────────────────────────────────────────
def domains_in(data: Dict) -> List[Dict]:
    """Domains in the export with their number of users, largest first."""
    count: Dict[str, int] = {}
    for u in data.get("users") or []:
        d = str(u.get("domain") or "").upper() or _suffix(u.get("name", ""))
        if d:
            count[d] = count.get(d, 0) + 1
    for d in data.get("domain_sids") or {}:
        count.setdefault(str(d).upper(), 0)
    return [{"name": d, "users": n} for d, n in sorted(count.items(), key=lambda t: (-t[1], t[0]))]


def _suffix(name: str) -> str:
    return str(name or "").upper().partition("@")[2]


def select_domain(data: Dict, domain: str) -> int:
    """Keep one domain of a multi-domain export (in place). Names are compared
    without their domain, so leaving the others in would mix up accounts such
    as ADMINISTRATOR@A and ADMINISTRATOR@B. Returns how many relationships that
    cross into another domain were left out."""
    domain = (domain or "").upper()
    others = {d["name"] for d in domains_in(data)} - {domain}
    data["domain"] = domain
    if not others:
        return 0

    def foreign(name) -> bool:
        n = str(name or "").upper()
        if n in others:
            return True
        dom = _suffix(n)
        if dom:
            return dom in others
        # Computers are HOST.DOMAIN; the longest matching domain wins.
        best = max((d for d in others | {domain} if n.endswith("." + d)), key=len, default="")
        return best in others

    crossed = 0
    for key in ("users", "groups", "computers", "gpos", "containers"):
        data[key] = [o for o in data.get(key) or [] if not foreign(o.get("name", ""))]
    for g in data["groups"]:
        keep = [m for m in g.get("members") or [] if not foreign(m)]
        crossed += len(g.get("members") or []) - len(keep)
        g["members"] = keep
    data["spns"] = [s for s in data.get("spns") or [] if not foreign(s.get("user"))]
    data["asrep_users"] = [u for u in data.get("asrep_users") or [] if not foreign(u)]
    data["acl_protected"] = [n for n in data.get("acl_protected") or [] if not foreign(n)]
    for key, a, b in (("acls", "principal", "target"), ("local_admins", "principal", "computer"),
                      ("remote_access", "principal", "computer"), ("sessions", "UserName", "ComputerName"),
                      ("delegation_targets", "principal", "target"), ("rbcd", "principal", "computer"),
                      ("sid_history", "principal", "target")):
        kept = []
        for r in data.get(key) or []:
            fa, fb = foreign(r.get(a)), foreign(r.get(b))
            if not fa and not fb:
                kept.append(r)
            elif fa != fb:
                crossed += 1
        data[key] = kept
    for name in [n for n in data.get("objects") or {} if foreign(n)]:
        del data["objects"][name]
    return crossed


# ── Workspace ────────────────────────────────────────────────────────────────
class Workspace:
    """Everything known about one collection."""

    def __init__(self, data: Dict, collected: str, owned: Iterable[str] = (),
                 tier0: Iterable[str] = (), keep: Iterable[str] = (), statuses: Optional[Dict] = None):
        self.data, self.collected = data, collected
        self.data["tier0_extra"] = sorted(tier0)
        self.owned = {norm(o) for o in owned if o}
        self.keep = list(keep)
        self.now = as_of(collected)
        self.g = AttackGraph(data)
        self._index()
        self.exposure = self.g.exposure(keep=self.keep)
        self.findings = PathScorer().score(AttackDetector(data).detect_all())
        enrich(self.findings)
        self.wins = triage(self.findings, data, self.g, self.exposure, keep=self.keep)
        self.cracked = if_cracked(data, self.g, self.exposure, when=collected)
        self.effort = EffortContext(data, self.g)
        self.apply_status(statuses or {})
        self.goals = self.g.goal_nodes()
        self.reach = self.g._can_reach(self.goals)
        self._goal_reach: Dict[str, Set[str]] = {}
        self.broad = self.g._broad_nodes()
        self.broad_hit = any(b in self.reach for b in self.broad)
        self._rel: Dict[str, tuple] = {}
        self._implied: Dict[str, Edge] = {}           # shown in routes, but not in the data
        for edges in self.g.adj.values():
            for e in edges:
                self._rel.setdefault(self.g.rel_id(e), self.g.edge_key(e))

    def apply_status(self, entries: Dict) -> None:
        self.status_summary = status_mod.merge(self.findings, entries, None)

    def _index(self) -> None:
        """Objects by normalized name, reverse edges, and remote access (which
        is shown and searchable, but never counted as control)."""
        d, g = self.data, self.g
        self.obj: Dict[str, Dict] = {}
        for key, kind in (("gpos", "gpo"), ("containers", "ou"), ("groups", "group"),
                          ("computers", "computer"), ("users", "user")):
            for o in d.get(key) or []:
                if not o.get("name"):
                    continue
                k = "domain" if key == "containers" and o.get("kind") == "domain" else kind
                self.obj[norm(o["name"])] = {"name": o["name"], "kind": k, "o": o, "props": {}}
        for name, raw in (d.get("objects") or {}).items():
            cur = self.obj.setdefault(norm(name), {"name": name, "kind": KIND.get(raw["kind"], "other"), "o": {}})
            cur["props"] = raw.get("props") or {}
            cur["sid"] = raw.get("sid", "")
        self.obj.setdefault(g.domain_node, {"name": d.get("domain") or "DOMAIN", "kind": "domain", "o": {}, "props": {}})
        self.remote: Dict[str, List[Edge]] = {}
        for r in d.get("remote_access") or []:
            a, b = norm(r["principal"]), norm(r["computer"])
            if a and b and g.idx.classify(r["principal"]) != "noise":
                g.display.setdefault(a, r["principal"])
                g.display.setdefault(b, r["computer"])
                self.remote.setdefault(a, []).append(Edge(a, b, r["type"], REMOTE.get(r["type"], ""), kind="access"))
        self.into: Dict[str, List[Edge]] = {}
        for adj in (g.adj, self.remote):
            for edges in adj.values():
                for e in edges:
                    self.into.setdefault(e.dst, []).append(e)
        for n in set(self.into) | set(g.adj) | set(self.remote):
            if n not in self.obj:
                name = g.display.get(n, n)
                kind = ("computer" if n in g.is_computer else "group" if n in BROAD_NAMES or n in TIER0_GROUPS
                        or self.into.get(n, [None])[0] is not None and self.into[n][0].type == "MemberOf" else "other")
                self.obj[n] = {"name": name, "kind": kind, "o": {}, "props": {}}

    # ── Small views ──────────────────────────────────────────────────────────
    def out(self, n: str, remote: bool = True) -> List[Edge]:
        return self.g.adj.get(n, []) + (self.remote.get(n, []) if remote else [])

    def node(self, n: str) -> Dict:
        o = self.obj.get(n) or {"name": self.g.display.get(n, n), "kind": "other", "o": {}}
        view = {"id": n, "name": o["name"], "label": short(o["name"]), "kind": o["kind"]}
        if n in self.goals:
            view["tier0"] = 1
        if n in self.owned:
            view["owned"] = 1
        if o["o"].get("enabled") is False:
            view["disabled"] = 1
        if n in self.reach and n not in self.goals:
            view["route"] = 1
        return view

    def edge(self, e: Edge) -> Dict:
        right = (e.detail or "").split(" ")[0] if e.type == "ACL" else ""
        return {"id": self.g.rel_id(e), "from": e.src, "to": e.dst, "type": e.type,
                "label": _RIGHT.get(right) or (e.detail or "").split(" ")[0] if e.type in ("ACL", "ADCS")
                else LABEL.get(e.type, e.type), "trust": e.trust}

    def graph(self, edges: Iterable[Edge], nodes: Iterable[str] = ()) -> Dict:
        ids, out, seen = [], [], set()
        for n in nodes:
            if n not in ids:
                ids.append(n)
        have = set(ids)
        for e in edges:
            v = self.edge(e)
            if v["id"] in seen:
                continue
            seen.add(v["id"])
            out.append(v)
            for n in (e.src, e.dst):
                if n not in have:
                    have.add(n)
                    ids.append(n)
        return {"nodes": [self.node(n) for n in ids], "edges": out}

    # ── Overview ─────────────────────────────────────────────────────────────
    def summary(self) -> Dict:
        run = history_entry(self.collected, self.findings, self.exposure, self.cracked)
        run["findings"] = len(self.findings)
        return run

    def overview(self) -> Dict:
        x = self.exposure
        sev = {s: 0 for s in SEV}
        for f in self.findings:
            sev[f.get("severity") or "INFO"] = sev.get(f.get("severity") or "INFO", 0) + 1
        c = self.cracked
        return {
            "domain": self.data.get("domain"), "collected": self.collected, "severity": sev,
            "counts": {k: len(self.data.get(k) or []) for k in ("users", "groups", "computers", "gpos", "sessions")},
            "relationships": sum(len(v) for v in self.g.adj.values()),
            "exposure": {k: x.get(k) for k in ("computed", "users_total", "users_exposed", "percent", "via_broad_groups",
                                               "plan", "plan_note", "top_fixes", "modeled", "not_modeled")},
            "quick_wins": [self._finding_row(f) for f in self.wins[:6]], "quick_wins_total": len(self.wins),
            "cracked": {"summary": crack_summary(c), "reaching": c["reaching"], "after_plan": c["after_plan"],
                        "accounts": [dict(a, id=norm(a["account"])) for a in c["accounts"] if a["reaches_target"]][:8]},
            "tier0": sum(1 for n in self.goals if self.obj.get(n, {}).get("kind") in ("user", "group", "computer")),
            "owned": len(self.owned), "status": self.status_summary,
            "warnings": (self.data.get("parse_report") or {}).get("warnings") or [],
        }

    # ── Findings ─────────────────────────────────────────────────────────────
    @staticmethod
    def _finding_row(f: Dict) -> Dict:
        e = f.get("effort") or {}
        row = {k: f.get(k) for k in ("id", "type", "title", "affected", "severity", "quick_win",
                                     "why_critical", "status", "notes", "impact")}
        row["effort"] = e.get("level") if isinstance(e, dict) else e
        options = [o["fix"] for o in f.get("fix_options") or [] if o.get("id")]
        row["fix"] = options[0] if options else (f.get("remediation") or [""])[0]
        if len(options) > 1:
            row["fix"] += f" ({len(options)} changes like this are listed in the finding.)"
        return row

    def findings_view(self) -> List[Dict]:
        return [self._finding_row(f) for f in self.findings]

    def finding(self, fid: str) -> Optional[Dict]:
        f = next((f for f in self.findings if f.get("id") == fid), None)
        if not f:
            return None
        ids = []
        for part in re.split(r"\s*(?:→|,)\s*", str(f.get("affected") or "")):
            if norm(part) in self.obj and norm(part) not in ids:
                ids.append(norm(part))
        return dict(f, objects=[self.node(n) for n in ids[:12]])

    # ── Every user and group ─────────────────────────────────────────────────
    def directory(self, kind: str) -> List[Dict]:
        """All users or all groups, Tier-0 first, with what a review looks at."""
        rows = []
        for n, o in self.obj.items():
            if o["kind"] != kind or not o["o"]:      # only what was collected
                continue
            p, raw = o.get("props") or {}, o["o"]
            row = dict(self.node(n), groups=sum(1 for e in self.g.adj.get(n, []) if e.type == "MemberOf" and e.kind != "implicit"))
            if kind == "user":
                live = raw.get("enabled") is not False and n != "KRBTGT"
                row.update(title=str(p.get("displayname") or ""), seen=self._day(p.get("lastlogontimestamp")),
                           pwd=self._day(raw.get("pwdlastset") or p.get("pwdlastset")),
                           flags=[k for k, on in (("roast", live and raw.get("hasspn") and not raw.get("gmsa")), ("asrep", live and raw.get("dontreqpreauth") and not raw.get("gmsa")),
                                                  ("never", live and raw.get("pwdneverexpires"))) if on])
            else:
                row.update(title=str(p.get("description") or ""), all=int(n in self.broad),
                           members=len({r[0] for r in self._section(n, "members")}),
                           controls=len({e.dst for e in self.g.adj.get(n, []) if e.type in CONTROL | {"AdminTo"}}))
            rows.append(row)
        rows.sort(key=lambda r: (not r.get("tier0"), r["id"]))
        return rows

    # ── Search and details ───────────────────────────────────────────────────
    def search(self, q: str, kind: str = "", limit: int = 20) -> List[Dict]:
        q = (q or "").strip().upper()
        if not q:
            return []
        hits = []
        for n, o in self.obj.items():
            if kind and o["kind"] != kind:
                continue
            name = o["name"].upper()
            if q in name:
                rank = 0 if n == q or name == q else 1 if n.startswith(q) else 2
            elif q in str(o.get("sid") or o["o"].get("sid") or "").upper() or (
                    len(q) > 2 and q in str(o.get("props", {}).get("displayname") or "").upper()):
                rank = 3
            else:
                continue
            hits.append((rank, n not in self.goals, len(name), name, n))
        hits.sort()
        return [self.node(h[4]) for h in hits[:limit]]

    def _day(self, value) -> str:
        t = _epoch(value)
        return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%d") if t else ""

    def _days(self, value) -> Optional[int]:
        t = _epoch(value)
        return max(0, (self.now - datetime.fromtimestamp(t, tz=timezone.utc)).days) if t else None

    def _reachable(self, n: str) -> Set[str]:
        """Everything control of this object leads to (every domain user also
        holds what Domain Users and similar groups can do)."""
        seen, q = {n}, deque([n])
        if self.obj.get(n, {}).get("kind") == "user":
            for b in self.broad:
                seen.add(b)
                q.append(b)
        while q:
            cur = q.popleft()
            if cur in self.goals and cur != n:   # Tier-0 leads to nearly everything: search it once
                seen |= self._from_goal(cur)
                continue
            for e in self.g.adj.get(cur, []):
                if e.dst not in seen and e.trust not in _CONDITIONAL_TRUST:
                    seen.add(e.dst)
                    q.append(e.dst)
        return seen - {n} - self.broad

    def _from_goal(self, n: str) -> Set[str]:
        if n not in self._goal_reach:
            seen, q = {n}, deque([n])
            while q:
                for e in self.g.adj.get(q.popleft(), []):
                    if e.dst not in seen and e.trust not in _CONDITIONAL_TRUST:
                        seen.add(e.dst)
                        q.append(e.dst)
            self._goal_reach[n] = seen
        return self._goal_reach[n]

    def _held_through(self, n: str) -> List[str]:
        groups = sorted(self.g._groups_of(n))
        if self.obj.get(n, {}).get("kind") == "user":
            groups += [b for b in sorted(self.broad) if b not in groups]
        return groups

    def _section(self, n: str, key: str) -> List[Tuple[str, Optional[Edge], str]]:
        """Rows of one detail list: (object, relationship, through which group)."""
        kind = self.obj.get(n, {}).get("kind")
        if key == "member_of":
            direct = [(e.dst, e, "") for e in self.out(n) if e.type == "MemberOf" and e.kind != "implicit"]
            have = {r[0] for r in direct} | {n}
            return direct + [(g, None, "nested") for g in sorted(self.g._groups_of(n)) if g not in have]
        if key == "members":
            direct = [(e.src, e, "") for e in self.into.get(n, []) if e.type == "MemberOf" and e.kind != "implicit"]
            have = {r[0] for r in direct}
            return direct + [(m, None, "nested") for m in self.g._members(n) if m not in have and m != n]
        if key == "sessions":
            if kind == "computer":
                return [(e.dst, e, "") for e in self.out(n) if e.type == "HasSession"]
            return [(e.src, e, "") for e in self.into.get(n, []) if e.type == "HasSession"]
        if key in ("admin_of", "controls", "remote_to"):
            want = {"admin_of": {"AdminTo"}, "controls": CONTROL, "remote_to": set(REMOTE)}[key]
            rows, seen = [], set()
            for holder in [n] + self._held_through(n):
                for e in self.out(holder):
                    if e.type in want and (e.dst, e.type, e.detail) not in seen:
                        seen.add((e.dst, e.type, e.detail))
                        rows.append((e.dst, e, "" if holder == n else self.obj[holder]["name"]))
            return rows
        if key in ("admins", "controlled_by", "remote_from"):
            want = {"admins": {"AdminTo"}, "controlled_by": CONTROL, "remote_from": set(REMOTE)}[key]
            return [(e.src, e, "") for e in self.into.get(n, []) if e.type in want]
        return []

    SECTIONS = {
        "user": ("member_of", "sessions", "admin_of", "controls", "controlled_by", "remote_to"),
        "group": ("members", "member_of", "admin_of", "controls", "controlled_by", "remote_to"),
        "computer": ("admins", "sessions", "controls", "controlled_by", "remote_from", "member_of", "admin_of"),
        "domain": ("controlled_by", "controls"), "gpo": ("controls", "controlled_by"),
        "ou": ("controls", "controlled_by"),
    }
    TITLES = {"member_of": "Member of", "members": "Members", "sessions": "Signed in at", "admin_of": "Local admin of",
              "admins": "Local admins", "controls": "Can control", "controlled_by": "Controlled by",
              "remote_to": "Can sign in to", "remote_from": "Who can sign in"}

    def details(self, n: str) -> Optional[Dict]:
        n = norm(n)
        o = self.obj.get(n)
        if not o:
            return None
        kind, raw, p = o["kind"], o["o"], o.get("props") or {}
        props = []

        def add(label, value, warn=False):
            if value not in (None, "", []):
                props.append([label, value if isinstance(value, (str, int)) else str(value), 1 if warn else 0])

        add("Display name", p.get("displayname"))
        add("Description", p.get("description"), bool(_SECRET.search(str(p.get("description") or ""))))
        if n in ("DOMAIN USERS", "DOMAIN COMPUTERS"):
            add("Members", f"Every {'user' if n == 'DOMAIN USERS' else 'computer'} account, unless its primary group was changed")
        if kind in ("user", "computer"):
            add("Enabled", "No" if raw.get("enabled") is False else "Yes")
        add("Operating system", raw.get("operatingsystem"), _old_os(raw.get("operatingsystem")))
        for label, key in (("Password set", "pwdlastset"), ("Last sign-in", "lastlogontimestamp"), ("Created", "whencreated")):
            v = p.get(key) if key in p else raw.get(key)
            if self._day(v):
                days = self._days(v)
                add(label, f"{self._day(v)} ({days:,} days ago)", key == "pwdlastset" and kind == "user" and days > 730)
        if raw.get("pwdneverexpires"):
            add("Password never expires", "Yes", True)
        if p.get("passwordnotreqd"):
            add("Password not required", "Yes", True)
        if raw.get("hasspn") and n != "KRBTGT":
            add("Kerberoastable", "Yes", True)
        if raw.get("dontreqpreauth"):
            add("AS-REP roastable", "Yes", True)
        if raw.get("unconstrained_delegation"):
            dc = self.g.idx.is_dc(o["name"])
            add("Unconstrained delegation", "Yes, as on every domain controller" if dc else "Yes", not dc)
        if raw.get("admincount"):
            add("Protected account (adminCount)", "Yes")
        if kind == "computer" and "haslaps" in p:
            add("LAPS", "Yes" if p["haslaps"] else "No", not p["haslaps"])
        spns = p.get("serviceprincipalnames") or []
        add("Service names", ", ".join(map(str, spns[:6])) if isinstance(spns, list) else spns)
        add("Location", p.get("distinguishedname"))
        add("SID", o.get("sid") or raw.get("sid"))

        sections = []
        for key in self.SECTIONS.get(kind, ("controls", "controlled_by")):
            rows = self._section(n, key)
            if rows:
                title = self.TITLES[key]
                if key == "sessions" and kind == "computer":
                    title = "Signed-in accounts"
                if key == "controls" and kind in ("gpo", "ou"):
                    title = "Applies to" if kind == "gpo" else "Contains"
                sections.append({"key": key, "title": title, "count": len({r[0] for r in rows}),
                                 "direct": len({r[0] for r in rows if not r[2]})})
        ahead = self._reachable(n)
        up = self.g._can_reach({n}) - {n}
        users = {u for u in self.g._population({n}, None)}
        reached_by = len(users) if any(b in up for b in self.broad) else len(users & up)
        findings = [self._finding_row(f) for f in self.findings
                    if n in {norm(t) for t in re.split(r"\s*(?:→|,)\s*", str(f.get("affected") or ""))}]
        return {"node": self.node(n), "props": props, "sections": sections,
                "impact": {"reaches": len(ahead), "tier0": len(ahead & self.goals), "users_in": reached_by,
                           "users_total": len(users)}, "findings": findings[:10],
                "marked_tier0": n in {norm(t) for t in self.data["tier0_extra"]}}

    def section(self, n: str, key: str, offset: int = 0, limit: int = 100, q: str = "") -> Dict:
        rows = self._section(norm(n), key)
        q = (q or "").upper()
        if q:
            rows = [r for r in rows if q in self.obj[r[0]]["name"].upper()]
        rows.sort(key=lambda r: (bool(r[2]), r[0] not in self.goals, r[0]))
        return {"total": len(rows), "rows": [dict(self.node(i), via=via, rel=self.edge(e) if e else None)
                                             for i, e, via in rows[offset:offset + limit]]}

    def expand(self, n: str, limit: int = 30) -> Dict:
        """Neighbours of a node: the most interesting first, never a hairball."""
        n = norm(n)
        edges = [e for e in self.out(n) if e.kind != "implicit"] + [e for e in self.into.get(n, []) if e.kind != "implicit"]

        def rank(e):
            other = e.dst if e.src == n else e.src
            return (other not in self.goals, e.type == "MemberOf" and e.dst == n, other not in self.reach, e.type, other)
        edges.sort(key=rank)
        out = self.graph(edges[:limit], [n])
        out["more"] = max(0, len(edges) - limit)
        return out

    def relationship(self, rel: str) -> Optional[Dict]:
        """Everything about one relationship: meaning, evidence, fix, effect."""
        e = self._find(rel)
        if e is None:
            return None
        a, b = self.obj[e.src]["name"], self.obj[e.dst]["name"]
        right = (e.detail or "").split(" ")[0]
        text = ACL_EXPLAIN.get(right) if e.type == "ACL" else EXPLAIN.get(e.type)
        out = dict(self.edge(e), explain=(text or "{a} has a relationship with {b}.").format(
            a=short(a), b=short(b), d=e.detail), src=self.node(e.src), dst=self.node(e.dst), note=e.note,
            command=self.g._command(e, a, b) if e.kind != "access" else "")
        if e.kind in ("access", "policy", "implicit", "reachability"):
            out["change"] = None
            out["fix"] = (f"Remove {short(a)} from the local group on {short(b)} if they don't need to sign in there."
                          if e.kind == "access" else self.g.fix_text(e))
            return out
        change = self.g._change(e)
        rate_changes([change], self.effort)
        after = self.whatif([rel])
        out.update(change=change, fix=change["fix"],
                   cut_off=self.exposure["users_exposed"] - after["exposed"], exposed_after=after["exposed"],
                   kept=(e.src, e.dst) in self.g.parse_keep(self.keep))
        return out

    def _everyone_groups(self, n: str) -> List[Edge]:
        """The groups every user is in, which no member list shows."""
        if self.obj.get(n, {}).get("kind") != "user":
            return []
        return [Edge(n, x, "MemberOf", "every domain user is a member", kind="implicit")
                for x in sorted(self.broad) if x != n]

    def _find(self, rel: str) -> Optional[Edge]:
        key = self._rel.get(rel)
        for e in (self.g.adj.get(key[0], []) if key else ()):
            if self.g.edge_key(e) == key:
                return e
        for edges in self.remote.values():
            for e in edges:
                if self.g.rel_id(e) == rel:
                    return e
        return self._implied.get(rel)

    # ── What-if ──────────────────────────────────────────────────────────────
    def whatif(self, cuts: Iterable[str], cracked: Iterable[str] = ()) -> Dict:
        banned = {self._rel[c] for c in cuts if c in self._rel}
        reach = self.g._can_reach(self.goals, banned_edges=banned or None)
        pop = self.g._population(self.goals, None)
        fallen = sorted({norm(c) for c in cracked})
        hit = any(b in reach for b in self.broad) or any(c in reach for c in fallen)
        left = pop if hit else [u for u in pop if u in reach]
        return {"exposed": len(left), "total": len(pop), "applied": len(banned),
                "percent": round(100.0 * len(left) / len(pop), 1) if pop else 0.0,
                "sample": [short(self.obj[u]["name"]) for u in left[:8]] if not hit else [], "everyone": hit}

    # ── Paths ────────────────────────────────────────────────────────────────
    def path(self, a: str, b: str = "", skip: Iterable[str] = (), remote: bool = False,
             limit: int = 400) -> Dict:
        """Every shortest route from ``a`` to ``b`` ("" means any Tier-0 object)."""
        start = norm(a)
        if start not in self.obj:
            return {"error": f"{a} isn't in this collection."}
        goals = {norm(b)} if b else set(self.goals)
        if b and norm(b) not in self.obj:
            return {"error": f"{b} isn't in this collection."}
        if start in goals:
            return dict(self.graph([], [start]), hops=0, message=f"{short(self.obj[start]['name'])} is already Tier-0."
                        if not b else "The start and the end are the same object.")
        skip = set(skip)
        dist, parents, q = {start: 0}, {}, deque([start])
        best = None
        while q:
            n = q.popleft()
            if best is not None and dist[n] >= best:
                break
            for e in self._everyone_groups(n) + [x for x in self.out(n, remote) if x.kind != "implicit"]:
                if e.type in skip or e.trust in _CONDITIONAL_TRUST:
                    continue
                if e.dst not in dist:
                    dist[e.dst] = dist[n] + 1
                    q.append(e.dst)
                    if e.dst in goals and best is None:
                        best = dist[e.dst]
                if dist[e.dst] == dist[n] + 1:
                    parents.setdefault(e.dst, []).append(e)
        if best is None:
            return {"nodes": [self.node(start)] + ([self.node(norm(b))] if b else []), "edges": [], "hops": None,
                    "message": "No route in this data" + (" with those relationship types left out." if skip else ".")}
        edges, seen, todo = [], set(), [g for g in sorted(goals) if dist.get(g) == best]
        ends, total = list(todo), 0
        while todo:
            n = todo.pop()
            if n in seen:
                continue
            seen.add(n)
            for e in parents.get(n, []):
                total += 1
                if len(edges) < limit:
                    edges.append(e)
                    todo.append(e.src)
        for e in edges:
            if e.kind == "implicit":
                self._implied[self.g.rel_id(e)] = e
        out = self.graph(edges, [start])
        for v in out["nodes"]:
            v["depth"] = dist.get(v["id"], 0)
        out.update(hops=best, ends=len(ends), truncated=total > len(edges), message="")
        return out

    def plans(self, owned: Optional[List[str]] = None) -> List[Dict]:
        plans = self.g.remediation_plans(owned=owned or None, keep=self.keep)
        for p in plans:
            rate_changes(p["changes"], self.effort)
        return plans


_SECRET = re.compile(r"\b(pass(word|wd)?|pwd|pw|kennwort|mot de passe|contrase\w+)\b\s*(is\b|[:=])", re.I)


def _old_os(name) -> bool:
    n = str(name or "").upper()
    return any(x in n for x in ("2000", "2003", "2008", "2012", "WINDOWS XP", "VISTA", "WINDOWS 7", "WINDOWS 8"))
