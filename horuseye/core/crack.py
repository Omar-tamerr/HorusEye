"""
HorusEye: "if cracked" routes.

A Kerberoastable account's service ticket can be requested by any domain user,
and an AS-REP roastable account's reply by anyone at all. Both can then be
attacked offline. Whether the password falls is not in the directory, so these
are never counted as routes: ``exposure()`` leaves them out. This module says
what would follow if one did fall, and keeps that answer separate:

* which roastable accounts reach the targets (Tier-0 by default), and how;
* how many users would then be exposed (every one, since any domain user can
  request the ticket);
* which of them stay one password away after the exposure plan is applied. An
  account that is itself Tier-0 always does: the plan cuts routes to Tier-0,
  and this account is already there. Its fix starts with taking it out of the
  Tier-0 group, since a strong password alone leaves a service running as a
  domain admin.

It reports facts that matter to an analyst (password age, never expires, RC4
allowed) and no probability of cracking.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, List, Optional, Set

from horuseye.core.principals import TIER0_GROUPS, norm, short as short_name

FIX = {
    "kerberoast": ("Move {a} to a group Managed Service Account, or set a random password of 25 or "
                   "more characters. Remove the SPN if nothing uses it."),
    "asrep": "Turn Kerberos pre-authentication back on for {a}, then change its password.",
}


def tier0_groups_of(domain_data: Dict, name: str) -> List[str]:
    """The groups to take ``name`` out of so it stops being Tier-0: those that
    list it directly and are a Tier-0 group or lead into one. A nested one says
    where it leads, e.g. ``SQL-OPS (which is in DOMAIN ADMINS)``."""
    parents: Dict[str, Set[str]] = {}
    label: Dict[str, str] = {}
    for g in domain_data.get("groups") or []:
        if isinstance(g, dict) and g.get("name"):
            gn = norm(g["name"])
            label.setdefault(gn, short_name(g["name"]))
            for m in g.get("members") or []:
                if isinstance(m, str):
                    parents.setdefault(norm(m), set()).add(gn)
    out = []
    for direct in sorted(parents.get(norm(name), ())):
        seen, queue = {direct}, [direct]
        while queue:                                   # nearest Tier-0 group first
            g = queue.pop(0)
            if g in TIER0_GROUPS:
                out.append(label[direct] if g == direct
                           else f"{label[direct]} (which is in {label[g]})")
                break
            for p in sorted(parents.get(g, set()) - seen):
                seen.add(p)
                queue.append(p)
    return out


def _fix(domain_data: Dict, acc: Dict, tier0: bool) -> str:
    """What to do about one account. One that is Tier-0 itself also needs its
    privilege taken away, or the next weak password is the same problem."""
    a, u, how = short_name(acc["name"]), acc["user"], acc["how"][0]
    fix = FIX[how].format(a=a)
    if not tier0:
        return fix
    if str(u.get("sid") or "").endswith("-500"):       # built-in Administrator: it stays an admin
        return (f"{fix} {a} is the built-in Administrator: no service should run as it."
                if how == "asrep" else
                f"Remove the SPN from {a} and run the service under its own account: {a} is the "
                f"built-in Administrator. Then change its password.")
    groups = tier0_groups_of(domain_data, acc["name"])
    clear = " Then clear its adminCount, which Active Directory leaves set." if u.get("admincount") else ""
    if groups:
        where = groups[0] if len(groups) == 1 else ", ".join(groups[:-1]) + " and " + groups[-1]
        if how == "asrep":
            return f"{fix} If a service uses it, also remove it from {where}.{clear}"
        return (f"Remove {a} from {where} and give it only the rights its service needs "
                f"(test with the service owner first).{clear} {fix}")
    if u.get("admincount"):
        return (f"{fix} Its adminCount is set but the data shows no Tier-0 group it is in: check "
                f"whether it still needs admin rights, and clear adminCount if not.")
    return f"{fix} It is treated as Tier-0: check whether it needs that much access."


def _epoch(value) -> Optional[int]:
    """BloodHound's pwdlastset: seconds since 1970; 0 and -1 mean unknown/never."""
    try:
        v = int(float(value))
    except (TypeError, ValueError, OverflowError):
        return None
    return v if v > 0 else None


def as_of(when: Optional[str] = None) -> datetime:
    """The date to measure password age from: ``YYYY-MM-DD...``, else now."""
    if when:
        try:
            return datetime.strptime(str(when)[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def _age_text(days: Optional[int]) -> str:
    if days is None:
        return "password age unknown"
    if days >= 730:
        return f"password is {days // 365} years old"
    return f"password is {days} day{'s' if days != 1 else ''} old"


def _rc4(enctypes) -> Optional[bool]:
    """True if RC4 is allowed, False if AES only, None if the data doesn't say.
    An unset attribute falls back to the domain default, so it stays unknown."""
    if not isinstance(enctypes, (list, tuple)) or not enctypes:
        return None
    text = " ".join(str(e) for e in enctypes).upper()
    if "RC4" in text:
        return True
    return False if "AES" in text else None


def roastable_accounts(domain_data: Dict) -> List[Dict]:
    """Enabled user accounts whose password can be attacked offline. Managed
    accounts (gMSA) are left out: their 240-byte random password is not
    crackable. krbtgt is left out too: it always has an SPN and a random key."""
    spn_users = {norm(s.get("user", "") if isinstance(s, dict) else str(s))
                 for s in domain_data.get("spns") or []}
    asrep = {norm(u) for u in domain_data.get("asrep_users") or [] if isinstance(u, str)}
    out = []
    for u in domain_data.get("users") or []:
        if not isinstance(u, dict) or u.get("enabled") is False:
            continue
        name = u.get("name") or ""
        n = norm(name)
        if not n or n == "KRBTGT" or u.get("gmsa") or n.endswith("$"):
            continue
        how = [k for k, hit in (("asrep", u.get("dontreqpreauth") or n in asrep),
                                ("kerberoast", u.get("hasspn") or n in spn_users)) if hit]
        if how:
            out.append({"name": name, "how": how, "user": u})
    return out


def if_cracked(domain_data: Dict, graph, exposure: Optional[Dict] = None,
               targets: Optional[List[str]] = None, when: Optional[str] = None) -> Dict:
    """See the module docstring. ``exposure`` is ``graph.exposure()``'s result,
    used for the user counts and for the plan the residual risk is measured
    against."""
    now = as_of(when)
    exposure = exposure or {}
    goals = graph.goal_nodes(targets)
    reach = graph._can_reach(goals)
    # What is left once every change in the exposure plan is made.
    plan_ids = {c.get("id") for c in ((exposure.get("plan") or {}).get("changes") or [])}
    planned = {graph.edge_key(e) for es in graph.adj.values() for e in es
               if graph.rel_id(e) in plan_ids} if plan_ids else set()
    reach_after = graph._can_reach(goals, banned_edges=planned) if planned else reach

    accounts = []
    for acc in roastable_accounts(domain_data):
        n, u = norm(acc["name"]), acc["user"]
        tier0 = n in goals or (not targets and graph.idx.is_tier0_target(acc["name"]))
        path = [] if tier0 or n not in reach else graph._bfs({n}, goals, set())
        reaches = tier0 or n in reach
        set_at = _epoch(u.get("pwdlastset"))
        days = max(0, (now - datetime.fromtimestamp(set_at, tz=timezone.utc)).days) if set_at else None
        rc4 = _rc4(u.get("supportedencryptiontypes"))
        facts = [_age_text(days)]
        if u.get("pwdneverexpires"):
            facts.append("never expires")
        if rc4 is not None:
            facts.append("RC4 allowed" if rc4 else "AES only")
        accounts.append({
            "account": acc["name"], "how": acc["how"], "tier0": tier0, "reaches_target": reaches,
            "hops": len(path) if reaches else None,
            "route": [graph.describe([e])["steps"][0] for e in path],
            "after_plan": tier0 or n in reach_after,
            "password_set": datetime.fromtimestamp(set_at, tz=timezone.utc).strftime("%Y-%m-%d") if set_at else None,
            "password_age_days": days, "never_expires": bool(u.get("pwdneverexpires")), "rc4": rc4,
            "facts": facts,
            "requested_by": ("anyone who can reach a domain controller" if "asrep" in acc["how"]
                             else "any domain user"),
            "fix": _fix(domain_data, acc, tier0),
        })
    # Most urgent first: still there after the plan, then closest, then oldest password.
    accounts.sort(key=lambda a: (not a["reaches_target"], not a["after_plan"], a["hops"] or 0,
                                 -(a["password_age_days"] or 0), a["account"]))
    hot = [a for a in accounts if a["reaches_target"]]
    left = [a for a in hot if a["after_plan"]]
    total = exposure.get("users_total", 0)
    return {
        "roastable": len(accounts), "reaching": len(hot), "after_plan": len(left),
        "accounts": accounts, "users_total": total,
        "users_exposed": exposure.get("users_exposed", 0),
        "users_exposed_if_cracked": total if hot else exposure.get("users_exposed", 0),
        "targets": exposure.get("targets") or (["Tier-0"] if not targets else sorted(targets)),
        "as_of": now.strftime("%Y-%m-%d"),
    }


def summary(c: Dict) -> str:
    """One sentence for every output, so they all say the same thing."""
    goal = ", ".join(c.get("targets") or ["Tier-0"])
    if not c.get("roastable"):
        return "No roastable accounts in the data."
    if not c["reaching"]:
        return (f"{c['roastable']} roastable account{'s' if c['roastable'] != 1 else ''}, none with a "
                f"route of its own to {goal}.")
    n = c["reaching"]
    s = (f"{n} roastable account{'s' if n != 1 else ''} lead{'s' if n == 1 else ''} to {goal}. Any "
         f"domain user can request the ticket, so one cracked password exposes all "
         f"{c['users_total']:,} users.")
    if c["after_plan"]:
        k = c["after_plan"]
        who = ("It stays" if n == 1 else "All of them stay" if k == n
               else f"{k} of them stay{'s' if k == 1 else ''}")
        s += f" {who} one password away even after the exposure plan is applied."
    return s
