"""LUXOR.LAB: an invented domain, written as two SharpHound CE exports three
months apart, so the dashboard can be tried without a collection.

Every name, SID and password-like text here is made up. The weak spots are
planted: a certificate template open to everyone (fixed by the second export),
a help desk that can reset a backup account with DCSync, admins signed in to
workstations, control of an OU, an editable domain controller policy, a hidden
primary-group admin and service accounts with old passwords. The second export
also has a new permission, so the comparison shows something getting worse.
"""
from __future__ import annotations

import io
import json
import random
import zipfile
from datetime import datetime, timezone
from typing import Dict

DOMAIN = "LUXOR.LAB"
DSID = "S-1-5-21-3141592653-2718281828-1618033988"
FIRST = ("AMIRA ADAM BASMA DALIA EMAD FARAH GAMAL HANA IMAN JANA KARIM LAILA MONA NADIA NOUR OMNIA RAMI SALMA "
         "TAREK WALEED YARA ZEYAD").split()
LAST = ("ABBAS ASHOUR AZIZ BADAWI DARWISH ELSAYED FATHY GHALI HABIB HAMED IBRAHIM KAMEL LABIB MANSOUR NAGUIB "
        "OSMAN QASIM RIZK SABER SHARAF TAWFIK WAHBA YASSIN ZAHRAN").split()
DATES = ("2026-09-01", "2026-12-01")


def _t(day: str) -> int:
    return int(datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp())


def build(day: str, open_template: bool) -> Dict[str, dict]:
    """File name -> SharpHound document. The same input gives the same bytes."""
    rng, now = random.Random(1922), _t(day)
    rids = iter(range(1100, 99999))

    def sid(rid=None):
        return f"{DSID}-{rid if rid is not None else next(rids)}"

    def ace(p, right, inherited=False):
        return {"PrincipalSID": p, "PrincipalType": "Base", "RightName": right, "IsInherited": inherited}

    das, dusers = sid(512), sid(513)
    everywhere = [ace(das, "GenericAll"), ace(f"{DOMAIN}-S-1-5-32-544", "WriteDacl")]
    users, groups, computers, ous, gpos = {}, {}, {}, {}, {}

    def user(name, rid=None, dn="OU=STAFF", **p):
        props = dict(name=f"{name}@{DOMAIN}", domain=DOMAIN, enabled=True, admincount=False, hasspn=False,
                     dontreqpreauth=False, pwdneverexpires=False, passwordnotreqd=False, unconstraineddelegation=False,
                     samaccountname=name.lower(), displayname=name.replace(".", " ").title(), description=None,
                     pwdlastset=now - rng.randrange(5, 170) * 86400, whencreated=_t("2021-02-01") + rng.randrange(1400) * 86400,
                     lastlogontimestamp=now - rng.randrange(0, 20) * 86400, serviceprincipalnames=[],
                     distinguishedname=f"CN={name},{dn},DC=LUXOR,DC=LAB")
        props.update(p)
        users[name] = {"ObjectIdentifier": sid(rid), "PrimaryGroupSID": dusers, "Properties": props,
                       "Aces": list(everywhere), "AllowedToDelegate": [], "HasSIDHistory": [], "IsDeleted": False}
        return users[name]["ObjectIdentifier"]

    def group(name, members=(), rid=None, admin=False, **p):
        groups[name] = {"ObjectIdentifier": sid(rid), "Aces": list(everywhere),
                        "Properties": dict(name=f"{name}@{DOMAIN}", domain=DOMAIN, admincount=admin, **p),
                        "Members": [{"ObjectIdentifier": m, "ObjectType": "Base"} for m in members]}
        return groups[name]["ObjectIdentifier"]

    def computer(name, os_="Windows 11 Enterprise", rid=None, pgid=515, laps=True, **p):
        computers[name] = {"ObjectIdentifier": sid(rid), "PrimaryGroupSID": sid(pgid), "Aces": list(everywhere),
                           "Properties": dict(dict(name=f"{name}.{DOMAIN}", domain=DOMAIN, enabled=True, operatingsystem=os_,
                                                   haslaps=laps, unconstraineddelegation=False,
                                                   lastlogontimestamp=now - rng.randrange(0, 12) * 86400,
                                                   pwdlastset=now - rng.randrange(1, 30) * 86400), **p),
                           "Sessions": {"Results": [], "Collected": True, "FailureReason": None}, "AllowedToAct": [],
                           "AllowedToDelegate": [], "LocalGroups": [], "HasSIDHistory": [], "IsDeleted": False}
        return computers[name]["ObjectIdentifier"]

    def local(host, rid, members):
        computers[host]["LocalGroups"].append({
            "ObjectIdentifier": f"{computers[host]['ObjectIdentifier']}-{rid}", "Name": f"LOCAL-{rid}@{host}",
            "Collected": True, "Results": [{"ObjectIdentifier": m, "ObjectType": "Base"} for m in members]})

    def session(host, name):
        computers[host]["Sessions"]["Results"].append(
            {"UserSID": users[name]["ObjectIdentifier"], "ComputerSID": computers[host]["ObjectIdentifier"]})

    # Tier-0
    admin = user("ADMINISTRATOR", rid=500, admincount=True, description="Built-in account for administering the domain")
    user("KRBTGT", rid=502, enabled=False, admincount=True, hasspn=True)
    nour = user("ADM-NOUR", admincount=True)
    karim = user("ADM-KARIM", admincount=True)
    sccm = user("SVC-SCCM", admincount=True, hasspn=True, pwdneverexpires=True, pwdlastset=_t("2017-05-08"),
                supportedencryptiontypes=["RC4-HMAC-MD5"], serviceprincipalnames=["MSSQLSvc/sccm01.luxor.lab:1433"],
                description="Configuration Manager service account", dn="OU=SERVICE ACCOUNTS")
    old = user("ADM-OLD", enabled=False, admincount=True, lastlogontimestamp=_t("2023-01-09"), pwdlastset=_t("2022-06-01"))
    group("DOMAIN ADMINS", [admin, nour, karim, sccm, old], rid=512, admin=True)
    group("ENTERPRISE ADMINS", [admin], rid=519, admin=True)
    group("DOMAIN USERS", rid=513)
    group("DOMAIN COMPUTERS", rid=515)
    group("DOMAIN CONTROLLERS", rid=516, admin=True)

    # Staff
    staff, names = [], [f"{a}.{b}" for a in FIRST for b in LAST]
    rng.shuffle(names)
    for n in names[:480]:
        staff.append(user(n))
    for n in rng.sample(names[:480], 25):
        users[n]["Properties"].update(enabled=False)
    for n in rng.sample(names[:480], 30):
        users[n]["Properties"].update(lastlogontimestamp=now - rng.randrange(120, 700) * 86400)
    for n in rng.sample(names[:480], 40):
        users[n]["Properties"].update(pwdlastset=now - rng.randrange(800, 2200) * 86400, pwdneverexpires=rng.random() < .5)
    hidden = users[names[7]]
    hidden["PrimaryGroupSID"] = das                       # an admin no member list shows
    users[names[30]]["Properties"]["description"] = "Temp contractor. Password: ChangeMe-Example1"
    users[names[61]]["Properties"].update(dontreqpreauth=True)
    users[names[90]]["Properties"].update(passwordnotreqd=True)

    # Services
    backup = user("SVC-BACKUP", dn="OU=SERVICE ACCOUNTS", description="Backup service", pwdlastset=_t("2024-01-15"))
    reports = user("SVC-REPORTS", hasspn=True, pwdlastset=_t("2020-11-02"), pwdneverexpires=True, dn="OU=SERVICE ACCOUNTS",
                   serviceprincipalnames=["HTTP/reports.luxor.lab"], description="Reporting portal")
    user("SVC-WEB", hasspn=True, pwdlastset=_t("2026-06-20"), dn="OU=SERVICE ACCOUNTS",
         supportedencryptiontypes=["AES256-CTS-HMAC-SHA1-96"], serviceprincipalnames=["HTTP/intranet.luxor.lab"])

    # Teams
    helpdesk = group("HELPDESK", staff[40:54], description="First-line support")
    desktop = group("DESKTOP TEAM", staff[54:80])
    support = group("IT-SUPPORT", [desktop] + staff[80:98], description="Workstation support")
    serverops = group("SERVER-OPS", staff[100:109])
    editors = group("GPO-EDITORS", staff[110:113] + [reports])
    lapsread = group("LAPS READERS", staff[113:116])
    for i, team in enumerate(("FINANCE", "HR", "SALES", "ENGINEERING", "LEGAL", "MARKETING")):
        group(team, staff[120 + 55 * i:175 + 55 * i])
    users["SVC-BACKUP"]["Aces"].append(ace(helpdesk, "ForceChangePassword"))
    if not open_template:                                 # a new problem, for the comparison
        users["SVC-WEB"]["Aces"].append(ace(groups["HR"]["ObjectIdentifier"], "GenericWrite"))

    # Computers
    for i, n in enumerate(("DC01", "DC02")):
        computer(n, "Windows Server 2022 Standard", pgid=516, unconstraineddelegation=True, admincount=True)
    for n, os_ in (("SQL01", "Windows Server 2019 Standard"), ("APP01", "Windows Server 2022 Standard"),
                   ("APP02", "Windows Server 2022 Standard"), ("FILE01", "Windows Server 2012 R2 Standard"),
                   ("PRINT01", "Windows Server 2016 Standard"), ("JUMP01", "Windows Server 2022 Standard"),
                   ("CA01", "Windows Server 2022 Standard")):
        computer(n, os_, laps=n not in ("FILE01", "PRINT01"))
        local(n, 544, [das])
    computers["PRINT01"]["Properties"]["unconstraineddelegation"] = True
    local("PRINT01", 544, [serverops])
    local("JUMP01", 555, [dusers])
    local("APP02", 580, [serverops])
    computers["FILE01"]["Aces"].append(ace(lapsread, "ReadLAPSPassword"))
    for i in range(1, 161):
        w = f"WS-{i:04d}"
        computer(w, "Windows 10 Enterprise" if i % 9 else "Windows 7 Professional", laps=i % 5 != 0)
        local(w, 544, [das, support])
        session(w, names[(i * 3) % 480])
    session("WS-0042", "ADM-NOUR")
    session("APP01", "ADM-KARIM")
    session("SQL01", "SVC-REPORTS")

    # OUs and policies. The HELPDESK OU shares its name with the group on purpose.
    def gpo(name, guid):
        gpos[name] = {"ObjectIdentifier": guid, "Aces": list(everywhere),
                      "Properties": dict(name=f"{name}@{DOMAIN}", domain=DOMAIN, gpcpath=f"\\\\luxor.lab\\sysvol\\{guid}")}
        return guid

    baseline = gpo("DC SECURITY BASELINE", "A1000000-0000-4000-8000-000000000001")
    desk = gpo("WORKSTATION SETTINGS", "A1000000-0000-4000-8000-000000000002")
    gpos["DC SECURITY BASELINE"]["Aces"].append(ace(editors, "GenericWrite"))

    def ou(name, guid, children, links=()):
        ous[name] = {"ObjectIdentifier": guid, "Aces": list(everywhere),
                     "Properties": dict(name=f"{name}@{DOMAIN}", domain=DOMAIN, blocksinheritance=False),
                     "Links": [{"GUID": g, "IsEnforced": False} for g in links],
                     "ChildObjects": [{"ObjectIdentifier": c["ObjectIdentifier"], "ObjectType": k} for c, k in children]}
        return guid

    pcs = [(c, "Computer") for n, c in computers.items() if n.startswith("WS-")]
    ids = [ou("DOMAIN CONTROLLERS", "B1000000-0000-4000-8000-000000000001", [(computers[n], "Computer") for n in ("DC01", "DC02")], [baseline]),
           ou("WORKSTATIONS", "B1000000-0000-4000-8000-000000000002", pcs, [desk]),
           ou("APPLICATIONS", "B1000000-0000-4000-8000-000000000003", [(computers[n], "Computer") for n in ("APP01", "APP02")]),
           ou("HELPDESK", "B1000000-0000-4000-8000-000000000004", [(users[n], "User") for n in names[40:54]])]
    ous["APPLICATIONS"]["Aces"].append(ace(serverops, "GenericAll"))

    # Certificate services
    tpl, web, ca = ("C1000000-0000-4000-8000-00000000000%d" % i for i in (1, 2, 3))
    authed = f"{DOMAIN}-S-1-5-11"

    def template(guid, name, supplies, enroll):
        return {"ObjectIdentifier": guid, "Aces": everywhere + [ace(enroll, "Enroll")],
                "Properties": dict(name=f"{name}@{DOMAIN}", domain=DOMAIN, schemaversion=2, enrolleesuppliessubject=supplies,
                                   authenticationenabled=True, requiresmanagerapproval=False, authorizedsignatures=0)}
    templates = [template(tpl, "LUXORVPN", True, dusers if open_template else das), template(web, "WORKSTATIONAUTH", False, sid(515))]
    cas = [{"ObjectIdentifier": ca, "Aces": list(everywhere), "HostingComputer": computers["CA01"]["ObjectIdentifier"],
            "Properties": dict(name=f"LUXOR-CA@{DOMAIN}", caname="LUXOR-CA", domain=DOMAIN, dnshostname="ca01.luxor.lab"),
            "EnabledCertTemplates": [{"ObjectIdentifier": g, "ObjectType": "CertTemplate"} for g in (tpl, web)],
            "CARegistryData": {"CASecurity": {"Collected": True, "Data": [ace(authed, "Enroll"), ace(das, "ManageCA")]}}}]

    domain = {"ObjectIdentifier": DSID, "Properties": dict(name=DOMAIN, domain=DOMAIN, functionallevel="2016"),
              "Aces": [ace(das, "GenericAll"), ace(backup, "GetChanges"), ace(backup, "GetChangesAll"),
                       ace(f"{DOMAIN}-S-1-5-9", "GetChanges"), ace(sid(516), "GetChangesAll")],
              "Links": [], "ChildObjects": [{"ObjectIdentifier": g, "ObjectType": "OU"} for g in ids],
              "Trusts": [{"TargetDomainName": "THEBES.LAB", "TrustDirection": "Bidirectional", "TrustType": "Forest",
                          "IsTransitive": True}]}
    if not open_template:                                 # some progress between the exports
        for n in names[80:98:3]:
            groups["IT-SUPPORT"]["Members"] = [m for m in groups["IT-SUPPORT"]["Members"]
                                               if m["ObjectIdentifier"] != users[n]["ObjectIdentifier"]]
    out = {}
    for kind, items in (("users", list(users.values())), ("groups", list(groups.values())), ("computers", list(computers.values())),
                        ("ous", list(ous.values())), ("gpos", list(gpos.values())), ("domains", [domain]),
                        ("certtemplates", templates), ("enterprisecas", cas)):
        out[f"{day.replace('-', '')}090000_{kind}.json"] = {"data": items, "meta": {"type": kind, "count": len(items), "version": 6}}
    return out


def sample_zip(day: str, open_template: bool) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, doc in build(day, open_template).items():
            z.writestr(zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0)), json.dumps(doc), zipfile.ZIP_DEFLATED)
    return buf.getvalue()


def load_sample(store) -> str:
    """Add both exports to the dashboard and return the newer one."""
    cid = ""
    for i, day in enumerate(DATES):
        body = sample_zip(day, open_template=(i == 0))
        cid = store.create(f"Sample domain, {'September' if i == 0 else 'December'}")
        store.add_file(cid, f"{day.replace('-', '')}090000_BloodHound.zip", io.BytesIO(body), len(body))
        store.workspace(cid)
    return cid
