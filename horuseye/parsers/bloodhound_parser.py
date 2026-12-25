"""
BloodHound Parser - HorusEye v2
Parses SharpHound / bloodhound-python JSON output (legacy schema and
BloodHound CE "kind"-based schema). Accepts either a directory containing
the *_users.json / *_groups.json / *_computers.json / *_domains.json /
*_gpos.json files, or a .zip file straight out of SharpHound.

Author: Omar Tamer 🇪🇬
"""
import io
import json
import os
import zipfile
from typing import Dict, List

from horuseye.core.principals import PrincipalIndex


_WELL_KNOWN = {
    "S-1-1-0": "EVERYONE", "S-1-5-7": "ANONYMOUS LOGON", "S-1-5-9": "ENTERPRISE DOMAIN CONTROLLERS",
    "S-1-5-11": "AUTHENTICATED USERS", "S-1-5-32-544": "ADMINISTRATORS", "S-1-5-32-545": "USERS",
    "S-1-5-32-548": "ACCOUNT OPERATORS", "S-1-5-32-549": "SERVER OPERATORS",
    "S-1-5-32-550": "PRINT OPERATORS", "S-1-5-32-551": "BACKUP OPERATORS",
}


class _Names(dict):
    """SID -> name. Built-in principals the export doesn't list (SharpHound
    writes them as ``CORP.LOCAL-S-1-5-32-544``) still get their name."""
    def get(self, sid, default=None):
        if sid in self:
            return self[sid]
        dom, sep, rest = str(sid or "").partition("-S-1-")
        name = _WELL_KNOWN.get("S-1-" + rest) if sep else _WELL_KNOWN.get(str(sid or ""))
        return (f"{name}@{dom}" if sep and dom else name) if name else default


class BloodHoundParser:
    """
    Parses BloodHound collection output.

    Usage:
        SharpHound.exe -c All --zipfilename bh.zip
        bloodhound-python -d corp.local -u user -p pass -ns 10.10.10.5 -c All

    Accepts:
        --bloodhound ./bloodhound_output/     (directory of .json files)
        --bloodhound ./bloodhound_output.zip  (raw SharpHound zip)
    """

    # BloodHound CE renamed several properties; check both spellings.
    _PROP_ALIASES = {
        "hasspn":        ["hasspn", "hasSPN"],
        "spns":          ["serviceprincipalnames", "spns"],
        "dontreqpreauth": ["dontreqpreauth", "dontRequirePreAuth"],
        "unconstrained": ["unconstraineddelegation", "unconstrainedDelegation"],
        "admincount":    ["admincount", "adminCount"],
        "enabled":       ["enabled"],
        "name":          ["name"],
        "domain":        ["domain"],
        "operatingsystem": ["operatingsystem", "operatingSystem"],
        "distinguishedname": ["distinguishedname", "distinguishedName"],
        "trustedtoauth": ["trustedtoauth", "trustedToAuth"],
        "pwdneverexpires": ["pwdneverexpires", "passwordNeverExpires"],
        "blocksinheritance": ["blocksinheritance", "blocksInheritance"],
        "pwdlastset":    ["pwdlastset", "pwdLastSet"],
        "enctypes":      ["supportedencryptiontypes", "supportedEncryptionTypes"],
    }

    # Built-in local groups that allow signing in, by RID. Access, not admin.
    _REMOTE_GROUPS = {"-555": "CanRDP", "-580": "CanPSRemote", "-562": "ExecuteDCOM"}
    _KINDS = ("users", "groups", "computers", "domains", "gpos", "ous", "containers",
              "certtemplates", "enterprisecas", "rootcas", "aiacas", "ntauthstores",
              "issuancepolicies")
    _SUFFIX = {"ous": "OU", "containers": "container", "gpos": "GPO", "certtemplates": "template",
               "enterprisecas": "CA", "rootcas": "root CA", "aiacas": "AIA CA",
               "ntauthstores": "NTAuth store", "issuancepolicies": "issuance policy"}

    def __init__(self, path: str, keep_objects: bool = False):
        """``keep_objects`` also returns every object with all its properties
        (``objects``), for the dashboard's detail pages."""
        self.path = path
        self.keep_objects = keep_objects

    # ── Entry point ───────────────────────────────────────────────────────────
    def parse(self) -> Dict:
        result = {
            "users":       [],
            "groups":      [],
            "computers":   [],
            "acls":        [],
            "sessions":    [],
            "gpos":        [],
            "trusts":      [],
            "spns":        [],   # kerberoastable users
            "asrep_users": [],   # AS-REP roastable users
            "local_admins":       [],   # {principal, computer} — AdminTo edges
            "delegation_targets": [],   # {principal, target} — AllowedToDelegate
            "rbcd":               [],   # {principal, computer} — AllowedToAct (RBCD)
            "sid_history":        [],   # {principal, target} — HasSIDHistory
            "containers":         [],   # domains / OUs / containers: GPO links + children
            "domain_sids":        {},   # domain name -> SID
            "remote_access":      [],   # {principal, computer, type}: RDP, WinRM, DCOM
            "adcs":               {},   # ESC1 / ESC4 / ESC7 found in SharpHound's own CA data
        }
        if self.keep_objects:
            result["objects"] = {}

        raw_objects: List[tuple] = []
        for fname, payload in self._iter_json_files():
            objs, kind_hint = self._extract_objects(payload)
            base = os.path.basename(fname) if fname else ""
            for obj in objs:
                raw_objects.append((obj, self._kind(fname, payload, obj, kind_hint), base))

        if not raw_objects:
            return result

        # ── Pass 1: build SID/ObjectIdentifier -> display-name map ─────────
        # An OU, GPO or template may share its name with a group. They are
        # different objects, so the non-principal gets a suffix: "IT (OU)@CORP".
        taken = {str(self._prop(o, "name") or "").upper().split("@")[0]
                 for o, k, _f in raw_objects if k in ("users", "groups", "computers")}
        renamed, used = {}, {}
        for obj, kind, _fname in raw_objects:
            if kind not in self._SUFFIX:
                continue
            raw = str(self._prop(obj, "name") or "")
            base, at, dom = raw.partition("@")
            if raw and (base.upper() in taken or used.get(base.upper(), kind) != kind):
                renamed[id(obj)] = f"{base} ({self._SUFFIX[kind]}){at}{dom}"
            elif raw:
                used[base.upper()] = kind

        sid_to_name = _Names()
        for obj, kind, _fname in raw_objects:
            oid = self._objectid(obj)
            name = renamed.get(id(obj)) or self._prop(obj, "name") or oid
            if oid:
                sid_to_name[oid] = name
                # GPO links and child objects cite GUIDs in either case.
                sid_to_name.setdefault(str(oid).upper(), name)

        # ── Pass 2: build result sets ────────────────────────────────────
        seen_names = set()
        for obj, kind, source_file in raw_objects:
            props = obj.get("Properties", obj.get("properties", {})) or {}
            name = renamed.get(id(obj)) or self._prop(obj, "name") or self._objectid(obj)
            if self.keep_objects and name:
                result["objects"].setdefault(name, {
                    "kind": kind, "sid": self._objectid(obj), "props": props})

            if kind == "users":
                entry = {
                    "name":            name,
                    "domain":          self._prop(obj, "domain") or props.get("domain", ""),
                    "enabled":         self._bool(self._prop(obj, "enabled"), default=True),
                    "admincount":      self._bool(self._prop(obj, "admincount")),
                    "hasspn":          self._bool(self._prop(obj, "hasspn")),
                    "dontreqpreauth":  self._bool(self._prop(obj, "dontreqpreauth")),
                    "unconstrained_delegation": self._bool(self._prop(obj, "unconstrained")),
                    "pwdneverexpires": self._bool(self._prop(obj, "pwdneverexpires")),
                    "sid":             self._objectid(obj),
                    "pwdlastset":      self._prop(obj, "pwdlastset"),
                    "supportedencryptiontypes": self._prop(obj, "enctypes"),
                    "gmsa":            self._bool(self._prop(obj, "gmsa")) or self._bool(self._prop(obj, "msa")),
                    "source":          "bloodhound",
                }
                if entry["name"] not in seen_names:
                    seen_names.add(entry["name"])
                    result["users"].append(entry)

                spn_list = self._prop(obj, "spns")
                if entry["hasspn"] or spn_list:
                    result["spns"].append({
                        "user": name,
                        "spns": spn_list if isinstance(spn_list, list) else [],
                    })

                if entry["dontreqpreauth"]:
                    result["asrep_users"].append(name)

            elif kind == "groups":
                result["groups"].append({
                    "name":       name,
                    "domain":     self._prop(obj, "domain") or props.get("domain", ""),
                    "admincount": self._bool(self._prop(obj, "admincount")),
                    "members":    self._member_names(obj, sid_to_name),
                    "sid":        self._objectid(obj),
                })

            elif kind == "computers":
                result["computers"].append({
                    "name":            name,
                    "operatingsystem": self._prop(obj, "operatingsystem") or "",
                    "enabled":         self._bool(self._prop(obj, "enabled"), default=True),
                    "unconstrained_delegation": self._bool(self._prop(obj, "unconstrained")),
                    "trustedtoauth":   self._bool(self._prop(obj, "trustedtoauth")),
                    "sid":             self._objectid(obj),
                })

                # ── Sessions attached to this computer ───────────────────
                # SharpHound reports three session sources; merge and dedupe.
                seen_sessions = set()
                for skey in ("Sessions", "PrivilegedSessions", "RegistrySessions"):
                    block = obj.get(skey) or {}
                    for s in (block.get("Results") or []) if isinstance(block, dict) else []:
                        user_sid = s.get("UserSID") or s.get("UserId")
                        uname = sid_to_name.get(user_sid, user_sid)
                        if not uname or uname in seen_sessions:
                            continue
                        seen_sessions.add(uname)
                        result["sessions"].append({
                            "UserName":     uname,
                            "ComputerName": name,
                            "source":       "bloodhound",
                        })

                # ── Local administrators (AdminTo edges) ────────────────
                for principal in self._local_admin_names(obj, sid_to_name):
                    result["local_admins"].append({"principal": principal, "computer": name})
                for principal, how in self._remote_access(obj, sid_to_name):
                    result["remote_access"].append({"principal": principal, "computer": name, "type": how})

            # ── Constrained delegation targets (users and computers) ─────
            if kind in ("users", "computers"):
                for tgt in obj.get("AllowedToDelegate") or []:
                    tid = tgt.get("ObjectIdentifier") if isinstance(tgt, dict) else tgt
                    if tid:
                        result["delegation_targets"].append({
                            "principal": name,
                            "target":    sid_to_name.get(tid, tid),
                        })
                # SID history: the account also carries another principal's SID.
                for ref in obj.get("HasSIDHistory") or []:
                    tid = ref.get("ObjectIdentifier") if isinstance(ref, dict) else ref
                    if tid:
                        result["sid_history"].append({
                            "principal": name,
                            "target":    sid_to_name.get(tid, tid),
                        })

            elif kind == "domains":
                result["domain_sids"][str(name).upper()] = self._objectid(obj)
                for trust in obj.get("Trusts", []) or []:
                    result["trusts"].append({
                        "target_domain": trust.get("TargetDomainName", ""),
                        "direction":     trust.get("TrustDirection", ""),
                        "type":          trust.get("TrustType", ""),
                        "transitive":    trust.get("IsTransitive", False),
                    })

            elif kind == "gpos":
                result["gpos"].append({
                    "name":   name,
                    "domain": self._prop(obj, "domain") or props.get("domain", ""),
                })

            # ── Resource-based constrained delegation already configured ──
            if kind == "computers":
                for ref in obj.get("AllowedToAct") or []:
                    pid = ref.get("ObjectIdentifier") if isinstance(ref, dict) else ref
                    if pid:
                        result["rbcd"].append({
                            "principal": sid_to_name.get(pid, pid),
                            "computer":  name,
                        })

            # ── Containment + GPO links (domains, OUs, containers) ───────
            if kind in ("domains", "ous", "containers"):
                links = []
                for link in obj.get("Links") or []:
                    if not isinstance(link, dict):
                        continue
                    gid = str(link.get("GUID") or link.get("Guid") or "")
                    if gid:
                        links.append({
                            "gpo":      sid_to_name.get(gid, sid_to_name.get(gid.upper(), gid)),
                            "enforced": bool(link.get("IsEnforced")),
                        })
                children = []
                for child in obj.get("ChildObjects") or []:
                    cid = child.get("ObjectIdentifier") if isinstance(child, dict) else child
                    if cid:
                        children.append({
                            "name": sid_to_name.get(cid, sid_to_name.get(str(cid).upper(), cid)),
                            "type": (child.get("ObjectType") if isinstance(child, dict) else "") or "",
                        })
                if links or children:
                    result["containers"].append({
                        "name":     name,
                        "kind":     {"domains": "domain", "ous": "ou"}.get(kind, "container"),
                        "blocks_inheritance": self._bool(self._prop(obj, "blocksinheritance")),
                        "links":    links,
                        "children": children,
                    })

            # ── ACLs / ACEs (present on almost every object type) ─────────
            for ace in obj.get("Aces", []) or []:
                principal_sid = ace.get("PrincipalSID", "")
                result["acls"].append({
                    "principal": sid_to_name.get(principal_sid, principal_sid),
                    "target":    name,
                    "right":     ace.get("RightName", ""),
                    "inherited": ace.get("IsInherited", False),
                    "source_file": source_file,
                })

        self._primary_groups(raw_objects, sid_to_name, result)
        result["adcs"] = self._adcs(raw_objects, sid_to_name, PrincipalIndex(result))
        # Objects whose permissions don't inherit are out of reach from their OU.
        result["acl_protected"] = [
            sid_to_name.get(self._objectid(o)) for o, _k, _f in raw_objects
            if self._bool(self._prop(o, "isaclprotected")) and self._objectid(o)]
        return result

    # ── Primary groups ──────────────────────────────────────────────────────
    def _primary_groups(self, raw_objects, sid_to_name: Dict, result: Dict) -> None:
        """An account's primary group isn't in the group's member list, so an
        admin hidden that way is easy to miss. Domain Users and Domain Computers
        are skipped: every account already holds what they grant."""
        by_name = {g["name"]: g for g in result["groups"]}
        for obj, kind, _f in raw_objects:
            gid = str(obj.get("PrimaryGroupSID") or "")
            if kind not in ("users", "computers") or not gid or gid.endswith(("-513", "-515")):
                continue
            group = by_name.get(sid_to_name.get(gid, ""))
            member = sid_to_name.get(self._objectid(obj))
            if group is not None and member and member not in group["members"]:
                group["members"].append(member)

    # ── Certificate services, from SharpHound itself ─────────────────────────
    def _adcs(self, raw_objects, sid_to_name: Dict, idx: PrincipalIndex) -> Dict:
        """ESC1, ESC4 and ESC7 from the templates and CAs in the export, in the
        shape the Certipy parser returns. Only templates a CA publishes count.
        Rights held by Tier-0 are how a CA is meant to be run, so they are not
        reported. Certipy output, when given, is more complete and replaces this."""
        templates, cas = {}, []
        for obj, kind, _f in raw_objects:
            if kind == "certtemplates":
                templates[str(self._objectid(obj)).upper()] = obj
            elif kind == "enterprisecas":
                cas.append(obj)
        if not cas:
            return {}

        def who(aces, rights):
            return sorted({sid_to_name.get(a.get("PrincipalSID", ""), a.get("PrincipalSID", ""))
                           for a in aces or [] if isinstance(a, dict)
                           and str(a.get("RightName", "")).lower() in rights} - {""})

        def outside(names):
            return [n for n in names if idx.classify(n) not in ("tier0", "noise")]

        def broad(name):
            n = str(name).upper()
            return (n.split("@")[0] in ("AUTHENTICATED USERS", "EVERYONE", "DOMAIN USERS")
                    or n.endswith(("S-1-5-11", "S-1-1-0", "-513")))

        control = {"genericall", "genericwrite", "writedacl", "writeowner", "owns"}
        out = {"cas": [], "templates": [], "vulnerabilities": []}
        published, ca_enroll = {}, {}
        for ca in cas:
            ca_name = self._prop(ca, "caname") or str(self._prop(ca, "name") or "").split("@")[0]
            sec = ((ca.get("CARegistryData") or {}).get("CASecurity") or {})
            aces = sec.get("Data") if sec.get("Collected") else ca.get("Aces")
            ca_enroll[ca_name] = who(aces, {"enroll", "allextendedrights", "genericall"})
            managers = who(aces, {"manageca", "managecertificates"})
            out["cas"].append({"name": ca_name, "dns": self._prop(ca, "dnshostname") or "",
                               "web_enrollment": False, "user_specified_san": False,
                               "control_rights": managers})
            if outside(managers):
                out["vulnerabilities"].append({
                    "esc": "ESC7", "template": "", "ca": ca_name, "cas": [ca_name],
                    "description": "Can manage the certificate authority (from SharpHound data).",
                    "severity": "HIGH", "principals": outside(managers), "enrollment_rights": [],
                    "control_rights": managers, "source": "sharphound"})
            for t in ca.get("EnabledCertTemplates") or []:
                tid = str(t.get("ObjectIdentifier") if isinstance(t, dict) else t).upper()
                published.setdefault(tid, []).append(ca_name)

        for tid, tpl in sorted(templates.items()):
            name = str(self._prop(tpl, "name") or tid).split("@")[0]
            on = published.get(tid, [])
            aces = tpl.get("Aces")
            enroll = who(aces, {"enroll", "allextendedrights", "genericall"})
            owners = who(aces, control)
            # Enrolling needs the right on the template and on the CA.
            allowed = [p for p in enroll if any(
                p in ca_enroll[c] or any(broad(x) for x in ca_enroll[c]) for c in on)]
            schema = self._prop(tpl, "schemaversion") or 0
            signatures = self._prop(tpl, "authorizedsignatures") or 0
            esc1 = (on and self._bool(self._prop(tpl, "enrolleesuppliessubject"))
                    and self._bool(self._prop(tpl, "authenticationenabled"))
                    and not self._bool(self._prop(tpl, "requiresmanagerapproval"))
                    and (schema == 1 or not signatures))
            out["templates"].append({
                "name": name, "enabled": bool(on),
                "client_authentication": self._bool(self._prop(tpl, "authenticationenabled")),
                "enrollee_supplies_subject": self._bool(self._prop(tpl, "enrolleesuppliessubject")),
                "enrollment_rights": enroll, "control_rights": owners, "cas": on,
                "vulnerable": bool(esc1 and outside(allowed))})
            for esc, hit, names, what in (
                    ("ESC1", esc1, allowed, "Can enroll and choose the subject (from SharpHound data)."),
                    ("ESC4", on, owners, "Can rewrite the template (from SharpHound data).")):
                names = outside(names)
                if hit and names:
                    out["vulnerabilities"].append({
                        "esc": esc, "template": name, "ca": on[0], "cas": on, "enabled": True,
                        "description": what, "severity": "CRITICAL", "principals": names,
                        "enrollment_rights": enroll, "control_rights": owners,
                        "source": "sharphound"})
        return out

    # ── File / archive handling ─────────────────────────────────────────────
    def _iter_json_files(self):
        """Yield (filename, parsed_json_dict) for every relevant file."""
        for path in getattr(self.path, "paths", None) or [self.path]:
            yield from self._read(path)

    def _read(self, path):
        if os.path.isdir(path):
            for fname in sorted(os.listdir(path)):
                if not fname.lower().endswith(".json"):
                    continue
                fpath = os.path.join(path, fname)
                try:
                    with open(fpath, "r", encoding="utf-8-sig", errors="ignore") as f:
                        yield fname, json.load(f)
                except (json.JSONDecodeError, OSError):
                    continue

        elif os.path.isfile(path) and path.lower().endswith(".zip"):
            try:
                with zipfile.ZipFile(path) as z:
                    for name in z.namelist():
                        if not name.lower().endswith(".json"):
                            continue
                        try:
                            with z.open(name) as f:
                                yield name, json.loads(f.read().decode("utf-8-sig", "ignore"))
                        except json.JSONDecodeError:
                            continue
            except zipfile.BadZipFile:
                return

        elif os.path.isfile(path) and path.lower().endswith(".json"):
            # Single combined JSON file (some collectors dump one big file)
            try:
                with open(path, "r", encoding="utf-8-sig", errors="ignore") as f:
                    yield os.path.basename(path), json.load(f)
            except (json.JSONDecodeError, OSError):
                return

    # ── Object extraction ───────────────────────────────────────────────────
    def _extract_objects(self, payload):
        """Return (list_of_objects, meta_type_hint) from a parsed JSON payload."""
        if isinstance(payload, dict) and "data" in payload:
            meta = payload.get("meta", {}) or {}
            return payload.get("data") or [], meta.get("type", "")
        if isinstance(payload, list):
            return payload, ""
        return [], ""

    def _kind(self, fname: str, payload, obj: Dict, kind_hint: str) -> str:
        hint = (kind_hint or "").lower()
        if hint in self._KINDS:
            return hint
        for k in self._KINDS:
            if k in hint:
                return k
        fname_l = os.path.basename(fname).lower()
        for k in self._KINDS:
            if k in fname_l:
                return k
        # Fall back to the object's own "kind"/"ObjectType" field (BloodHound CE)
        ot = (obj.get("kind") or obj.get("ObjectType") or obj.get("kinds", [""])[0]
              if isinstance(obj.get("kinds"), list) else obj.get("kind") or obj.get("ObjectType"))
        if ot:
            ot = str(ot).lower()
            if ot.startswith("user"):
                return "users"
            if ot.startswith("group"):
                return "groups"
            if ot.startswith("computer"):
                return "computers"
            if ot.startswith("domain"):
                return "domains"
            if ot.startswith("gpo"):
                return "gpos"
        return "unknown"

    # ── Property helpers ─────────────────────────────────────────────────────
    def _prop(self, obj: Dict, key: str):
        props = obj.get("Properties", obj.get("properties", {})) or {}
        for alias in self._PROP_ALIASES.get(key, [key]):
            if alias in props:
                return props[alias]
            # case-insensitive fallback
            for pk in props:
                if pk.lower() == alias.lower():
                    return props[pk]
        return None

    def _objectid(self, obj: Dict) -> str:
        return obj.get("ObjectIdentifier") or obj.get("id") or obj.get("objectid", "")

    def _bool(self, value, default: bool = False) -> bool:
        if value is None:
            return default
        return bool(value)

    def _local_admin_names(self, obj: Dict, sid_to_name: Dict) -> List[str]:
        """Members of a computer's local Administrators group.

        Legacy SharpHound: ``LocalAdmins.Results``. SharpHound CE:
        ``LocalGroups`` entry whose SID ends in -544 (the builtin Administrators group).
        """
        results = []
        legacy = obj.get("LocalAdmins")
        if isinstance(legacy, dict):
            results.extend(legacy.get("Results") or [])
        for grp in obj.get("LocalGroups") or []:
            if not isinstance(grp, dict):
                continue
            gid = str(grp.get("ObjectIdentifier", ""))
            gname = str(grp.get("Name", "")).upper()
            if gid.endswith("-544") or gname.startswith("ADMINISTRATORS@"):
                results.extend(grp.get("Results") or [])
        names = []
        for r in results:
            sid = r.get("ObjectIdentifier") if isinstance(r, dict) else r
            if sid:
                names.append(sid_to_name.get(sid, sid))
        return names

    def _remote_access(self, obj: Dict, sid_to_name: Dict):
        """(principal, type) for RDP, WinRM and DCOM: the computer's local
        groups (SharpHound CE) or the older per-type lists."""
        out = []
        for legacy, how in (("RemoteDesktopUsers", "CanRDP"), ("PSRemoteUsers", "CanPSRemote"),
                            ("DcomUsers", "ExecuteDCOM")):
            block = obj.get(legacy)
            if isinstance(block, dict):
                out += [(r, how) for r in block.get("Results") or []]
        for grp in obj.get("LocalGroups") or []:
            if isinstance(grp, dict):
                how = self._REMOTE_GROUPS.get(str(grp.get("ObjectIdentifier", ""))[-4:])
                if how:
                    out += [(r, how) for r in grp.get("Results") or []]
        seen = set()
        for r, how in out:
            sid = r.get("ObjectIdentifier") if isinstance(r, dict) else r
            if sid and (sid, how) not in seen:
                seen.add((sid, how))
                yield sid_to_name.get(sid, sid), how

    def _member_names(self, obj: Dict, sid_to_name: Dict) -> List[str]:
        members = obj.get("Members", []) or []
        names = []
        for m in members:
            sid = m.get("ObjectIdentifier") if isinstance(m, dict) else m
            names.append(sid_to_name.get(sid, sid))
        return names
