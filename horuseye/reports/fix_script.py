"""
HorusEye: a reviewable PowerShell script for the recommended fixes.

``--fix-script FILE.ps1`` writes the exposure plan, then any Quick Win it does
not already cover, as one script a defender can read, test and run. HorusEye
itself never runs it and never connects to the directory.

* The default is a dry run: it reads the directory and says what would change.
* ``-Apply`` asks before each change, saves the previous state to a backup
  file first, makes the change, then reads it back to check.
* ``-Rollback FILE`` restores a backup, newest change first, and refuses to
  overwrite an object that was edited since (unless ``-Force``).

Only changes that are one well-defined directory edit are automated: a group
membership, one permission entry, a delegation flag, a resource-based
delegation entry. The rest (sign-in habits, certificate templates, local admin
on hosts, GPO rights) are printed as manual steps with the reason, not guessed.

Safety of the generated code: names come from the directory and are untrusted.
All data goes into one JSON literal, ASCII only, with every quote escaped as
``\\u0027``, so no name can end the string. The code around it is fixed text.
Objects are found by SID, never by name.
"""
from __future__ import annotations

import json
import re
from typing import Dict, List, Optional

from horuseye.core.principals import norm

_ALL = "00000000-0000-0000-0000-000000000000"
_MEMBER = "bf9679c0-0de6-11d0-a285-00aa003049e2"
_EXT, _WP, _SELF = 0x100, 0x20, 0x8


def _r(need: int, object_type: str = _ALL, strip: Optional[int] = None) -> Dict:
    return {"need": need, "strip": need if strip is None else strip, "objectType": object_type}


# BloodHound right -> the access-mask bits and object type that grant it.
RIGHTS = {
    "genericall": [_r(0xF01FF)],
    "genericwrite": [_r(_WP, strip=_WP | _SELF)],
    "writedacl": [_r(0x40000)],
    "writeowner": [_r(0x80000)],
    "allextendedrights": [_r(_EXT)],
    "forcechangepassword": [_r(_EXT, "00299570-246d-11d0-a768-00aa006e0529")],
    "addmember": [_r(_WP, _MEMBER), _r(_SELF, _MEMBER)],
    "addkeycredentiallink": [_r(_WP, "5b47d60f-6090-40b2-9f37-2a4de88f3063")],
    "writespn": [_r(_WP, "f3a64788-5306-11d1-a9c5-0000f80367c1")],
    "addallowedtoact": [_r(_WP, "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79")],
    "writeaccountrestrictions": [_r(_WP, "4c164200-20c0-11d0-a768-00aa006e0529")],
    "dcsync": [_r(_EXT, "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"),
               _r(_EXT, "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"),
               _r(_EXT, "89e95b76-444d-4c62-991a-0facbeda640c")],
}
_MANUAL = {
    "AdminTo": "Local admin rights live on each host. Change the GPO or Intune policy that sets them, "
               "or run Remove-LocalGroupMember on the host.",
    "HasSession": "A sign-in habit, not a permission. Sign the account out, then enforce it with a "
                  "deny-logon GPO or an authentication policy silo.",
    "ADCS": "Change the template or CA in the Certificate Authority console, and test enrollment.",
    "ConstrainedDeleg": "Edit the service's delegation list with its owner; removing the wrong SPN "
                        "breaks the application.",
    "HasSIDHistory": "Confirm the migration is finished, then clear SID history with your migration tool.",
    "ExecutesAs": "The fix is in the application.",
    "ReadLAPSPassword": "Remove the reader with the LAPS cmdlets for your LAPS version.",
    "ReadGMSAPassword": "Update the account's PrincipalsAllowedToRetrieveManagedPassword list.",
}
_SID = re.compile(r"(S-1-[0-9]+(?:-[0-9]+)+)$", re.I)


def _sids(domain_data: Dict) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for kind in ("groups", "computers", "users"):
        for o in domain_data.get(kind) or []:
            if isinstance(o, dict) and o.get("name"):
                m = _SID.search(str(o.get("sid") or ""))   # drops a DOMAIN- prefix
                if m:
                    out[norm(o["name"])] = m.group(1).upper()
    dom, sid = domain_data.get("domain"), _SID.search(str(domain_data.get("domain_sid") or ""))
    if dom and sid:
        out[norm(dom)] = sid.group(1).upper()
    return out


def _step(e, change: Dict, sids: Dict[str, str], graph) -> Dict:
    src, dst = sids.get(e.src, ""), sids.get(e.dst, "")
    out = {"id": graph.rel_id(e), "fix": change.get("fix", ""), "effect": change.get("effect", ""),
           "effort": change.get("effort", ""), "action": "manual", "principal": src, "target": dst,
           "principalName": graph.display.get(e.src, e.src), "targetName": graph.display.get(e.dst, e.dst),
           "rights": [], "manual": ""}
    if e.type in _MANUAL:
        out["manual"] = _MANUAL[e.type]
        return out
    if e.type == "ACL" and graph._is_gpo(e.dst):
        out["manual"] = ("GPO rights live in Active Directory and in SYSVOL. Use Group Policy Management, "
                         "Delegation tab, which updates both.")
        return out
    action, rights = {"MemberOf": "remove-member", "Unconstrained": "clear-unconstrained",
                      "AllowedToAct": "clear-rbcd"}.get(e.type), []
    if not action:
        key = {"DCSync": "dcsync", "ForceChangePassword": "forcechangepassword",
               "AddMember": "addmember"}.get(e.type) or (e.detail or "").split(" ")[0].lower()
        rights = RIGHTS.get(key, [])
        action = "remove-ace" if rights else None
    if not action:
        out["manual"] = ("Ownership is not a permission entry: give the object a Tier-0 owner."
                         if "owns" in (e.detail or "") else "No automated change for this relationship.")
        return out
    if e.type == "Unconstrained":
        out["target"], out["targetName"] = src, out["principalName"]       # the edge points at the domain
    if not out["target"] or (action != "clear-unconstrained" and not src):
        out["manual"] = "The export has no SID for one side of this relationship, so it can't be found safely."
        return out
    out.update(action=action, rights=rights)
    return out


def build_steps(domain_data: Dict, graph, exposure: Optional[Dict], quick_wins: List[Dict]) -> List[Dict]:
    """The exposure plan's changes in order, then Quick Win fixes not in it."""
    edges = {}
    for u in sorted(graph.adj):
        for e in graph.adj[u]:
            edges.setdefault(graph.rel_id(e), e)
    sids = _sids(domain_data)
    steps, seen = [], set()
    plan = ((exposure or {}).get("plan") or {}).get("changes") or []
    wins = [o for f in quick_wins for o in f.get("fix_options") or [] if o.get("id")]
    for part, changes in (("Exposure plan", plan), ("Quick Win", wins)):
        for c in changes:
            e = edges.get(c.get("id"))
            if e is None or c["id"] in seen or c.get("kept"):
                continue
            seen.add(c["id"])
            steps.append(dict(_step(e, dict(graph._change(e), effort=c.get("effort", "")), sids, graph),
                              n=len(steps) + 1, part=part))
    return steps


def _literal(obj) -> str:
    """JSON as the inside of a single-quoted PowerShell string: ASCII only and
    without a single quote, so nothing in it can end the string. (PowerShell
    also accepts curly quotes as quotes; ASCII output rules those out.)"""
    return json.dumps(obj, ensure_ascii=True, separators=(",", ":")).replace("'", "\\u0027")


def _comment(text: str) -> str:
    return re.sub(r"[^\x20-\x7e]", "?", str(text))


def build_script(domain_data: Dict, graph, exposure: Optional[Dict], quick_wins: List[Dict],
                 generated: str, version: str = "") -> str:
    steps = build_steps(domain_data, graph, exposure, quick_wins)
    lines = []
    for s in steps:
        how = "manual" if s["action"] == "manual" else "automated"
        lines.append(f"#  {s['n']:>2}. [{s['part']}, {how}{', effort ' + s['effort'] if s['effort'] else ''}] "
                     f"{_comment(s['fix'])}")
    m = _SID.search(str(domain_data.get("domain_sid") or ""))
    data = {"domain": str(domain_data.get("domain") or ""), "domainSid": m.group(1).upper() if m else "",
            "steps": steps}
    head = (f"# HorusEye {_comment(version)} fix script for {_comment(domain_data.get('domain') or '')}, "
            f"generated {_comment(generated)}\n")
    return ("\ufeff" + head + _HEADER + ("\n".join(lines) or "#  (no changes to make)") + "\n"
            + _BODY.replace("__DATA__", _literal(data))).replace("\r\n", "\n").replace("\n", "\r\n")


_HEADER = """#
# READ THIS FIRST
#  * Read the whole script, and test it in a lab, before using it in production.
#  * By default nothing is changed: it reads the directory and reports.
#      .\\fixes.ps1                          dry run
#      .\\fixes.ps1 -Only 1,3                dry run of two changes
#      .\\fixes.ps1 -Apply                   ask, back up, change and check, one by one
#      .\\fixes.ps1 -Rollback BACKUP.json    undo, newest change first
#  * Needs the ActiveDirectory module (RSAT) and an account allowed to make the changes.
#  * HorusEye sees only what was collected. Check with the owner of each object first.
#
# Changes:
"""

_BODY = r"""
[CmdletBinding()]
param(
    [switch]$Apply,
    [int[]]$Only,
    [string]$BackupPath = (Join-Path (Get-Location) ("horuseye-backup-{0:yyyyMMdd-HHmmss}.json" -f (Get-Date))),
    [string]$Rollback,
    [switch]$Yes,
    [switch]$Force
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$Data = ConvertFrom-Json '__DATA__'
$Results = New-Object System.Collections.ArrayList
$Backup = New-Object System.Collections.ArrayList

function Write-Result($n, $state, $text) {
    $color = switch ($state) { 'CHANGED' {'Green'} 'RESTORED' {'Green'} 'OK' {'Green'} 'WOULD CHANGE' {'Yellow'}
                               'MANUAL' {'Cyan'} 'FAILED' {'Red'} default {'Gray'} }
    Write-Host ("{0,3}. {1,-13} {2}" -f $n, $state, $text) -ForegroundColor $color
    [void]$Results.Add($state)
}
function Find-BySid([string]$sid) {
    if ($sid -notmatch '^S-1-[0-9-]+$') { throw "Not a SID: $sid" }
    $found = @(Get-ADObject -Filter "objectSid -eq '$sid'" -Properties objectSid, adminCount)
    if ($found.Count -ne 1) { throw "Found $($found.Count) objects with SID $sid" }
    $found[0]
}
function Confirm-Step($text) {
    if ($Yes) { return $true }
    (Read-Host "     $text [y/N]") -match '^(y|yes)$'
}
function Save-Backup($entry) {
    [void]$Backup.Add($entry)
    $doc = @{ schema = 'horuseye.fix-backup/1'; domain = $Data.domain; entries = @($Backup) }
    ConvertTo-Json -InputObject $doc -Depth 6 | Set-Content -LiteralPath $BackupPath -Encoding UTF8
}

# --- permission entries --------------------------------------------------------
function Test-Rule($rule, $sid, $right) {
    $bits = [int]$rule.ActiveDirectoryRights
    ($rule.AccessControlType -eq 'Allow') -and ($rule.IdentityReference.Value -eq $sid) -and
        ($rule.ObjectType -eq [guid]$right.objectType) -and (($bits -band [int]$right.need) -eq [int]$right.need)
}
function Get-MatchingRules($acl, $sid, $rights, [bool]$inherited) {
    $type = [System.Security.Principal.SecurityIdentifier]
    @($acl.GetAccessRules((-not $inherited), $inherited, $type) | Where-Object {
        $rule = $_; @($rights | Where-Object { Test-Rule $rule $sid $_ }).Count -gt 0 })
}
function Remove-Rights($acl, $sid, $rights) {
    # Take away only the named right; anything else in the same entry stays.
    foreach ($rule in (Get-MatchingRules $acl $sid $rights $false)) {
        $left = [int]$rule.ActiveDirectoryRights
        foreach ($right in $rights) { if (Test-Rule $rule $sid $right) { $left = $left -band (-bnot [int]$right.strip) } }
        [void]$acl.RemoveAccessRuleSpecific($rule)
        if ($left -ne 0) {
            $acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
                $rule.IdentityReference, [System.DirectoryServices.ActiveDirectoryRights]$left,
                $rule.AccessControlType, $rule.ObjectType, $rule.InheritanceType, $rule.InheritedObjectType)))
        }
    }
}
function Get-Sddl($acl) { $acl.GetSecurityDescriptorSddlForm('Access') }

# --- one step ------------------------------------------------------------------
function Invoke-Step($s) {
    if ($s.action -eq 'manual') { Write-Result $s.n 'MANUAL' "$($s.fix) $($s.manual)"; return }
    $target = Find-BySid $s.target
    $dn = $target.DistinguishedName
    $entry = @{ n = $s.n; action = $s.action; target = $s.target; principal = $s.principal; fix = $s.fix }
    switch ($s.action) {
        'remove-member' {
            $check = { @(Get-ADGroup -Identity $dn -Properties member | ForEach-Object { $_.member }) -contains $member.DistinguishedName }
            $member = Find-BySid $s.principal
            $change = { Remove-ADGroupMember -Identity $dn -Members $member.DistinguishedName -Confirm:$false }
        }
        'clear-unconstrained' {
            $check = { (Get-ADComputer -Identity $dn -Properties TrustedForDelegation).TrustedForDelegation }
            $change = { Set-ADAccountControl -Identity $dn -TrustedForDelegation $false }
        }
        'clear-rbcd' {
            $who = (Find-BySid $s.principal).DistinguishedName
            $read = { @((Get-ADComputer -Identity $dn -Properties PrincipalsAllowedToDelegateToAccount).PrincipalsAllowedToDelegateToAccount | Where-Object { $_ }) }
            $check = { (& $read) -contains $who }
            $entry.before = @(& $read)
            $change = {
                $rest = @((& $read) | Where-Object { $_ -ne $who })
                if ($rest.Count) { Set-ADComputer -Identity $dn -PrincipalsAllowedToDelegateToAccount $rest }
                else { Set-ADComputer -Identity $dn -Clear 'msDS-AllowedToActOnBehalfOfOtherIdentity' }
            }
        }
        'remove-ace' {
            $path = "AD:\$dn"
            $check = { @(Get-MatchingRules (Get-Acl -Path $path) $s.principal $s.rights $false).Count -gt 0 }
            if (@(Get-MatchingRules (Get-Acl -Path $path) $s.principal $s.rights $true).Count) {
                Write-Result $s.n 'MANUAL' "$($s.fix) The permission is inherited: remove it on the parent OU, where it affects everything below."
                if (-not (& $check)) { return }
            }
            $acl = Get-Acl -Path $path
            $entry.before = Get-Sddl $acl
            Remove-Rights $acl $s.principal $s.rights
            $entry.after = Get-Sddl $acl
            $change = { Set-Acl -Path $path -AclObject $acl }
        }
        default { throw "Unknown action $($s.action)" }
    }
    if (-not (& $check)) { Write-Result $s.n 'ALREADY DONE' $s.fix; return }
    if (-not $Apply) { Write-Result $s.n 'WOULD CHANGE' "$($s.fix) $($s.effect)"; return }
    if (-not (Confirm-Step "$($s.n). $($s.fix) $($s.effect) Apply?")) { Write-Result $s.n 'SKIPPED' $s.fix; return }
    Save-Backup $entry
    & $change
    if (& $check) { throw 'The change did not take effect.' }
    if ($s.action -eq 'remove-ace') {
        # What was stored can be ordered differently from what was sent.
        $entry.after = Get-Sddl (Get-Acl -Path $path); $Backup.RemoveAt($Backup.Count - 1); Save-Backup $entry
    }
    Write-Result $s.n 'CHANGED' $s.fix
    if ($target.adminCount -eq 1 -and $s.action -eq 'remove-ace') {
        Write-Host '     Protected account: SDProp re-applies AdminSDHolder within the hour. Check that the permission is not set there too.' -ForegroundColor Yellow
    }
}

# --- rollback ------------------------------------------------------------------
function Invoke-Rollback($file) {
    $doc = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json
    if ($doc.schema -ne 'horuseye.fix-backup/1') { throw "$file is not a HorusEye backup." }
    if ($doc.domain -ne $Data.domain) { throw "This backup is for $($doc.domain), not $($Data.domain)." }
    $entries = @($doc.entries); [array]::Reverse($entries)
    foreach ($b in $entries) {
        try {
            if (-not (Confirm-Step "Undo $($b.n). $($b.fix)")) { Write-Result $b.n 'SKIPPED' $b.fix; continue }
            $dn = (Find-BySid $b.target).DistinguishedName
            switch ($b.action) {
                'remove-member' { Add-ADGroupMember -Identity $dn -Members (Find-BySid $b.principal).DistinguishedName }
                'clear-unconstrained' { Set-ADAccountControl -Identity $dn -TrustedForDelegation $true }
                'clear-rbcd' { Set-ADComputer -Identity $dn -PrincipalsAllowedToDelegateToAccount @($b.before) }
                'remove-ace' {
                    $acl = Get-Acl -Path "AD:\$dn"
                    if ((Get-Sddl $acl) -ne $b.after -and -not $Force) {
                        throw 'The permissions were edited since this change. Restoring would undo those edits too; use -Force if that is what you want.'
                    }
                    $acl.SetSecurityDescriptorSddlForm($b.before, 'Access')
                    Set-Acl -Path "AD:\$dn" -AclObject $acl
                }
                default { throw "Unknown action $($b.action)" }
            }
            Write-Result $b.n 'RESTORED' $b.fix
        } catch { Write-Result $b.n 'FAILED' "$($b.fix) $($_.Exception.Message)" }
    }
}

# --- main ----------------------------------------------------------------------
Import-Module ActiveDirectory
$here = Get-ADDomain
if ($Data.domainSid -and $here.DomainSID.Value -ne $Data.domainSid) {
    throw "Connected to $($here.DNSRoot), but this script was made for $($Data.domain)."
}
if ($Rollback) { Invoke-Rollback $Rollback }
else {
    if ($Apply) { Write-Host "Applying to $($Data.domain). Backup: $BackupPath" -ForegroundColor Yellow }
    else { Write-Host "Dry run on $($Data.domain): nothing will be changed." -ForegroundColor Cyan }
    foreach ($s in @($Data.steps)) {
        if ($Only -and ($Only -notcontains $s.n)) { continue }
        try { Invoke-Step $s } catch { Write-Result $s.n 'FAILED' "$($s.fix) $($_.Exception.Message)" }
    }
}
Write-Host ''
$Results | Group-Object | Sort-Object Name | ForEach-Object { Write-Host ("{0}: {1}" -f $_.Name, $_.Count) }
if ($Apply -and $Backup.Count) { Write-Host "To undo: rerun this script with -Rollback '$BackupPath'" }
if ($Results -contains 'FAILED') { exit 1 }
"""
