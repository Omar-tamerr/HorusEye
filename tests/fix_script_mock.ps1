# Runs a generated fix script against a simulated directory (used by
# test_fix_script.py). The directory cmdlets are stand-ins over an in-memory
# table; the permission objects are the real Windows ActiveDirectorySecurity
# class, so the rights logic is exercised for real. Nothing leaves the process.
param([string]$Script, [string]$Backup, [string]$Scenario)
$ErrorActionPreference = 'Stop'
$D = 'S-1-5-21-1-2-3'
$global:Dir = @{}
function global:Add-Obj($name, $sid, $extra) {
    $o = @{ DistinguishedName = "CN=$name,DC=corp,DC=lab"; Sid = $sid; adminCount = $null; member = @(); Unconstrained = $false; Rbcd = @(); Acl = $null }
    if ($extra) { foreach ($k in $extra.Keys) { $o[$k] = $extra[$k] } }
    $global:Dir[$sid] = $o
}
function global:By-Dn($dn) { @($global:Dir.Values | Where-Object { $_.DistinguishedName -eq $dn })[0] }

$acl = New-Object System.DirectoryServices.ActiveDirectorySecurity
function Add-Rule($sid, $rights, $guid, $inherit) {
    $acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        (New-Object System.Security.Principal.SecurityIdentifier $sid), [System.DirectoryServices.ActiveDirectoryRights]$rights,
        [System.Security.AccessControl.AccessControlType]::Allow, [guid]$guid, [System.DirectoryServices.ActiveDirectorySecurityInheritance]$inherit)))
}
$none = [guid]::Empty
$reset = '00299570-246d-11d0-a768-00aa006e0529'
Add-Rule "$D-1200" 'ExtendedRight' $reset 'None'                         # HELPDESK: reset password (the finding)
Add-Rule "$D-1200" 'ReadProperty, GenericExecute' $none 'None'           # HELPDESK: ordinary read, must stay
Add-Rule "$D-1300" 'ExtendedRight' $reset 'None'                         # another group: must stay
Add-Rule "$D-1400" 'WriteDacl, ReadProperty, WriteProperty' $none 'All'  # combined entry: only WriteDacl goes
Add-Obj 'HELPDESK' "$D-1200" $null
Add-Obj "O'BRIEN" "$D-1101" $null
Add-Obj 'DELEGATES' "$D-1400" $null
Add-Obj 'SVC' "$D-1104" @{ Acl = $acl.GetSecurityDescriptorSddlForm('Access'); adminCount = 1 }
Add-Obj 'OPS' "$D-1500" @{ member = @("CN=O'BRIEN,DC=corp,DC=lab", 'CN=OTHER,DC=corp,DC=lab') }
Add-Obj 'WEB01' "$D-2001" @{ Unconstrained = $true; Rbcd = @('CN=HELPDESK,DC=corp,DC=lab', 'CN=OTHER,DC=corp,DC=lab') }

function global:Import-Module { }
function global:Get-ADDomain { [pscustomobject]@{ DNSRoot = 'corp.lab'; DomainSID = [pscustomobject]@{ Value = $global:DomainSid } } }
$global:DomainSid = $D
function global:Get-ADObject($Filter, $Properties) {
    if ($Filter -notmatch "^objectSid -eq '(S-1-[0-9-]+)'$") { throw "unexpected filter $Filter" }
    $o = $global:Dir[$Matches[1]]
    if ($o) { [pscustomobject]@{ DistinguishedName = $o.DistinguishedName; adminCount = $o.adminCount } }
}
function global:Get-ADGroup($Identity, $Properties) { [pscustomobject]@{ member = (By-Dn $Identity).member } }
function global:Remove-ADGroupMember($Identity, $Members, [switch]$Confirm) { $o = By-Dn $Identity; $o.member = @($o.member | Where-Object { $_ -ne $Members }) }
function global:Add-ADGroupMember($Identity, $Members) { (By-Dn $Identity).member += $Members }
function global:Get-ADComputer($Identity, $Properties) { $o = By-Dn $Identity; [pscustomobject]@{ TrustedForDelegation = $o.Unconstrained; PrincipalsAllowedToDelegateToAccount = $o.Rbcd } }
function global:Set-ADAccountControl($Identity, $TrustedForDelegation) { (By-Dn $Identity).Unconstrained = $TrustedForDelegation }
function global:Set-ADComputer($Identity, $PrincipalsAllowedToDelegateToAccount, $Clear) { (By-Dn $Identity).Rbcd = @($PrincipalsAllowedToDelegateToAccount) }
function global:Get-Acl($Path) {
    $a = New-Object System.DirectoryServices.ActiveDirectorySecurity
    $a.SetSecurityDescriptorSddlForm((By-Dn $Path.Substring(4)).Acl, 'Access'); $a
}
function global:Set-Acl($Path, $AclObject) { (By-Dn $Path.Substring(4)).Acl = $AclObject.GetSecurityDescriptorSddlForm('Access') }

function State {
    $a = Get-Acl "AD:\CN=SVC,DC=corp,DC=lab"
    $rules = @($a.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
        ForEach-Object { "$($_.IdentityReference.Value.Split('-')[-1])|$([int]$_.ActiveDirectoryRights)|$($_.ObjectType)" } | Sort-Object)
    $w = $global:Dir["$D-2001"]
    @{ acl = $rules; sddl = $global:Dir["$D-1104"].Acl; ops = @($global:Dir["$D-1500"].member); unconstrained = $w.Unconstrained; rbcd = @($w.Rbcd) }
}
$run = [scriptblock]::Create([IO.File]::ReadAllText($Script))
$out = @{ before = State }
if ($Scenario -eq 'wrong-domain') {
    $global:DomainSid = 'S-1-5-21-9-9-9'
    try { & $run -Apply -Yes -BackupPath $Backup 6>$null; $out.error = '' } catch { $out.error = "$_" }
} elseif ($Scenario -eq 'dry-run') {
    $out.text = @(& $run 6>&1 | ForEach-Object { "$_" })
} else {
    $out.text = @(& $run -Apply -Yes -BackupPath $Backup 6>&1 | ForEach-Object { "$_" })
    $out.after = State
    $out.again = @(& $run -Apply -Yes -BackupPath "$Backup.2" 6>&1 | ForEach-Object { "$_" })
    if ($Scenario -eq 'edited-since') {
        Add-Rule "$D-1300" 'WriteOwner' $none 'None'
        $a = Get-Acl "AD:\CN=SVC,DC=corp,DC=lab"
        $a.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule((New-Object System.Security.Principal.SecurityIdentifier "$D-1300"),
            [System.DirectoryServices.ActiveDirectoryRights]'WriteOwner', [System.Security.AccessControl.AccessControlType]::Allow)))
        Set-Acl "AD:\CN=SVC,DC=corp,DC=lab" $a
        $out.edited = State
        # Only the group membership is safe to undo here; the script exits 1, so report first.
        $out.backup = [IO.File]::ReadAllText($Backup)
        [Console]::Out.WriteLine('JSON:' + (ConvertTo-Json -InputObject $out -Depth 6 -Compress))
        & $run -Rollback $Backup -Yes 6>&1 | ForEach-Object { [Console]::Out.WriteLine("ROLL:$_") }
        [Console]::Out.WriteLine('END:' + (ConvertTo-Json -InputObject (State) -Depth 6 -Compress))
        return
    }
    $out.rollback = @(& $run -Rollback $Backup -Yes 6>&1 | ForEach-Object { "$_" })
}
$out.end = State
[Console]::Out.WriteLine('JSON:' + (ConvertTo-Json -InputObject $out -Depth 6 -Compress))
