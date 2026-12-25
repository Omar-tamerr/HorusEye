# Fix script

`--fix-script fixes.ps1` writes the recommended fixes as one PowerShell script
that you review and run. HorusEye never runs it and never connects to your
directory.

```bash
horuseye --bloodhound ./bh/ --domain corp.local --dc 10.10.10.5 --fix-script fixes.ps1
```

```powershell
.\fixes.ps1                          # dry run: reads the directory, changes nothing
.\fixes.ps1 -Only 1,3                # dry run of two changes
.\fixes.ps1 -Apply                   # asks, backs up, changes and checks, one at a time
.\fixes.ps1 -Rollback BACKUP.json    # undo, newest change first
```

It needs the ActiveDirectory module (RSAT), Windows PowerShell 5.1, and an
account allowed to make the changes.

## What it contains

The [exposure plan](analysis.md#domain-exposure) in order (the fewest changes
that leave no user a route to Tier-0), then any Quick Win the plan does not
already cover. Relationships marked with `--keep` are left out.

| Change | How |
|---|---|
| Group membership | `Remove-ADGroupMember` |
| One permission: password reset, add member, DCSync, GenericAll, GenericWrite, WriteDacl, WriteOwner, AllExtendedRights, AddKeyCredentialLink, WriteSPN, RBCD writes | Edits the object's permission list |
| Unconstrained delegation | `Set-ADAccountControl` |
| Resource-based delegation entry | `Set-ADComputer` |
| Sign-ins, local admin on hosts, certificate templates, GPO rights, constrained delegation, SID history, LAPS and gMSA readers, object ownership, web apps | **Printed as a manual step**, with the reason |

A manual step is not a gap in the script. Those fixes need a decision, or a
tool that updates more than the directory, and guessing would be worse.

## Safety

* **Dry run by default.** Nothing changes without `-Apply`.
* **Only the named right is removed.** If one permission entry grants
  WriteDacl and other rights, only WriteDacl goes. Inherited permissions are
  reported, not edited: they belong to the parent OU.
* **Backup first.** The previous state is written to the backup file before
  each change, and the result is read back afterwards.
* **Rollback is careful.** If someone edited the object's permissions after the
  change, it refuses, because restoring would undo their edit too. `-Force`
  overrides that.
* **Right domain, right object.** It stops if the connected domain is not the
  one in the report, and finds objects by SID, never by name. An object with
  no SID in the export becomes a manual step.
* **Names can't become code.** Directory names are untrusted input. They are
  embedded as ASCII JSON with every quote escaped.

## Limits

* **Test it in a lab first.** The automated tests run the real script in
  Windows PowerShell with real Windows permission objects, but against a
  simulated directory. It has not been tested against every Active Directory
  version, and a live domain has replication, delegation and policies a
  simulation does not.
* HorusEye sees only what the collector captured. Check with the owner of each
  object before removing access.
* On protected accounts and groups, AdminSDHolder re-applies its permissions
  within the hour. If the permission is set there too, it comes back. The
  script warns when this applies.
