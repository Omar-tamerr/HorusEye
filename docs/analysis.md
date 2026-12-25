# Analysis and remediation

[Detections](#attack-detection) · [Domain exposure](#domain-exposure) · [If cracked](#if-cracked) · [Exposure over time](#exposure-over-time) · [Attack paths and fix options](#attack-paths) · [Status tracker](#remediation-tracker)

Back to the [README](../README.md).

![The explorer: Quick Wins, domain exposure with a live what-if, accounts that are one password away, and exposure over time](assets/explorer.png)

## Attack Detection

![Findings](imgs/02_findings.png)

HorusEye detects **all 13 attack path types** below (all implemented — see the [changelog](../CHANGELOG.md)). Each finding includes a severity, the affected account/object, a standard documented command to validate it, a short rationale, and — with a key configured — an AI-generated attack narrative.

| # | Attack Type | Severity | What it detects |
|---|---|---|---|
| 1 | **Kerberoasting** | HIGH / CRITICAL | Service accounts with SPNs; Tier-0 members promoted to CRITICAL |
| 2 | **AS-REP Roasting** | HIGH / CRITICAL | Accounts with `DONT_REQUIRE_PREAUTH`; Tier-0 promoted |
| 3 | **DCSync** | CRITICAL | Principals with replication rights (GetChanges / GetChangesAll) |
| 4 | **ACL Abuse** | HIGH / CRITICAL | GenericAll, GenericWrite, WriteDacl, WriteOwner, ForceChangePassword, AddMember, AddKeyCredentialLink, WriteSPN |
| 5 | **GPO Abuse** | HIGH | Write access on Group Policy Objects |
| 6 | **Unconstrained Delegation** | CRITICAL | Computers/users trusted for unconstrained delegation |
| 7 | **Constrained Delegation** | HIGH | Protocol-transition (`TrustedToAuthForDelegation`) misconfigurations |
| 8 | **Pass-the-Hash** | HIGH | Reusable admin access across multiple hosts |
| 9 | **ADCS ESC1-ESC8** | CRITICAL / HIGH | ESC1, ESC4 and ESC7 from SharpHound data; the others need Certipy's JSON |
| 10 | **Domain Trusts** | MEDIUM / HIGH | Cross-domain / forest trust relationships |
| 11 | **Privileged Sessions** | HIGH | Tier-0 sessions on reachable hosts |
| 12 | **Weak Password Policy** | MEDIUM | Lockout threshold, minimum length, complexity |
| 13 | **Stale Admin Accounts** | LOW / MEDIUM | Disabled-but-privileged and password-never-expires admins |

Findings are scored **0–100**, combining severity with an exploitability-ease factor, and sorted so the shortest path to Domain Admin surfaces first (a one-command DCSync outranks a crack-then-pivot chain). The **Tier-0 privilege model** — built from `adminCount` and well-known group membership — promotes any path that lands directly on a Domain/Enterprise Admin to CRITICAL.

> **Scope note.** Detection reports *where* a misconfiguration exists and the standard, publicly documented command to validate it. The offensive execution engines (`--auto-exploit`, `--auto-chain`, `--lsass-dump`) are stubs — they print the method rather than executing it — and are tracked on the [Roadmap](ARCHITECTURE.md#roadmap). Detection itself requires none of the external tools.

Two things are left out on purpose, because every domain has them: domain
controllers trusted for unconstrained delegation, and the SPN on KRBTGT.

Members through the primary group count as members, and control of an OU counts
as control of the accounts and computers in it.

## Domain Exposure

Attack paths answer "what can *this* user reach?". Exposure answers it for
**every** user at once: how many enabled accounts have a route to Tier-0 (or to
`--target`), and what is the smallest set of changes that takes that to zero.
It runs on every analysis; nothing to switch on.

```
──────────────────────────── [ 𓂀 DOMAIN EXPOSURE ] ─────────────────────────────
  1,211 of 1,211 users (100%) can reach Tier-0
  ██████████████████████████████
  Every user is exposed through DOMAIN USERS@KARNAK.LAB.

  𓂀 Fewest changes to reach 0% (4 changes, together)
    ✂ 1. Remove the enrollment right DOMAIN USERS holds on template KarnakUser, ...  → 165 users left
    ✂ 2. Keep ADM-RAMSES off WS-0142.KARNAK.LAB: Tier-0 accounts should only ...    → 49 users left
    ✂ 3. Remove replication rights (Get-Changes / Get-Changes-All) from SVC-BACKUP.  → 8 users left
    ✂ 4. Remove the GenericWrite permission GPO-EDITORS holds on DC SECURITY BASELINE. → 0 users left

  𓂀 Biggest single fixes (each on its own)
    ✂ Remove the enrollment right DOMAIN USERS holds on template KarnakUser, ...  1,046 users cut off
```

*(From the bundled synthetic `examples/karnak-lab`.)*

- **Who counts:** enabled users, not Tier-0 accounts. A user is exposed when a
  route leads from them, or from a group every user is in (Domain Users,
  Authenticated Users, Everyone), to a target.
- **The plan** is a minimum cut over every exposed user at once (the one
  closest to the targets among the smallest), so it is the fewest changes that
  reach zero in the imported graph. Changes are ordered so each removes as many
  users as possible, with the count left after each. `--keep` access is never
  proposed; GPO links and reachability are never proposed either.
- **Biggest single fixes** are exact: each was re-checked by search.
- **What it doesn't count** is stated in every report: Kerberoastable and
  AS-REP roastable accounts (they need a crackable password), ADCS ESC5/9/10/
  12/13/14/16, trusts, GPO security filtering and WMI filters, credentials
  outside AD, and sessions not seen at collection time.

**Live what-if.** In the explorer (`--explorer`), the Overview opens on the
exposure card. Press ✂ Apply on any change, or select any relationship in
Attack Paths and press ✂ Cut, and the page re-runs the reachability search
offline, in the browser: the number, the bar and the "still exposed" list
update as you go. It's the same search the engine runs, checked by the tests.

### Retest drift in CI

A path closed today can come back with the next delegation or permission
change. Keep the JSON from each run and compare the next one against it:

```bash
horuseye --bloodhound ./bh-monday/ --domain corp.local --owned 'bob@corp.local' --json baseline.json
horuseye --bloodhound ./bh-friday/ --domain corp.local --owned 'bob@corp.local' \
    --diff baseline.json --fail-on exposure-up --fail-on new-route
```

```
──────────────────────────────── [ 𓂀 RETEST DIFF ] ─────────────────────────────
  Exposure  3 → 4 users (60% → 80%) ▲
    ✚ gained a route: SVC-SQL@ACME.LAB
  Routes  ✚ new: 0   ✓ closed: 0   = still open: 2
✖ exposure rose from 3 to 4 users (1 newly exposed) — failing (exit 4).
```

`--diff` compares findings, attack routes (by their steps, so a v2.3 report
still compares) and exposure, and the JSON gains a `retest` block with the
details. `--fail-on` can be given more than once: `critical`/`high`/`medium`/
`low` exit 2 on findings, `new-route` and `exposure-up` exit 4 on drift (both
need `--diff`).

## If Cracked

Any domain user can request a Kerberoastable account's service ticket and try
to crack it offline, and anyone at all can do the same with an AS-REP roastable
account. Whether that works depends on the password, which no collector can
see. So HorusEye doesn't count these accounts as exposure. It answers the
question separately: **if this password fell, what then?**

```
[ IF CRACKED: one password away ]
  1 roastable account leads to Tier-0. Any domain user can request the ticket, so one
  cracked password exposes all 1,211 users. It stays one password away even after the
  exposure plan is applied.
  ● SVC-SCCM@KARNAK.LAB is Tier-0 itself  still open after the plan
    Password is 9 years old, never expires, RC4 allowed. Ticket: any domain user.
    ✂ Remove SVC-SCCM from DOMAIN ADMINS and give it only the rights its service needs
      (test with the service owner first). Then clear its adminCount, which Active
      Directory leaves set. Move SVC-SCCM to a group Managed Service Account, or set a
      random password of 25 or more characters. Remove the SPN if nothing uses it.
```

It reports facts (password age, never expires, RC4 allowed) and no made-up
probability. Managed accounts (gMSA) and krbtgt are left out, since their
passwords are long and random.

## Exposure Over Time

```bash
horuseye --bloodhound ./bh/ --domain corp.local --dc 10.10.10.5 \
    --history history.json --collected 2026-12-01 --explorer report.html
```

Each run adds one line to `history.json`: the date and the counts, with no
account or host names. The CLI, HTML, Markdown and explorer show the trend.
Running again for the same date replaces that entry. A history for another
domain, another `--target`, or a damaged file is refused, never overwritten.

## Attack Paths

`--graph` is the difference between a list of problems and a plan. HorusEye builds a directed **control graph** — where an edge `A → B` means "control of A yields control of B" — from group membership, abusable ACLs, local-admin rights (`AdminTo`), sessions (`HasSession`), DCSync rights, delegation (unconstrained, constrained and resource-based), SID history, LAPS and gMSA password readers, GPOs applied through OU links, and ADCS from Certipy (ESC1, 2, 3, 4, 6, 7, 8, 11, 15), then finds the **shortest route from a foothold to Domain Admin** and prints the ordered steps with the command for each.

```bash
# What can a given user reach?
horuseye --bloodhound ./bh/ --domain corp.local --dc 10.10.10.5 --graph --owned 'bob@corp.local'

# What can ANY domain user reach? (default start = broad groups)
horuseye --bloodhound ./bh/ --domain corp.local --graph
```

```
Path 1  (3 hops: BOB@CORP.LOCAL → SVC-ADM@CORP.LOCAL)
  BOB@CORP.LOCAL
    │ MemberOf (member of group)
    ▼ HELPDESK@CORP.LOCAL
    │ AdminTo (local administrator)
    ▼ WS01.CORP.LOCAL     nxc smb WS01 -u USER -p PASS --sam
    │ HasSession (credentials in memory)
    ▼ SVC-ADM@CORP.LOCAL  # dump LSASS on WS01 to recover SVC-ADM
```

Paths are included in the HTML report and rendered as Mermaid diagrams in the Markdown export. Richer paths need local-admin and session data — collect with `SharpHound.exe -c All`.

### Remediation options — fix it without breaking someone's job

The shortest fix is not always the right one. Removing a user from a group closes the routes, but it also takes away everything that group gives them, including access their job depends on. So after the paths, HorusEye compares **remediation options**. Each one is a different set of changes that **breaks every route in the imported graph**, including routes not shown, and is re-checked by search before it is reported. That is the scope of the check: relationships missing from the collected data can't be seen.

| Option | What it does |
|---|---|
| **Fewest changes** | The smallest set of changes that breaks every route |
| **Keep group memberships** | Nobody is removed from a group; the groups' own permissions are narrowed instead |
| **Fix nearest the targets** | Cuts the steps closest to the targets, so the foothold keeps as much access as possible |

Every change says **who is affected and what they lose**: a removed membership lists every right the user loses with it (and warns that access granted outside AD, like file shares and apps, isn't in the data); a narrowed group permission lists every member who loses that one right.

HorusEye can't know what someone needs for their job, so you tell it. Mark required access with `--keep`, and no option will ever remove it:

```bash
# The bundled example: JDOE needs to stay in HELPDESK
horuseye --bloodhound examples/acme-lab --domain ACME.LAB --dc 10.10.0.5 --graph \
    --owned 'JDOE@ACME.LAB' --keep 'JDOE@ACME.LAB->HELPDESK@ACME.LAB'
```

```
𓂀 Remediation options (each breaks every route in the imported graph, including routes not shown)
Option 1 · Fewest changes  2 changes · no one leaves a group
  ✂ Remove the password-reset right HELPDESK holds on HELPDESK-SVC.
    HELPDESK's 2 members (HELPDESK-SVC, JDOE) lose only this right: reset HELPDESK-SVC's password.
  ✂ Remove HELPDESK from the local Administrators group on WEB01.ACME.LAB (use Windows LAPS for local admin).
    HELPDESK's 2 members (HELPDESK-SVC, JDOE) lose only this right: local admin on WEB01.ACME.LAB.
Option 2 · Fix nearest the targets  2 changes · no one leaves a group
  ✂ Remove HELPDESK from the local Administrators group on WEB01.ACME.LAB (use Windows LAPS for local admin).
    HELPDESK's 2 members (HELPDESK-SVC, JDOE) lose only this right: local admin on WEB01.ACME.LAB.
  ✂ Remove replication rights (Get-Changes / Get-Changes-All) from HELPDESK-SVC.
    HELPDESK-SVC loses only this right: replicate domain secrets (DCSync).
```

Without `--keep`, option 1 is "Remove JDOE from HELPDESK" (one change), and the report spells out that JDOE would lose the password-reset right and local admin on WEB01 along with it.

The options are in the explorer (pick one and the ✂ marks move on the graph), the HTML and Markdown reports, and the JSON (`remediation_plans`).

| Flag | Purpose |
|---|---|
| `--graph` | Compute and print the shortest attack path(s) to Domain Admin |
| `--owned PRINCIPALS` | Comma-separated foothold principals (default: any domain user) |
| `--max-paths N` | Maximum node-diverse paths to show (default: 5) |
| `--keep 'SRC->DST'` | Access people need for their job; remediation options never remove it (repeatable or comma-separated) |
| `--webapps FILE` | Web app → AD service account claims (draft format, see below) |

### Web app → AD service account (draft, milestone 1)

`--webapps FILE` links a web app to the AD account it runs as, using three separate,
evidence-backed claims: the app is **reachable from** a named assessment vantage, it
**uses** the account, and an attacker **can obtain** the account's privileges through it.
Only the third makes the route real: without it, routes through the account are shown
separately as *conditional* ("if WEB-SVC is compromised") and the account is never
marked as owned. Even with it, only the web steps are labelled `validated`; the AD steps
after the account stay graph-derived. Format, validation rules and the two lab fixtures:
[`examples/acme-lab-webapp`](../examples/acme-lab-webapp). Designed with Adrian Korwel.

## Remediation Tracker

For the team that has to make the changes, the report answers one question
first: **what is most critical that is an easy fix, and what are my options?**

**Effort.** Every finding and every proposed fix is rated Low, Medium or High:
time to apply plus who feels it. Removing an ACE from a non-Tier-0 object is
Low; removing a user from a group is Medium (they lose everything it grants);
delegation, trusts and domain-wide policy are High; anything that takes
access away from a service account is at least Medium ("may break the
service, test first"). Each rating comes with its reason and a rule id; the
rules are in [docs/effort.md](effort.md). Severity is never changed.

**Quick Wins** are Critical or High findings that are a Low-effort fix. They
lead the CLI output, the HTML and Markdown reports, and the explorer's
Overview, ranked by how many users the fix cuts off from Tier-0, then how many
users have a route through it.

**Every finding card** shows, labelled: why it is critical (measured on the
attack graph, or for an account finding, where that account leads if
compromised), why it is an easy or hard fix, what to do (each fix with its own
effort, plus the plan to use instead if the access must stay, `--keep`), how
to verify, and the source: input file, collector, object, SID and confidence.

**Status.** In the explorer, set each finding to Open, In progress, Fixed,
Accepted risk or False positive, with notes. It is saved in your browser (and
the page still works if the browser blocks storage), and **Export status**
writes `horuseye-status.json` for the team: finding ids, status, notes and
dates, nothing else. Feed it back to the next run:

```bash
horuseye --bloodhound ./bh-retest/ --domain corp.local --dc 10.10.10.5 \
    --diff report.json --status horuseye-status.json --explorer report.html --csv findings.csv
```

The summary counts each status, flags any finding **marked fixed but still
found**, and lists the findings that are gone since the baseline as **verified
fixed**. `--csv` writes one row per finding (Quick Wins first) with id, title,
severity, effort and reason, Quick Win, why critical, the first fix, the
validation command, source, status and notes. Cells that start like a formula
are neutralized, because AD names come from the directory.

Finding ids are stable between runs on the same data. A grouped finding (for
example "8 users can reset this password") changes id when its members
change, so its status shows as new rather than being guessed.
