<div align="center">

# HorusEye

**Find the fewest changes that cut every user off from Domain Admin.**

Drop a SharpHound zip on a local dashboard. See who can take over the domain,
explore every route, and try the fixes before you make them.

[![CI](https://github.com/Omar-tamerr/HorusEye/actions/workflows/ci.yml/badge.svg)](https://github.com/Omar-tamerr/HorusEye/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-3.0.2-red)
![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

[**Try it in your browser**](https://omar-tamerr.github.io/HorusEye/try/) ·
[Website](https://omar-tamerr.github.io/HorusEye/) ·
[Documentation](#documentation) ·
[Changelog](https://github.com/Omar-tamerr/HorusEye/blob/main/CHANGELOG.md)

<a href="https://omar-tamerr.github.io/HorusEye/try/"><img src="https://raw.githubusercontent.com/Omar-tamerr/HorusEye/main/docs/assets/demo.gif" alt="The HorusEye dashboard on an invented domain: a SharpHound zip is dropped on the page, 64 of 457 users can take over the domain, a three-step route is explained, and five fixes take the count to 0" width="460"></a>

<sub>Click to try it live, on an invented domain. Nothing to install.</sub>

</div>

## Why HorusEye

BloodHound shows you the attack paths. The next questions are usually harder:
which ones matter most, what should we change first, and who loses access if we
do? HorusEye reads the same export and answers those, with no database, Docker
or query language.

| Question | What you get |
|---|---|
| How exposed are we? | The number of users who can reach Tier-0, and the fewest changes that bring it to zero |
| What should we fix first? | Quick Wins: serious findings with a low-effort fix, ranked by users cut off |
| Will a fix break someone's work? | Remediation options side by side, with who loses which access |
| What if a password is weak? | The roastable accounts that lead to Tier-0, including those the fixes don't cover |
| Did it work? | A retest diff, a status tracker, and exposure over time |

## Quick start

```bash
pipx install git+https://github.com/Omar-tamerr/HorusEye
```

No [pipx](https://pipx.pypa.io/)? `pip install` with the same address works in a
virtual environment. Then open the dashboard, and drop in a SharpHound zip or
try the sample domain:

```bash
horuseye dashboard
```

It runs on your computer only and sends nothing anywhere. For scripts and CI,
the command line writes the same results to a file:

```bash
horuseye --bloodhound ./bh/ --domain corp.local --dc 10.10.10.5 --explorer report.html
```

Python 3.8 or later, on Linux or Windows. The only dependency is `rich`.

## Features

**[Dashboard](https://github.com/Omar-tamerr/HorusEye/blob/main/docs/dashboard.md)**
- An interactive graph: search, object details, routes between any two objects, owned and Tier-0 marks
- Every user and group in one list, with filters for risky accounts and CSV export
- 28 ready-made questions and a search builder, so nobody has to write queries
- A live fix plan, findings with status and notes, and a comparison of any two collections

**Analysis**
- Attack paths from any foothold to Tier-0, or to an asset you choose, with the evidence for each step
- 13 classes of misconfiguration, including Kerberoasting, DCSync, ACL and GPO abuse, delegation and ADCS
- MITRE ATT&CK mapping, remediation and detection guidance for every finding

**Remediation**
- The smallest set of changes that breaks every route, planned around access people need (`--keep`)
- An effort rating, with its reason, on every finding and fix
- A PowerShell [fix script](https://github.com/Omar-tamerr/HorusEye/blob/main/docs/fix-script.md) to review: dry run by default, with backup and rollback

**Reporting**
- An interactive explorer in a single HTML file, with a live what-if
- HTML, Markdown, JSON and CSV
- CI gates that fail when a change reopens a route (`--diff`, `--fail-on`)

**Privacy.** Analysis runs offline. The optional AI summaries are off until you
add an API key, and `--ai-redact` masks names before anything is sent.

## Documentation

| Guide | Covers |
|---|---|
| [Dashboard](https://github.com/Omar-tamerr/HorusEye/blob/main/docs/dashboard.md) | Each page, where data is kept, and how it compares with BloodHound CE |
| [Usage](https://github.com/Omar-tamerr/HorusEye/blob/main/docs/usage.md) | Installation, input sources, reports, AI, every command-line flag |
| [Analysis and remediation](https://github.com/Omar-tamerr/HorusEye/blob/main/docs/analysis.md) | Detections, exposure, attack paths, fix options, status tracking, retests |
| [Fix script](https://github.com/Omar-tamerr/HorusEye/blob/main/docs/fix-script.md) | What it changes, its safety checks and its limits |
| [Effort ratings](https://github.com/Omar-tamerr/HorusEye/blob/main/docs/effort.md) | The rules behind Low, Medium and High |
| [Architecture](https://github.com/Omar-tamerr/HorusEye/blob/main/docs/ARCHITECTURE.md) | Code structure, Python API, tests |
| [Lab and CTF helpers](https://github.com/Omar-tamerr/HorusEye/blob/main/docs/lab-helpers.md) | Optional extras for labs and authorized testing |

## Limits

- HorusEye sees only what the collector captured. "Every route" means every
  route in the imported data.
- Active Directory only: Entra ID and Azure are not supported yet.
- Some techniques are not modeled yet, such as trust attacks and ADCS ESC9 and
  ESC10. The [analysis guide](https://github.com/Omar-tamerr/HorusEye/blob/main/docs/analysis.md#domain-exposure) lists them, and
  so does every report.
- The fix script has been tested against a simulated directory, not a live
  domain. Try it in a lab first.

## Contributing

Bug reports, ideas and pull requests are welcome. Start with
[CONTRIBUTING.md](https://github.com/Omar-tamerr/HorusEye/blob/main/CONTRIBUTING.md), or open an
[issue](https://github.com/Omar-tamerr/HorusEye/issues). To report a
vulnerability, see [SECURITY.md](https://github.com/Omar-tamerr/HorusEye/blob/main/SECURITY.md).

If HorusEye is useful to you, a star helps other people find it.

## Legal

For authorized security testing, defense, research and CTFs only. Do not use it
on systems you don't own or have written permission to test. The author accepts
no liability for misuse.

## Author

**Omar Tamer**, penetration tester, Egypt. [LinkedIn](https://www.linkedin.com/in/omar-tamer-ot/) ·
[Medium](https://medium.com/@OmarTamer0) · [Portfolio](https://omar-tamerr.github.io/)
