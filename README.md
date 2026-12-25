<div align="center">

# HorusEye

**Find the fewest changes that cut every user off from Domain Admin.**

HorusEye turns the BloodHound data you already collect into an ordered,
evidence-backed fix list, in one offline report.

[![CI](https://github.com/Omar-tamerr/HorusEye/actions/workflows/ci.yml/badge.svg)](https://github.com/Omar-tamerr/HorusEye/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-2.6.0-red)
![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

[**Live demo**](https://omar-tamerr.github.io/HorusEye/exposure-demo.html) ·
[Website](https://omar-tamerr.github.io/HorusEye/) ·
[Documentation](#documentation) ·
[Changelog](CHANGELOG.md)

<a href="https://omar-tamerr.github.io/HorusEye/exposure-demo.html"><img src="docs/assets/demo.gif" alt="HorusEye explorer on a synthetic domain: 1,211 of 1,211 users can reach Domain Admin, four fixes take it to 0, and assuming one 9-year-old password is cracked puts it back to 1,211" width="400"></a>

<sub>The real report on a synthetic domain. Click it to try the live demo.</sub>

</div>

## Why HorusEye

BloodHound shows you the attack paths. The next questions are usually harder:
which ones matter most, what should we change first, and who loses access if we
do? HorusEye works on the same export and answers those.

| Question | What you get |
|---|---|
| How exposed are we? | The number of users who can reach Tier-0, and the fewest changes that bring it to zero |
| What should we fix first? | Quick Wins: serious findings with a low-effort fix, ranked by users cut off |
| Will a fix break someone's work? | Remediation options side by side, with who loses which access |
| What if a password is weak? | The roastable accounts that lead to Tier-0, including those the fixes don't cover |
| Did it work? | A retest diff, a status tracker, and exposure over time |

## Quick start

```bash
git clone https://github.com/Omar-tamerr/HorusEye && cd HorusEye
pip install -e .
```

Try it on the bundled synthetic domain, then open `report.html` in a browser:

```bash
horuseye --bloodhound examples/karnak-lab \
    --certipy examples/karnak-lab/adcs/karnak_Certipy.json \
    --domain KARNAK.LAB --dc 10.20.0.10 --explorer report.html
```

Run it on your own SharpHound export:

```bash
horuseye --bloodhound ./bh/ --domain corp.local --dc 10.10.10.5 --explorer report.html
```

Python 3.8 or later, on Linux or Windows. The only dependency is `rich`.

## Features

**Analysis**
- Attack paths from any foothold to Tier-0, or to an asset you choose, with the evidence for each step
- 13 classes of misconfiguration, including Kerberoasting, DCSync, ACL and GPO abuse, delegation and ADCS
- MITRE ATT&CK mapping, remediation and detection guidance for every finding

**Remediation**
- The smallest set of changes that breaks every route, planned around access people need (`--keep`)
- An effort rating, with its reason, on every finding and fix
- A PowerShell [fix script](docs/fix-script.md) to review: dry run by default, with backup and rollback

**Reporting**
- An interactive explorer in a single HTML file, with a live what-if
- HTML, Markdown, JSON and CSV
- CI gates that fail when a change reopens a route (`--diff`, `--fail-on`)

**Privacy.** Analysis runs offline. The optional AI summaries are off until you
add an API key, and `--ai-redact` masks names before anything is sent.

## Documentation

| Guide | Covers |
|---|---|
| [Usage](docs/usage.md) | Installation, input sources, reports, AI, every command-line flag |
| [Analysis and remediation](docs/analysis.md) | Detections, exposure, attack paths, fix options, status tracking, retests |
| [Fix script](docs/fix-script.md) | What it changes, its safety checks and its limits |
| [Effort ratings](docs/effort.md) | The rules behind Low, Medium and High |
| [Architecture](docs/ARCHITECTURE.md) | Code structure, Python API, tests |
| [Lab and CTF helpers](docs/lab-helpers.md) | Optional extras for labs and authorized testing |

## Limits

- HorusEye sees only what the collector captured. "Every route" means every
  route in the imported data.
- Some techniques are not modeled yet, such as trust attacks and ADCS ESC9 and
  ESC10. The [analysis guide](docs/analysis.md#domain-exposure) lists them, and
  so does every report.
- The fix script has been tested against a simulated directory, not a live
  domain. Try it in a lab first.

## Contributing

Bug reports, ideas and pull requests are welcome. Start with
[CONTRIBUTING.md](CONTRIBUTING.md), or open an
[issue](https://github.com/Omar-tamerr/HorusEye/issues). To report a
vulnerability, see [SECURITY.md](SECURITY.md).

If HorusEye is useful to you, a star helps other people find it.

## Legal

For authorized security testing, defense, research and CTFs only. Do not use it
on systems you don't own or have written permission to test. The author accepts
no liability for misuse.

## Author

**Omar Tamer**, penetration tester, Egypt. [LinkedIn](https://www.linkedin.com/in/omar-tamer-1a986b2a7/) ·
[Medium](https://medium.com/@OmarTamer0) · [Portfolio](https://omar-tamerr.github.io/)
