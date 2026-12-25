# Usage

[Installation](#installation) · [Input sources](#input-sources) · [More examples](#more-examples) · [Reports](#reports) · [AI analysis](#ai-analysis) · [CLI reference](#full-cli-reference)

Back to the [README](../README.md). For the browser version, see the [dashboard guide](dashboard.md).

## Installation

**Requirements:** Python 3.8+ (Linux or Windows). The only Python dependency is
[`rich`](https://github.com/Textualize/rich); everything else is an *external
CLI tool* HorusEye orchestrates rather than a library it imports.

```bash
git clone https://github.com/Omar-tamerr/HorusEye
cd HorusEye

# Option A — install as a command (recommended)
pip install -e .          # adds the `horuseye` command to your PATH

# Option B — run in place
pip install -r requirements.txt
python3 horuseye.py --help
```

> On Kali/Debian with an externally-managed Python, add `--break-system-packages`
> to the `pip` call, or install into a virtualenv / via `pipx`.

**External toolchain (optional — only for the offense features).** Detection and
scoring work with no external tools at all. The modules that *execute* against a
DC shell out to the standard suite:

```bash
# check what is already on your PATH, grouped by the feature that needs it
horuseye --check-deps
```

| Feature | Tools |
|---|---|
| Hash cracking | `hashcat`, `john` |
| Enumeration / lateral | `nxc` (NetExec), `crackmapexec`, `evil-winrm` |
| Impacket suite | `impacket-GetUserSPNs`, `impacket-GetNPUsers`, `impacket-secretsdump` |
| ADCS | `certipy` |
| Collection | `bloodhound-python` |
| Credential parsing | `pypykatz` |

**Optional — AI narratives:**
```bash
horuseye --config --claude-key YOUR_ANTHROPIC_KEY   # stored in ~/.horuseye/config.json
```

## Input Sources

![Banner](imgs/01_banner.png)

HorusEye accepts output from the main AD enumeration tools, or manual input when you only have partial information.

**BloodHound (recommended)**
```bash
# Collect with SharpHound on Windows target
SharpHound.exe -c All --zipfilename bloodhound.zip

# Or from Linux with bloodhound-python
bloodhound-python -d corp.local -u user -p pass -ns 10.10.10.5 -c All

# Feed to HorusEye
horuseye --bloodhound ./bloodhound_output/
```

**Certipy (ADCS)**
```bash
certipy find -u user@corp.local -p pass -dc-ip 10.10.10.5 -json
horuseye --certipy ./certipy_output.json
```

**ldapdomaindump**
```bash
ldapdomaindump -u 'corp\user' -p pass ldap://10.10.10.5 -o ./ldap/
horuseye --ldap ./ldap/
```

**CrackMapExec**
```bash
cme smb 10.10.10.0/24 -u user -p pass --shares > cme_output.txt
horuseye --cme cme_output.txt
```

**NetExec (recommended over CME)**
```bash
nxc smb 10.10.10.0/24 -u user -p pass --shares 2>&1 | tee nxc.txt
horuseye --nxc nxc.txt --domain corp.local --dc 10.10.10.5
```

**Combined (best results)**
```bash
horuseye \
    --bloodhound ./bh/ \
    --certipy certipy.json \
    --ldap ./ldap/ \
    --cme cme.txt \
    --nxc nxc.txt \
    --domain corp.local \
    --dc 10.10.10.5
```

## More Examples

```bash
# Analyze BloodHound + Certipy output
horuseye --bloodhound ./bloodhound/ --certipy certipy.json \
    --domain corp.local --dc 10.10.10.5

# Paths to a specific critical asset instead of Tier-0
horuseye --bloodhound ./bh/ --domain corp.local --dc 10.10.10.5 --graph \
    --owned 'bob@corp.local' --target 'SQL01.CORP.LOCAL'

# Retest: what is new, fixed or unchanged since the last report
horuseye --bloodhound ./bh-retest/ --domain corp.local --dc 10.10.10.5 \
    --json retest.json --diff report.json

# No files yet? Use manual input
horuseye --manual --domain corp.local --dc 10.10.10.5
```

Lab and CTF workflows (spraying, cracking, lateral movement) are in the
[CTF usage guide](lab-helpers.md#ctf-usage-guide).

## Reports

```bash
# HTML report (dark theme, all findings + commands)
horuseye --bloodhound ./bh/ --domain corp.local --report report.html

# JSON export
horuseye --bloodhound ./bh/ --domain corp.local --json findings.json

# Filter by severity
horuseye --bloodhound ./bh/ --domain corp.local --severity critical
horuseye --bloodhound ./bh/ --domain corp.local --severity high
```

## AI Analysis

HorusEye uses Claude (Anthropic) to provide:
- Plain-English explanation of each finding
- Attack chain narrative ("svc-sql TGS can be cracked offline — account is DA member. Kerberoast → crack → DCSync is the fastest path")
- Impact assessment
- Prioritization reasoning

```bash
# Set API key
horuseye --config --claude-key YOUR_KEY

# Deep analysis mode (more detailed narratives)
horuseye --bloodhound ./bh/ --domain corp.local --deep

# Skip AI (rules-only mode, faster)
horuseye --bloodhound ./bh/ --domain corp.local --no-ai
```

AI analysis is optional. All detection, scoring, graphing, and reporting work without an API key.

**What is sent, and when.** AI runs only when a key is configured and `--no-ai` is not set. One request is made per run, containing a compact list of findings (id, severity, type, and the affected principal) for the top 10 (or 20 with `--deep`) — never raw credentials, hashes, or file contents. The model may only populate each finding's `ai_narrative`; its output is validated (correct id, string, length-capped) and can never overwrite a verified field (severity, evidence, remediation, commands).

**Keeping client data local (`--ai-redact`).** With this flag, every sensitive identifier — email addresses, IPv4 addresses, the domain, and all principal/computer/host names — is replaced with a stable placeholder *before* the request leaves the machine, and restored in the returned narrative locally. Use it on engagements where client names must not reach a third-party API.

```bash
horuseye --bloodhound ./bh/ --domain corp.local --deep --ai-redact
```

## Full CLI Reference

```
AD Input Sources:
  --bloodhound DIR      BloodHound JSON folder (SharpHound output)
  --ldap DIR            ldapdomaindump output folder
  --cme FILE            CrackMapExec output file
  --nxc FILE            NetExec (nxc) output — modern CrackMapExec replacement
  --certipy FILE        Certipy JSON output
  --webapps FILE        Web app → AD service account claims (horuseye.webapps/1-draft)
  --manual              Interactive manual input mode

Target:
  --domain DOMAIN       Target domain (e.g. corp.local)
  --dc IP               Domain Controller IP

Automation:
  --interactive         AI-guided interactive mode (confirm each step)
  --auto-exploit        Auto-exploit best path to Domain Admin
  --auto-pivot          Re-enumerate after new credentials found
  --auto-persist        Suggest persistence after DA achieved
  --auto-chain          Kerberoast → crack → validate → pivot chain
  --timeline            Visual attack timeline T+0 to DA
  --da-checklist        20-item domain takeover checklist (auto-ticked from findings)

Exploitation:
  --winrm HOST          WinRM connect + privilege analysis
  --lsass-dump HOST     AV-aware LSASS dump (auto-selects method)
  --pivot               Lateral movement network mapping
  --target-network CIDR Network range for pivot scan
  -u, --username USER   Username for authentication
  -p, --password PASS   Password for authentication
  -H, --hash HASH       NTLM hash (Pass-the-Hash)

Hash Cracking:
  --crack FILE          Crack hashes from file
  --hash-type TYPE      kerberoast | asrep | ntlm | ntlmv2 | mscache2
  --wordlist FILE       Wordlist path or name (rockyou, fasttrack, ...)
  --rules PROFILE       fast | medium | aggressive | corporate
  --crack-timeout INT   Max seconds per hashcat round (default: 300)

Wordlist + Spray:
  --make-wordlist       Generate username wordlist
  --users-file FILE     Input users/names file
  --firstname NAME      Single first name
  --lastname NAME       Single last name
  --output FILE         Output file (default: usernames.txt)
  --spray               Run password spraying
  --password PASS       Single password to spray
  --passwords-file FILE Multiple passwords to spray
  --delay FLOAT         Delay between attempts (default: 1.0s)
  --jitter FLOAT        Random jitter added to delay (default: 0.5s)
  --threads INT         Concurrent threads (default: 5)
  --safe                Stop automatically on lockout detection

Team Collaboration:
  --team-server         Start collaboration server
  --team-connect HOST   Connect to existing session (HOST:PORT)
  --team-port INT       Port for collaboration server (default: 31337)

Attack Paths:
  --graph               Compute shortest attack path(s) to Domain Admin
  --owned PRINCIPALS    Comma-separated owned principals (default: any user)
  --target ASSETS       Critical assets to path to (default: Tier-0)
  --max-paths N         Max attack paths to show (default: 5)
  --keep 'SRC->DST'     Required access remediation options must not remove

AI + Output:
  --claude-key KEY      Anthropic API key
  --no-ai               Skip Claude AI analysis
  --deep                Deeper AI analysis (higher reasoning effort)
  --ai-model MODEL      Claude model for narratives (default: claude-opus-5-5)
  --ai-redact           Mask domain/principal names before sending to the API
  --report FILE         Export HTML report
  --markdown FILE       Export Markdown report (Mermaid attack-path diagrams)
  --explorer FILE       Interactive offline HTML explorer (dashboard+graph+findings)
  --json FILE           Export JSON findings (schema horuseye.report/4)
  --diff OLD.json       Retest: compare findings, routes and exposure to a previous JSON report
  --status FILE         Merge a horuseye-status.json (from the explorer) into every output
  --csv FILE            Spreadsheet: one row per finding, Quick Wins first
  --fix-script FILE.ps1 Reviewable PowerShell for the recommended fixes (dry run by default)
  --history FILE        Keep exposure per collection and show the trend
  --collected DATE      When the data was collected (YYYY-MM-DD; default today)
  --fail-on GATE        CI gate, repeatable: critical|high|medium|low (exit 2 on findings),
                        new-route|exposure-up (exit 4 on drift; need --diff)
  --severity LEVEL      Filter: critical | high | all
  --config              Configure persistent settings
  --check-deps          Report which external tools are on PATH
```
