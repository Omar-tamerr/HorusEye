# HorusEye Architecture

HorusEye is a CLI-first, pure-Python package (one runtime dependency: `rich`).
The pipeline is linear and deterministic up to the optional AI step, so the same
input and configuration always produce the same findings, paths and report bytes.

## Pipeline

```
 parsers/            core/                                   reports/
 ┌─────────┐   domain_data   ┌──────────────┐ findings  ┌──────────────┐
 │ ingest  ├───────dict──────▶│ attack_      ├──────────▶│ CLI / HTML / │
 │ sources │                 │ detector     │           │ Markdown /   │
 └─────────┘                 └──────┬───────┘           │ JSON         │
  BloodHound, LDAP,                 │ scored            └──────────────┘
  CME, NetExec, Certipy    path_scorer → knowledge.enrich
                                      │
                             core/graph (--graph)      ai/ (optional, --no-ai to skip)
                             shortest path + remediation core/diff (--diff / --fail-on)
```

## Modules

| Area | Module | Responsibility |
|---|---|---|
| Ingest | `parsers/` | Parse each source into one normalized `domain_data` dict; tag provenance (`source_file`); build a `parse_report` with compatibility warnings |
| Model | `core/principals.py` | Classify every principal: `noise` / `tier0` / `broad` / `normal` (by name, well-known SID, domain RID) |
| Detect | `core/attack_detector.py` | The 13 detection rules → findings (see schema below) |
| Schema | `core/finding.py` | The finding contract: `rule_id`, `confidence`, `evidence`; `attach_schema()` |
| Rank | `core/path_scorer.py` | Severity × exploitability-ease → 0–100 score |
| Enrich | `core/knowledge.py` | ATT&CK technique(s), remediation, detection guidance per finding |
| Graph | `core/graph.py` | Directed control graph; BFS shortest path; observed/inferred edges; remediation impact |
| Retest | `core/diff.py` | New/Fixed/Unchanged by stable id; CI fail-gate |
| Exit | `core/exit_codes.py` | Automation exit-code taxonomy (0/1/2/3) |
| Report | `reports/report_generator.py` | CLI tables, self-contained HTML, Markdown (Mermaid), versioned JSON |
| AI | `ai/claude_analyzer.py`, `ai/redaction.py` | Optional narratives; local redaction; strict output validation |
| Dashboard | `dashboard/engine.py`, `queries.py` | One analyzed collection: search, details, routes, what-if, and the ready-made questions |
| Dashboard | `dashboard/store.py`, `server.py`, `static/` | Collections and marks on disk; the local web server (its security model is at the top of the file); the page, in plain JavaScript |
| Orchestrate | `cli.py` | Argument parsing, stage wiring, rendering |
| Public API | `api.py` | Stable programmatic surface (`detect`, `analyze`, `attack_paths`, `parse_sources`) |

## Finding schema

Produced by the detector + `attach_schema` + scorer + knowledge:

```
id, type, rule_id, title, affected, severity,
confidence, confidence_reason, evidence[{source, object, detail, file}],
score, ease, description, commands[], references[],
mitre[{id,name}], remediation[], detection[], targets[]   # last two where applicable
```

Design rules:
- **Detection is separate from presentation and enrichment.** The rule decides
  *what/where* + evidence; knowledge adds remediation/ATT&CK; AI only ever adds
  `ai_narrative` and can never overwrite a verified field.
- **Evidence is never discarded** to shorten a report — aggregated findings keep
  every affected object.
- **Pathfinding is deterministic** and never consults an LLM.
- **Trust tiers** on findings (`confidence`) and graph edges (`observed` vs
  `inferred`) keep the tool honest about what the data proves.

## Data model (`domain_data`)

A dict of lists: `users`, `groups`, `computers`, `acls`, `sessions`, `gpos`,
`trusts`, `spns`, `asrep_users`, `local_admins`, `delegation_targets`, plus
`adcs`, `cme_data`, `nxc_data`, `password_policy`, `raw_sources`, `parse_report`.
Parsers populate it; detector, graph and reports consume it. Adding a source
means producing this shape; adding a detection means reading it.

## Extending

- **New detection:** add a `_detect_*` to `attack_detector.py`, register it in
  `detect_all()`, emit the schema (with `evidence`), give it an ease weight in
  `path_scorer.py` and an entry in `knowledge.py`, and add a test.
- **New source:** add a parser that returns the `domain_data` shape and merge it
  in `parsers/all_parsers.py`; tag `source_file` for provenance.
- **New graph edge:** add it in `graph.py._build` with a trust tier and a command
  in `_command`.

## Project Structure

HorusEye is a single installable package. The feature areas map directly to the
attack lifecycle, so the code reads the way an engagement runs:

```
horuseye/
├── cli.py            # argument parsing + orchestration (entry point)
├── parsers/          # ingest BloodHound, ldapdomaindump, CME, NetExec, Certipy
├── core/             # the analysis brain:
│   ├── attack_detector.py   # the 13 detections
│   ├── path_scorer.py       # exploitability scoring
│   ├── principals.py        # Tier-0 / noise / broad principal model
│   ├── knowledge.py         # ATT&CK + remediation + detection per finding
│   ├── graph.py             # attack-path graph → shortest route to DA
│   ├── crack.py             # accounts that are one cracked password away
│   ├── history.py           # exposure per collection
│   ├── effort.py            # effort ratings
│   ├── triage.py            # Quick Wins and finding cards
│   ├── status.py            # remediation status tracker
│   ├── diff.py              # retest diff + CI fail-gate
│   ├── finding.py           # finding schema (evidence, confidence, rule_id)
│   └── exit_codes.py        # automation exit-code taxonomy
├── engine/           # hash cracking, lateral movement, timeline, checklist, ...
├── features/         # creds manager, password spray, wordlist gen, team collab
├── reports/          # CLI, HTML, Markdown, JSON, CSV, explorer, fix script
├── ai/               # optional Claude layer + local redaction (horuseye[ai])
└── utils/            # config, dependency preflight, help
tests/                # pytest suite: 311 tests (parsers, detector, graph,
                      #   knowledge, noise, reports, diff, AI, schema,
                      #   provenance, determinism, redaction)
docs/                 # screenshots and reference material
```

Run it with the installed `horuseye` command, with `python -m horuseye`, or
straight from a clone with `python horuseye.py`.

**Try it now** on the synthetic [`examples/acme-lab`](../examples/README.md) dataset
(no collection needed). **Embed it** via the stable Python API:

```python
from horuseye import api
data = api.parse_sources(bloodhound="./bh/", domain="corp.local", dc="10.0.0.5")
result = api.analyze(data, owned=["bob@corp.local"])   # findings + paths + summary
```

## Testing

```bash
pip install -e ".[dev]"   # installs pytest
pytest -q
```

311 tests cover the BloodHound and Certipy parsers, the scorer, the full
detection engine, noise reduction, the knowledge base, the attack-path graph
(including ADCS, RBCD, SID history, LAPS/gMSA and GPO links) and remediation
options, domain exposure (checked against brute force on random domains), the
explorer's what-if (checked against the engine), report exports, the retest
diff and drift gates (end to end through the CLI), and the AI layer (with a
fake SDK — no network). A regression guard
fails if the detector ever stops emitting any of the 13 types or stops producing
CRITICAL findings. CI runs the suite plus a `--help` / `--check-deps` smoke test
on Linux and Windows (the Windows job guards the console-encoding fix).

## Roadmap

HorusEye is an **analysis** platform: it detects and ranks paths and hands
you the validated command for each. The following are tracked for future
releases:

- **Offensive execution engines.** `--auto-exploit`, `--auto-chain` and
  `--lsass-dump` currently print the method rather than executing it. Wiring
  them to live execution is a deliberate, opt-in capability change rather than
  silent behaviour.
- **AI chain-ordering.** Extend the narrative layer (shipped on the current
  model in v2.2) from per-finding narratives to full attack-chain reasoning
  over the computed graph paths.
- **Graph coverage.** ADCS ESC9/ESC10/ESC13+ (they need more than Certipy's
  summary), trusts, and
  weighted paths (by exploitation ease, not just hop count).

*Shipped in v2.2: the attack-path graph engine, the defender-facing knowledge
base, and the modernized AI layer. Shipped in v2.3: the finding evidence/
confidence schema, parser provenance, graph trust + remediation impact,
deterministic output + CI exit codes, redaction hardening, benchmarks, a public
Python API, and the interactive offline explorer. Shipped in v2.4: domain
exposure with a live what-if, route and exposure drift gates, and ADCS, RBCD,
SID history, LAPS/gMSA and GPO-link routes. Shipped in v2.5: effort, Quick Wins and
the status tracker. Shipped in v2.6: if-cracked accounts, fix scripts and exposure
history. Shipped in v3.0: the dashboard.*

Contributions and issues are welcome at the
[issue tracker](https://github.com/Omar-tamerr/HorusEye/issues).

See [CONTRIBUTING.md](../CONTRIBUTING.md) and [RELEASING.md](RELEASING.md).
