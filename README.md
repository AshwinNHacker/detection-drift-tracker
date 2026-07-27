# Detection Drift Tracker

**Diffs detection rule behavior across software/content updates — field-level *and* behavioral.**

Detection rules (Sigma, SIEM correlation rules, EDR content) drift silently all the
time: a vendor renames a binary, a "cleanup" commit narrows a `contains` match, a
condition gets refactored and the boolean logic subtly changes. A plain `git diff`
on the YAML tells you *something* changed. It does not tell you **what the rule
now catches that it didn't before — or, worse, what it used to catch and no longer does.**

Detection Drift Tracker answers that question by:

1. **Parsing** each rule version (Sigma-style YAML) into a structured model.
2. **Diffing fields semantically** — added/removed/modified selections, condition
   changes, logsource changes — ignoring cosmetic YAML noise (key order, whitespace).
3. **Simulating both rule versions against a sample event corpus** and diffing the
   *match results*: which events newly match, which no longer match (coverage
   loss), and which are stable.
4. **Scoring the drift** 0–100 with a severity bucket (`none`/`low`/`medium`/`high`/`critical`),
   weighted so silent coverage loss dominates the score — because a rule that
   stops firing is far more dangerous than one that gets noisier.
5. **Reporting** as a self-contained HTML file (no CDN calls, safe offline) and
   as JSON for CI gating / SOAR ingestion.

It can diff two files directly, or walk a rule's entire **git history** and
report drift at every commit transition — so you can point it at your Sigma
fork or internal detection-as-code repo and get a full drift timeline.

```
$ drift-tracker diff --old rule_v1.yml --new rule_v2.yml --events events.json

=== Suspicious PowerShell Encoded Command Execution :: old -> new ===
  Severity: CRITICAL   Score: 75.7/100
  Behavioral: 1 lost, 2 gained, 1 stable (of 7 sample events)
  - Detection condition logic changed.
  - 3 selection field value(s) added/removed/modified.
  - 1 metadata field(s) changed (level/status/tags/id).
  - COVERAGE LOSS: 1/7 sample event(s) that used to match no longer do.
  - 2/7 sample event(s) now match that didn't before (possible expanded coverage or new false positives).
```

---

## Why this matters

Most detection-drift discovery today happens the hard way: an incident
responder notices a rule *should* have fired and didn't, and traces it back to
a content update from months ago. This tool moves that discovery left — into
code review / CI — by running the actual rule logic against representative
telemetry on every change, not just eyeballing a text diff.

Typical places this plugs in:

- **Pre-merge CI check** on a detection-as-double repo: fail the build (or
  require sign-off) if any rule change scores `HIGH`/`CRITICAL`.
- **Post-update SOC audit**: after a SIEM/EDR content pack update, diff the
  vendor's old and new rule export to see what silently changed.
- **Detection engineering QA**: pair with a growing regression corpus of
  real (sanitized) attack telemetry and benign noise, and treat it like a
  unit test suite for your detections.

---

## Installation

```bash
git clone https://github.com/AshwinNHacker/detection-drift-tracker.git
cd detection-drift-tracker
pip install -e .
```

Requires Python 3.9+. The only runtime dependency is `PyYAML`.

For development (tests):

```bash
pip install -e ".[dev]"
pytest
```

---

## Usage

### 1. Diff two rule files directly

```bash
drift-tracker diff \
  --old path/to/rule_v1.yml \
  --new path/to/rule_v2.yml \
  --events path/to/sample_events.json \
  --html report.html \
  --json report.json
```

`--events` is optional — omit it to get field-level diffing only (no behavioral
simulation). See [`examples/sample_events/events.json`](examples/sample_events/events.json)
for the expected shape: a JSON list of flat event objects (or `{"events": [...]}`),
each ideally carrying an `_id` key for readable reporting.

### 2. Walk a rule's git history

```bash
drift-tracker history \
  --repo /path/to/rules-repo \
  --rule-path sigma/windows/process_creation/proc_creation_win_powershell_enc.yml \
  --events path/to/sample_events.json \
  --html history_report.html
```

This finds every commit that touched the given file (`git log --follow`) and
diffs each version against the one immediately before it, so you get a full
timeline of drift events, not just a before/after snapshot.

### 3. Run the bundled demo

```bash
drift-tracker demo --html demo_report.html
```

Runs the included example rule pair (see below) and opens straight into a
report — the fastest way to see the tool in action.

### Exit codes (for CI gating)

| Worst severity across all results | Exit code |
|---|---|
| none / low / medium | `0` |
| high | `1` |
| critical | `2` |

Wire this into a CI job:

```yaml
- name: Check detection rule drift
  run: drift-tracker diff --old rules/old/x.yml --new rules/new/x.yml --events tests/events.json
```

A non-zero exit fails the job on high/critical drift.

---

## The example bundled with this repo

[`examples/rules/suspicious_powershell_v1.yml`](examples/rules/suspicious_powershell_v1.yml) and
[`suspicious_powershell_v2.yml`](examples/rules/suspicious_powershell_v2.yml) model a
realistic content refactor:

- **Added** `pwsh.exe` (PowerShell 7+) to the process match — genuinely widens coverage.
- **Narrowed** the encoded-command match from `-enc` (bare substring) to `-enc `
  (requires a trailing space) under the assumption it was "the same as before,
  just cleaner." In practice this silently stops matching the full
  `-EncodedCommand` spelling, which analysts and malware both still use.
- **Added** a new `-nop -w hidden` selection, and rewrote the condition from a
  simple `and` into a mixed `and`/`or`/`1 of` expression.

Run `drift-tracker demo` and you'll see exactly this: one event that used to
match no longer does (coverage loss), two new events now match (the pwsh.exe
widening), and the overall change is scored `CRITICAL` — correctly, because a
silent detection gap slipped in alongside a genuine improvement.

---

## How rule matching works (and its limits)

This project implements a **practical subset** of the
[Sigma specification](https://github.com/SigmaHQ/sigma-specification) — enough
to model realistic detection logic, not a certified, fully spec-compliant
Sigma engine. If you need complete Sigma compliance (all backends, all
modifiers, aggregation functions like `count()`/`near`), pair this tool with
[`pySigma`](https://github.com/SigmaHQ/pySigma) for the conversion step and
use Detection Drift Tracker for the drift/regression layer on top.

Supported:
- `and` / `or` / `not` / parentheses in conditions
- `1 of <selection>` / `all of <selection>`
- `1 of them` / `all of them`
- `1 of <prefix>*` / `all of <prefix>*` wildcard selection groups
- Field modifiers: `contains`, `startswith`, `endswith`, `re`, `all`, `base64`, `cased`
- Wildcards (`*`, `?`) in plain field values
- List values as OR groups; list of selection-maps as OR groups

Not supported (yet — see [Roadmap](#roadmap)):
- Sigma aggregation conditions (`count() by ... > N`, `near`)
- Correlation rules (Sigma's newer multi-rule correlation spec)
- Field-to-field comparisons (`|fieldref`)

---

## Architecture

```
                ┌──────────────┐
  rule v1 ────▶ │              │
                │   parser.py  │  Sigma-style YAML → Rule model
  rule v2 ────▶ │              │
                └──────┬───────┘
                       │
        ┌──────────────┼────────────────────┐
        ▼                                    ▼
┌────────────────┐                 ┌──────────────────┐
│  diff_engine.py │                 │   simulator.py    │
│  field-level     │                 │  compiles condition│
│  semantic diff   │                 │  runs vs sample     │
└────────┬────────┘                 │  event corpus       │
         │                          └─────────┬──────────┘
         │        field changes                │ match delta
         └───────────────┬─────────────────────┘
                          ▼
                  ┌───────────────┐
                  │   scorer.py    │  0-100 drift score + severity
                  └───────┬───────┘
                          ▼
                  ┌───────────────┐
                  │   report.py    │  HTML (self-contained) + JSON
                  └───────────────┘

  git_source.py pulls historical file versions from a repo and feeds
  pairs of Rule objects through the same pipeline (see analyzer.py).
```

See [`docs/architecture.md`](docs/architecture.md) for a deeper walkthrough of
each module and the scoring rationale.

---

## Project layout

```
detection-drift-tracker/
├── src/drift_tracker/
│   ├── models.py        # Rule, FieldChange, MatchDelta, DriftResult dataclasses
│   ├── parser.py        # Sigma-style YAML → Rule
│   ├── diff_engine.py   # semantic field-level diff
│   ├── simulator.py     # condition tokenizer/parser + event matching
│   ├── scorer.py        # drift scoring + severity buckets
│   ├── git_source.py    # git history retrieval (subprocess, no GitPython dep)
│   ├── analyzer.py      # orchestration (diff + simulate + score)
│   ├── report.py        # HTML / JSON report generation
│   └── cli.py            # `drift-tracker` command-line entry point
├── examples/
│   ├── rules/            # example v1/v2 rule pair used by `demo` and tests
│   └── sample_events/    # example event corpus
├── tests/                 # pytest suite (parser, diff, simulator, scorer, e2e)
├── docs/architecture.md
└── .github/workflows/ci.yml
```

---

## Roadmap

- [ ] Support Sigma `count()`/aggregation and correlation-rule drift
- [ ] Pluggable rule formats (Suricata/Snort, YARA) behind the same `Rule` model
- [ ] Markdown/SARIF report output for GitHub PR annotations
- [ ] Historical trend view (drift score over time per rule, across a whole repo)
- [ ] Optional integration with `pySigma` for full-spec condition evaluation

Contributions welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
