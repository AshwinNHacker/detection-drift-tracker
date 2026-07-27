# Contributing

Thanks for considering a contribution to Detection Drift Tracker.

## Getting set up

```bash
git clone https://github.com/AshwinNHacker/detection-drift-tracker.git
cd detection-drift-tracker
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

## Ways to contribute

- **New rule formats**: the `Rule` model in `models.py` is intentionally
  Sigma-shaped but generic (`logsource`, `detection`, `condition`,
  `selections`). A Suricata/Snort or YARA front-end that produces a `Rule`
  object could plug into the existing diff/simulate/score/report pipeline
  with no changes to those modules.
- **Condition grammar coverage**: `simulator.py`'s tokenizer/parser
  documents exactly what's supported. Sigma aggregation (`count()`, `near`)
  and correlation rules are explicitly out of scope today — a well-tested
  PR implementing either is very welcome.
- **Report formats**: SARIF output (for native GitHub PR annotations) or a
  Markdown summary (for PR comments) would both be valuable additions
  alongside the existing HTML/JSON output in `report.py`.
- **Bug reports**: if you find a rule that drift-tracker parses or evaluates
  incorrectly, please include the minimal rule YAML and event JSON that
  reproduces it — that turns directly into a regression test.

## Development guidelines

- Keep the runtime dependency list minimal (`PyYAML` only, by design — see
  `git_source.py` for why we shell out to `git` instead of adding GitPython).
- Every new behavior needs a test. The suite is organized by module
  (`test_parser.py`, `test_diff_engine.py`, `test_simulator.py`,
  `test_scorer.py`) plus an end-to-end test (`test_analyzer_e2e.py`) that
  exercises the full pipeline against the bundled example rules.
- Run `pytest` before opening a PR. CI runs the same suite on 3.9–3.12.
- Favor explicit, readable code over cleverness — this tool's output is
  read by defenders under time pressure; the code that produces it should
  be just as easy to reason about.

## Reporting security issues

If you find a security issue in this tool itself (as opposed to in a
detection rule it's analyzing), please open a private security advisory on
GitHub rather than a public issue.
