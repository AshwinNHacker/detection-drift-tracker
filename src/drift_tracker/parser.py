"""
Parser for Sigma-style detection rules.

We deliberately implement a *subset* of the real Sigma specification
(https://github.com/SigmaHQ/sigma-specification). The goal of this
project is drift analysis, not full spec compliance -- if you need a
fully compliant Sigma toolchain, pair this with `pySigma`. What we
support is enough to model realistic rules:

  title, id, status, level, description, references, tags,
  falsepositives, logsource: {category, product, service, ...},
  detection: { <selection name>: {field: value, ...} | [ {..}, ... ],
               condition: "<boolean expression>" }

Field modifiers supported: |contains, |startswith, |endswith, |re,
|all, |base64, |cased. Wildcards ('*') are supported in plain values.
"""

from __future__ import annotations

from typing import Any, Dict, Union

import yaml

from .models import Rule


class RuleParseError(ValueError):
    pass


def _require(d: Dict[str, Any], key: str, ctx: str) -> Any:
    if key not in d:
        raise RuleParseError(f"Rule missing required field '{key}' ({ctx})")
    return d[key]


def parse_rule_text(text: str, source_path: str | None = None) -> Rule:
    """Parse raw YAML text into a Rule object."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise RuleParseError(f"Invalid YAML in {source_path or '<string>'}: {e}") from e

    if not isinstance(data, dict):
        raise RuleParseError(f"Rule document is not a mapping: {source_path or '<string>'}")

    title = _require(data, "title", source_path or "<string>")
    detection = _require(data, "detection", source_path or "<string>")
    if "condition" not in detection:
        raise RuleParseError(
            f"Rule '{title}' has a detection block without a 'condition' key"
        )

    return Rule(
        title=title,
        id=data.get("id"),
        description=data.get("description"),
        status=data.get("status"),
        level=data.get("level"),
        logsource=data.get("logsource", {}) or {},
        detection=detection,
        tags=list(data.get("tags", []) or []),
        falsepositives=list(data.get("falsepositives", []) or []),
        references=list(data.get("references", []) or []),
        raw=data,
        source_path=source_path,
    )


def parse_rule_file(path: str) -> Rule:
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    return parse_rule_text(text, source_path=path)
