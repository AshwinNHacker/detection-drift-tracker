"""
Semantic (field-aware) diff between two rule versions.

Unlike a raw text diff, this walks the parsed structure so that
whitespace / key-ordering changes in the YAML don't register as
drift, while meaningful changes (a value added to a selection list,
a condition rewritten, a logsource swapped) are reported per-field.
"""

from __future__ import annotations

from typing import Any, Dict, List

from .models import ChangeType, FieldChange, Rule


def _diff_dict(old: Dict[str, Any], new: Dict[str, Any], prefix: str) -> List[FieldChange]:
    changes: List[FieldChange] = []
    keys = sorted(set(old.keys()) | set(new.keys()))
    for key in keys:
        path = f"{prefix}.{key}" if prefix else key
        in_old, in_new = key in old, key in new
        if in_old and not in_new:
            changes.append(FieldChange(path, ChangeType.REMOVED, old_value=old[key]))
        elif in_new and not in_old:
            changes.append(FieldChange(path, ChangeType.ADDED, new_value=new[key]))
        else:
            ov, nv = old[key], new[key]
            if isinstance(ov, dict) and isinstance(nv, dict):
                changes.extend(_diff_dict(ov, nv, path))
            elif isinstance(ov, list) and isinstance(nv, list):
                changes.extend(_diff_list(ov, nv, path))
            elif ov != nv:
                changes.append(FieldChange(path, ChangeType.MODIFIED, old_value=ov, new_value=nv))
    return changes


def _diff_list(old: List[Any], new: List[Any], prefix: str) -> List[FieldChange]:
    """Lists in Sigma selections are OR groups / value sets -- treat as sets
    of items added/removed rather than positional diffs, since order is
    not semantically meaningful for detection behavior."""
    changes: List[FieldChange] = []

    def _hashable(x):
        if isinstance(x, dict):
            return tuple(sorted((k, _hashable(v)) for k, v in x.items()))
        if isinstance(x, list):
            return tuple(_hashable(v) for v in x)
        return x

    old_map = {_hashable(v): v for v in old}
    new_map = {_hashable(v): v for v in new}

    for k, v in old_map.items():
        if k not in new_map:
            changes.append(FieldChange(f"{prefix}[]", ChangeType.REMOVED, old_value=v))
    for k, v in new_map.items():
        if k not in old_map:
            changes.append(FieldChange(f"{prefix}[]", ChangeType.ADDED, new_value=v))
    return changes


def diff_rules(old_rule: Rule, new_rule: Rule) -> List[FieldChange]:
    changes: List[FieldChange] = []

    # top-level scalar metadata
    for field_name in ("title", "id", "status", "level", "description"):
        ov, nv = getattr(old_rule, field_name), getattr(new_rule, field_name)
        if ov != nv:
            changes.append(FieldChange(field_name, ChangeType.MODIFIED, old_value=ov, new_value=nv))

    changes.extend(_diff_list(old_rule.tags, new_rule.tags, "tags"))
    changes.extend(_diff_list(old_rule.falsepositives, new_rule.falsepositives, "falsepositives"))
    changes.extend(_diff_list(old_rule.references, new_rule.references, "references"))

    changes.extend(_diff_dict(old_rule.logsource, new_rule.logsource, "logsource"))
    changes.extend(_diff_dict(old_rule.detection, new_rule.detection, "detection"))

    return changes


def condition_changed(old_rule: Rule, new_rule: Rule) -> bool:
    return old_rule.condition.strip() != new_rule.condition.strip()


def logsource_changed(old_rule: Rule, new_rule: Rule) -> bool:
    return old_rule.logsource != new_rule.logsource
