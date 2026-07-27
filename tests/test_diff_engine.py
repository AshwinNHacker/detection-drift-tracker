from drift_tracker.diff_engine import condition_changed, diff_rules, logsource_changed
from drift_tracker.models import ChangeType
from drift_tracker.parser import parse_rule_text

V1 = """
title: Rule
level: medium
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\powershell.exe'
  condition: selection
tags:
  - attack.execution
"""

V2_LEVEL_CHANGE = V1.replace("level: medium", "level: high")

V2_ADDED_VALUE = """
title: Rule
level: medium
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith:
      - '\\powershell.exe'
      - '\\pwsh.exe'
  condition: selection
tags:
  - attack.execution
"""

V2_CONDITION_CHANGE = V1.replace("condition: selection", "condition: not selection")

V2_LOGSOURCE_CHANGE = V1.replace("product: windows", "product: linux")


def test_no_changes_yields_empty_diff():
    rule = parse_rule_text(V1)
    changes = diff_rules(rule, rule)
    assert changes == []


def test_level_change_detected():
    old = parse_rule_text(V1)
    new = parse_rule_text(V2_LEVEL_CHANGE)
    changes = diff_rules(old, new)
    level_changes = [c for c in changes if c.field_path == "level"]
    assert len(level_changes) == 1
    assert level_changes[0].change_type == ChangeType.MODIFIED
    assert level_changes[0].old_value == "medium"
    assert level_changes[0].new_value == "high"


def test_added_selection_value_detected():
    old = parse_rule_text(V1)
    new = parse_rule_text(V2_ADDED_VALUE)
    changes = diff_rules(old, new)
    # scalar -> list widening of the same field shows up as a modification
    # of that field (the value shape changed), carrying the new list value
    relevant = [c for c in changes if c.field_path.endswith("Image|endswith")]
    assert len(relevant) == 1
    assert relevant[0].change_type == ChangeType.MODIFIED
    assert "pwsh" in str(relevant[0].new_value)


def test_condition_changed_flag():
    old = parse_rule_text(V1)
    new = parse_rule_text(V2_CONDITION_CHANGE)
    assert condition_changed(old, new) is True
    assert condition_changed(old, old) is False


def test_logsource_changed_flag():
    old = parse_rule_text(V1)
    new = parse_rule_text(V2_LOGSOURCE_CHANGE)
    assert logsource_changed(old, new) is True
    assert logsource_changed(old, old) is False
