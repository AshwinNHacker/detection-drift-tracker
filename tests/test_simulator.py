import pytest

from drift_tracker.parser import parse_rule_text
from drift_tracker.simulator import ConditionError, RuleEvaluator, compute_match_delta

BASIC_RULE = """
title: Basic AND
detection:
  selection_a:
    Image|endswith: '\\powershell.exe'
  selection_b:
    CommandLine|contains: '-enc'
  condition: selection_a and selection_b
"""

OR_RULE = """
title: Basic OR
detection:
  selection_a:
    Image|endswith: '\\powershell.exe'
  selection_b:
    Image|endswith: '\\pwsh.exe'
  condition: selection_a or selection_b
"""

NOT_RULE = """
title: Not rule
detection:
  selection_a:
    Image|endswith: '\\powershell.exe'
  filter_signed:
    Signed: 'true'
  condition: selection_a and not filter_signed
"""

ONE_OF_THEM_RULE = """
title: One of them
detection:
  sel_1:
    a: x
  sel_2:
    b: y
  condition: 1 of them
"""

ALL_OF_PATTERN_RULE = """
title: All of pattern
detection:
  win_a:
    a: x
  win_b:
    b: y
  other:
    c: z
  condition: all of win_*
"""

WILDCARD_RULE = """
title: Wildcard
detection:
  selection:
    CommandLine|contains:
      - '-nop'
      - '-w hidden'
  condition: selection
"""

ALL_MODIFIER_RULE = """
title: All modifier
detection:
  selection:
    CommandLine|contains|all:
      - '-nop'
      - '-w hidden'
  condition: selection
"""


def test_and_condition_true():
    rule = parse_rule_text(BASIC_RULE)
    ev = RuleEvaluator(rule)
    assert ev.evaluate({"Image": r"C:\powershell.exe", "CommandLine": "powershell -enc AAA"}) is True


def test_and_condition_false_missing_field():
    rule = parse_rule_text(BASIC_RULE)
    ev = RuleEvaluator(rule)
    assert ev.evaluate({"Image": r"C:\powershell.exe", "CommandLine": "powershell -File foo.ps1"}) is False


def test_or_condition():
    rule = parse_rule_text(OR_RULE)
    ev = RuleEvaluator(rule)
    assert ev.evaluate({"Image": r"C:\pwsh.exe"}) is True
    assert ev.evaluate({"Image": r"C:\cmd.exe"}) is False


def test_not_condition():
    rule = parse_rule_text(NOT_RULE)
    ev = RuleEvaluator(rule)
    assert ev.evaluate({"Image": r"C:\powershell.exe", "Signed": "false"}) is True
    assert ev.evaluate({"Image": r"C:\powershell.exe", "Signed": "true"}) is False


def test_one_of_them():
    rule = parse_rule_text(ONE_OF_THEM_RULE)
    ev = RuleEvaluator(rule)
    assert ev.evaluate({"a": "x"}) is True
    assert ev.evaluate({"b": "y"}) is True
    assert ev.evaluate({"a": "nope", "b": "nope"}) is False


def test_all_of_pattern():
    rule = parse_rule_text(ALL_OF_PATTERN_RULE)
    ev = RuleEvaluator(rule)
    assert ev.evaluate({"a": "x", "b": "y", "c": "irrelevant"}) is True
    assert ev.evaluate({"a": "x", "b": "nope", "c": "z"}) is False


def test_wildcard_or_list_value():
    rule = parse_rule_text(WILDCARD_RULE)
    ev = RuleEvaluator(rule)
    assert ev.evaluate({"CommandLine": "foo -nop bar"}) is True
    assert ev.evaluate({"CommandLine": "foo -w hidden bar"}) is True
    assert ev.evaluate({"CommandLine": "foo bar"}) is False


def test_all_modifier_requires_every_value():
    rule = parse_rule_text(ALL_MODIFIER_RULE)
    ev = RuleEvaluator(rule)
    assert ev.evaluate({"CommandLine": "-nop -w hidden -c whoami"}) is True
    assert ev.evaluate({"CommandLine": "-nop -c whoami"}) is False


def test_unknown_selection_reference_raises():
    bad = """
    title: bad
    detection:
      selection_a:
        a: b
      condition: selection_b
    """
    rule = parse_rule_text(bad)
    with pytest.raises(ConditionError):
        RuleEvaluator(rule)


def test_compute_match_delta_categorizes_events():
    old_rule = parse_rule_text(BASIC_RULE)
    # "new" rule loosens condition to OR, so more events should now match
    new_rule = parse_rule_text(BASIC_RULE.replace("selection_a and selection_b", "selection_a or selection_b"))

    events = [
        {"_id": "1", "Image": r"C:\powershell.exe", "CommandLine": "powershell -enc AAA"},  # matches both
        {"_id": "2", "Image": r"C:\powershell.exe", "CommandLine": "powershell -File x.ps1"},  # only new (OR)
        {"_id": "3", "Image": r"C:\cmd.exe", "CommandLine": "cmd /c dir"},  # matches neither
    ]
    delta = compute_match_delta(old_rule, new_rule, events)
    assert delta.still_matched == ["1"]
    assert delta.newly_matched == ["2"]
    assert delta.no_longer_matched == []
    assert delta.total_events == 3
