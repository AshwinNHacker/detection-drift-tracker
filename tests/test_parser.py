import pytest

from drift_tracker.parser import RuleParseError, parse_rule_text

VALID_RULE = """
title: Test Rule
id: abc-123
level: high
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\cmd.exe'
  condition: selection
"""


def test_parse_valid_rule():
    rule = parse_rule_text(VALID_RULE)
    assert rule.title == "Test Rule"
    assert rule.id == "abc-123"
    assert rule.level == "high"
    assert rule.logsource["category"] == "process_creation"
    assert rule.condition == "selection"
    assert "selection" in rule.selections


def test_missing_title_raises():
    bad = "detection:\n  selection:\n    a: b\n  condition: selection\n"
    with pytest.raises(RuleParseError):
        parse_rule_text(bad)


def test_missing_condition_raises():
    bad = "title: X\ndetection:\n  selection:\n    a: b\n"
    with pytest.raises(RuleParseError):
        parse_rule_text(bad)


def test_missing_detection_raises():
    bad = "title: X\n"
    with pytest.raises(RuleParseError):
        parse_rule_text(bad)


def test_invalid_yaml_raises():
    with pytest.raises(RuleParseError):
        parse_rule_text("title: [unterminated")


def test_defaults_are_populated():
    rule = parse_rule_text(VALID_RULE)
    assert rule.tags == []
    assert rule.falsepositives == []
    assert rule.references == []
