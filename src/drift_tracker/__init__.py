"""
Detection Drift Tracker
========================

Diffs detection rule behavior (Sigma-style rules) across software /
content updates -- both at the field level (what changed in the
YAML) and behaviorally (what the rule actually matches, before and
after, against a sample event corpus).

Public API:
    from drift_tracker.parser import parse_rule_file, parse_rule_text
    from drift_tracker.analyzer import analyze_files, analyze_history, analyze_pair
    from drift_tracker.report import generate_html_report, generate_json_report
"""

__version__ = "1.0.0"

from .models import (  # noqa: F401
    ChangeType,
    DriftResult,
    DriftSeverity,
    FieldChange,
    MatchDelta,
    Rule,
    VersionRef,
)
