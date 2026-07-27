"""
High-level orchestration: given two rule versions (and optionally a
sample event corpus), produce a full DriftResult. Also drives the
multi-version "history" walk across a git log.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from . import diff_engine, git_source, scorer
from .models import DriftResult, DriftSeverity, MatchDelta, Rule, VersionRef
from .parser import parse_rule_text
from .simulator import ConditionError, compute_match_delta


def load_events(path: Optional[str]) -> List[Dict[str, Any]]:
    if not path:
        return []
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict) and "events" in data:
        data = data["events"]
    if not isinstance(data, list):
        raise ValueError("Events file must be a JSON list of event objects (or {'events': [...]})")
    return data


def analyze_pair(
    old_rule: Rule,
    new_rule: Rule,
    old_ref: VersionRef,
    new_ref: VersionRef,
    events: Optional[List[Dict[str, Any]]] = None,
) -> DriftResult:
    field_changes = diff_engine.diff_rules(old_rule, new_rule)
    cond_changed = diff_engine.condition_changed(old_rule, new_rule)
    ls_changed = diff_engine.logsource_changed(old_rule, new_rule)

    match_delta: Optional[MatchDelta] = None
    if events:
        try:
            match_delta = compute_match_delta(old_rule, new_rule, events)
        except ConditionError as e:
            match_delta = MatchDelta(total_events=len(events), errors=[str(e)])

    score, severity, notes = scorer.score_drift(field_changes, cond_changed, ls_changed, match_delta)

    return DriftResult(
        rule_title=new_rule.title or old_rule.title,
        old_ref=old_ref,
        new_ref=new_ref,
        field_changes=field_changes,
        condition_changed=cond_changed,
        logsource_changed=ls_changed,
        match_delta=match_delta,
        severity=severity,
        score=score,
        notes=notes,
    )


def analyze_files(
    old_path: str,
    new_path: str,
    events_path: Optional[str] = None,
) -> DriftResult:
    with open(old_path, encoding="utf-8") as f:
        old_rule = parse_rule_text(f.read(), source_path=old_path)
    with open(new_path, encoding="utf-8") as f:
        new_rule = parse_rule_text(f.read(), source_path=new_path)
    events = load_events(events_path)
    return analyze_pair(
        old_rule,
        new_rule,
        VersionRef(label="old", commit=None, date=None, author=None, message=old_path),
        VersionRef(label="new", commit=None, date=None, author=None, message=new_path),
        events,
    )


def analyze_history(
    repo: str,
    rule_path: str,
    events_path: Optional[str] = None,
    max_count: int = 100,
) -> List[DriftResult]:
    """Walk every commit that touched `rule_path` and diff each version
    against the one immediately before it."""
    commits = git_source.list_commits_for_file(repo, rule_path, max_count=max_count)
    if len(commits) < 2:
        raise ValueError(
            f"Need at least 2 commits touching '{rule_path}' to compute drift; found {len(commits)}."
        )

    events = load_events(events_path)
    results: List[DriftResult] = []

    prev_commit = commits[0]
    prev_rule = parse_rule_text(
        git_source.read_file_at_commit(repo, prev_commit.commit, rule_path),
        source_path=f"{rule_path}@{prev_commit.commit[:8]}",
    )

    for commit in commits[1:]:
        text = git_source.read_file_at_commit(repo, commit.commit, rule_path)
        rule = parse_rule_text(text, source_path=f"{rule_path}@{commit.commit[:8]}")
        result = analyze_pair(
            prev_rule,
            rule,
            git_source.to_version_ref(prev_commit),
            git_source.to_version_ref(commit),
            events,
        )
        results.append(result)
        prev_commit, prev_rule = commit, rule

    return results
