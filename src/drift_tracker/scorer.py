"""
Drift scoring: turns field-level + behavioral diffs into a single
0-100 score and a severity bucket, so drift can be triaged/sorted
and gated in CI (e.g. "fail build if any rule scores >= HIGH").

Weighting rationale (tuneable via ScoringWeights):
  - Behavioral coverage loss (events that used to match and no longer
    do) is the single most dangerous class of drift -- it's a rule
    silently going blind -- so it dominates the score.
  - Newly-matched events are flagged too (possible false-positive
    expansion / noisy rule) but weighted less than coverage loss.
  - Condition rewrites are weighted heavily even with no sample event
    corpus available, since boolean logic changes are a common source
    of silent breakage (e.g. 'and' typo'd to 'or').
  - Cosmetic metadata changes (description, references) contribute
    very little.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional

from .models import ChangeType, DriftSeverity, FieldChange, MatchDelta

_COSMETIC_FIELDS = {"description", "references", "falsepositives"}
_METADATA_FIELDS = {"status", "level", "tags", "id"}


@dataclass
class ScoringWeights:
    coverage_loss_max: float = 45.0
    new_match_max: float = 15.0
    condition_change: float = 20.0
    logsource_change: float = 15.0
    selection_field_change_each: float = 4.0
    selection_field_change_max: float = 20.0
    metadata_change_each: float = 2.0
    metadata_change_max: float = 8.0
    cosmetic_change_each: float = 0.5
    cosmetic_change_max: float = 3.0
    eval_error_penalty: float = 10.0


def _bucket(score: float) -> DriftSeverity:
    if score <= 0:
        return DriftSeverity.NONE
    if score < 15:
        return DriftSeverity.LOW
    if score < 40:
        return DriftSeverity.MEDIUM
    if score < 70:
        return DriftSeverity.HIGH
    return DriftSeverity.CRITICAL


def score_drift(
    field_changes: List[FieldChange],
    condition_changed: bool,
    logsource_changed: bool,
    match_delta: Optional[MatchDelta],
    weights: ScoringWeights = ScoringWeights(),
) -> tuple[float, DriftSeverity, List[str]]:
    score = 0.0
    notes: List[str] = []

    if condition_changed:
        score += weights.condition_change
        notes.append("Detection condition logic changed.")

    if logsource_changed:
        score += weights.logsource_change
        notes.append("Logsource (product/service/category) changed -- rule may target a different data source.")

    selection_changes = 0
    metadata_changes = 0
    cosmetic_changes = 0
    for c in field_changes:
        if c.change_type == ChangeType.UNCHANGED:
            continue
        top = c.field_path.split(".", 1)[0].split("[", 1)[0]
        if top == "detection":
            if c.field_path.strip() in ("detection.condition",):
                continue  # already accounted for via condition_changed
            selection_changes += 1
        elif top in _METADATA_FIELDS:
            metadata_changes += 1
        elif top in _COSMETIC_FIELDS:
            cosmetic_changes += 1

    if selection_changes:
        add = min(selection_changes * weights.selection_field_change_each, weights.selection_field_change_max)
        score += add
        notes.append(f"{selection_changes} selection field value(s) added/removed/modified.")

    if metadata_changes:
        add = min(metadata_changes * weights.metadata_change_each, weights.metadata_change_max)
        score += add
        notes.append(f"{metadata_changes} metadata field(s) changed (level/status/tags/id).")

    if cosmetic_changes:
        add = min(cosmetic_changes * weights.cosmetic_change_each, weights.cosmetic_change_max)
        score += add

    if match_delta is not None:
        total = max(match_delta.total_events, 1)
        loss_ratio = len(match_delta.no_longer_matched) / total
        gain_ratio = len(match_delta.newly_matched) / total

        loss_score = min(loss_ratio * 4, 1.0) * weights.coverage_loss_max
        gain_score = min(gain_ratio * 4, 1.0) * weights.new_match_max
        score += loss_score + gain_score

        if match_delta.no_longer_matched:
            notes.append(
                f"COVERAGE LOSS: {len(match_delta.no_longer_matched)}/{total} sample event(s) "
                f"that used to match no longer do."
            )
        if match_delta.newly_matched:
            notes.append(
                f"{len(match_delta.newly_matched)}/{total} sample event(s) now match that didn't before "
                f"(possible expanded coverage or new false positives)."
            )
        if match_delta.errors:
            score += min(len(match_delta.errors) * weights.eval_error_penalty, 30.0)
            notes.append(f"{len(match_delta.errors)} evaluation error(s) during simulation -- see details.")

    score = max(0.0, min(100.0, score))
    return score, _bucket(score), notes
