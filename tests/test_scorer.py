from drift_tracker.models import ChangeType, DriftSeverity, FieldChange, MatchDelta
from drift_tracker.scorer import score_drift


def test_no_changes_scores_zero_none():
    score, severity, notes = score_drift([], False, False, None)
    assert score == 0.0
    assert severity == DriftSeverity.NONE


def test_condition_change_alone_is_medium_ish():
    score, severity, notes = score_drift([], True, False, None)
    assert score == 20.0
    assert severity in (DriftSeverity.MEDIUM, DriftSeverity.LOW)
    assert any("condition" in n.lower() for n in notes)


def test_coverage_loss_dominates_score():
    md = MatchDelta(total_events=10, no_longer_matched=["1", "2", "3", "4", "5"])
    score, severity, notes = score_drift([], False, False, md)
    assert score > 30
    assert severity.rank >= DriftSeverity.MEDIUM.rank
    assert any("coverage loss" in n.lower() for n in notes)


def test_severity_buckets_are_monotonic():
    thresholds = []
    for loss_count in (0, 1, 3, 6, 10):
        md = MatchDelta(total_events=10, no_longer_matched=[str(i) for i in range(loss_count)])
        score, severity, _ = score_drift([], False, False, md)
        thresholds.append((score, severity.rank))
    scores = [t[0] for t in thresholds]
    assert scores == sorted(scores)  # monotonically non-decreasing


def test_full_severity_at_total_coverage_loss_and_condition_change():
    md = MatchDelta(total_events=4, no_longer_matched=["1", "2", "3", "4"])
    field_changes = [FieldChange("detection.selection", ChangeType.MODIFIED, old_value="a", new_value="b")]
    score, severity, notes = score_drift(field_changes, True, True, md)
    assert severity == DriftSeverity.CRITICAL
    assert score >= 70
