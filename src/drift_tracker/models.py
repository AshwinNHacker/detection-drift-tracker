"""
Core data models shared across the Detection Drift Tracker.

These are intentionally plain dataclasses (no ORM / pydantic dependency)
so the tool has a minimal dependency footprint and is easy to vendor
into other projects (e.g. a CI pipeline or a SOC-X style pipeline stage).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class ChangeType(str, Enum):
    ADDED = "added"
    REMOVED = "removed"
    MODIFIED = "modified"
    UNCHANGED = "unchanged"


class DriftSeverity(str, Enum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {
            DriftSeverity.NONE: 0,
            DriftSeverity.LOW: 1,
            DriftSeverity.MEDIUM: 2,
            DriftSeverity.HIGH: 3,
            DriftSeverity.CRITICAL: 4,
        }[self]


@dataclass
class Rule:
    """A parsed detection rule (Sigma-style YAML).

    `raw` keeps the original parsed dict around so the diff engine and
    report generator can inspect any vendor-specific / custom fields
    without the model needing to know about them ahead of time.
    """

    title: str
    id: Optional[str]
    description: Optional[str]
    status: Optional[str]
    level: Optional[str]
    logsource: Dict[str, Any] = field(default_factory=dict)
    detection: Dict[str, Any] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)
    falsepositives: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)
    source_path: Optional[str] = None

    @property
    def condition(self) -> str:
        return str(self.detection.get("condition", ""))

    @property
    def selections(self) -> Dict[str, Any]:
        return {k: v for k, v in self.detection.items() if k != "condition"}


@dataclass
class FieldChange:
    field_path: str
    change_type: ChangeType
    old_value: Any = None
    new_value: Any = None

    def summary(self) -> str:
        if self.change_type == ChangeType.ADDED:
            return f"+ {self.field_path}: {self.new_value!r}"
        if self.change_type == ChangeType.REMOVED:
            return f"- {self.field_path}: {self.old_value!r}"
        if self.change_type == ChangeType.MODIFIED:
            return f"~ {self.field_path}: {self.old_value!r} -> {self.new_value!r}"
        return f"= {self.field_path}: {self.old_value!r}"


@dataclass
class MatchDelta:
    """Behavioral diff: which sample events changed match status."""

    total_events: int
    matched_old: List[str] = field(default_factory=list)
    matched_new: List[str] = field(default_factory=list)
    newly_matched: List[str] = field(default_factory=list)      # missed before, caught now
    no_longer_matched: List[str] = field(default_factory=list)  # caught before, missed now (coverage loss!)
    still_matched: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)             # event ids that errored during eval

    @property
    def coverage_loss(self) -> bool:
        return len(self.no_longer_matched) > 0


@dataclass
class VersionRef:
    """Identifies where a rule version came from (a git commit, or a bare file)."""

    label: str                 # short human label (commit hash / "old" / "new")
    commit: Optional[str] = None
    date: Optional[str] = None
    author: Optional[str] = None
    message: Optional[str] = None


@dataclass
class DriftResult:
    rule_title: str
    old_ref: VersionRef
    new_ref: VersionRef
    field_changes: List[FieldChange]
    condition_changed: bool
    logsource_changed: bool
    match_delta: Optional[MatchDelta]
    severity: DriftSeverity
    score: float
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_title": self.rule_title,
            "old_ref": vars(self.old_ref),
            "new_ref": vars(self.new_ref),
            "field_changes": [
                {
                    "field_path": c.field_path,
                    "change_type": c.change_type.value,
                    "old_value": c.old_value,
                    "new_value": c.new_value,
                }
                for c in self.field_changes
            ],
            "condition_changed": self.condition_changed,
            "logsource_changed": self.logsource_changed,
            "match_delta": None
            if self.match_delta is None
            else {
                "total_events": self.match_delta.total_events,
                "matched_old": self.match_delta.matched_old,
                "matched_new": self.match_delta.matched_new,
                "newly_matched": self.match_delta.newly_matched,
                "no_longer_matched": self.match_delta.no_longer_matched,
                "still_matched": self.match_delta.still_matched,
                "errors": self.match_delta.errors,
            },
            "severity": self.severity.value,
            "score": self.score,
            "notes": self.notes,
        }
