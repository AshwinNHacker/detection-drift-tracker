"""
CLI entry point for the Detection Drift Tracker.

Usage:
    drift-tracker diff --old rule_v1.yml --new rule_v2.yml \\
        [--events events.json] [--html report.html] [--json report.json]

    drift-tracker history --repo /path/to/rules-repo --rule-path sigma/proc_creation/x.yml \\
        [--events events.json] [--html report.html] [--json report.json] [--max-count 100]

    drift-tracker demo [--html report.html] [--json report.json]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .analyzer import analyze_files, analyze_history
from .models import DriftResult, DriftSeverity
from .report import generate_html_report, generate_json_report

_SEVERITY_EXIT = {
    DriftSeverity.NONE: 0,
    DriftSeverity.LOW: 0,
    DriftSeverity.MEDIUM: 0,
    DriftSeverity.HIGH: 1,
    DriftSeverity.CRITICAL: 2,
}


def _print_summary(results: List[DriftResult]) -> None:
    for r in results:
        old_label = r.old_ref.commit[:8] if r.old_ref.commit else r.old_ref.label
        new_label = r.new_ref.commit[:8] if r.new_ref.commit else r.new_ref.label
        print(f"\n=== {r.rule_title} :: {old_label} -> {new_label} ===")
        print(f"  Severity: {r.severity.value.upper()}   Score: {r.score:.1f}/100")
        if r.match_delta:
            md = r.match_delta
            print(
                f"  Behavioral: {len(md.no_longer_matched)} lost, "
                f"{len(md.newly_matched)} gained, {len(md.still_matched)} stable "
                f"(of {md.total_events} sample events)"
            )
        if r.notes:
            for n in r.notes:
                print(f"  - {n}")
        if not r.notes and not r.field_changes:
            print("  No drift detected.")


def _write_outputs(results: List[DriftResult], html_path: Optional[str], json_path: Optional[str], title: str) -> None:
    if html_path:
        Path(html_path).write_text(generate_html_report(results, title=title), encoding="utf-8")
        print(f"\nHTML report written to {html_path}")
    if json_path:
        Path(json_path).write_text(generate_json_report(results), encoding="utf-8")
        print(f"JSON report written to {json_path}")


def _max_severity_exit_code(results: List[DriftResult]) -> int:
    if not results:
        return 0
    worst = max(results, key=lambda r: r.severity.rank)
    return _SEVERITY_EXIT[worst.severity]


def _cmd_diff(args: argparse.Namespace) -> int:
    result = analyze_files(args.old, args.new, events_path=args.events)
    _print_summary([result])
    _write_outputs([result], args.html, args.json, title=f"Drift Report: {result.rule_title}")
    return _max_severity_exit_code([result])


def _cmd_history(args: argparse.Namespace) -> int:
    results = analyze_history(args.repo, args.rule_path, events_path=args.events, max_count=args.max_count)
    _print_summary(results)
    title = f"Drift History: {args.rule_path}"
    _write_outputs(results, args.html, args.json, title=title)
    return _max_severity_exit_code(results)


def _cmd_demo(args: argparse.Namespace) -> int:
    """Runs the bundled example rules/events so users can see output immediately."""
    here = Path(__file__).resolve().parent.parent.parent  # project root
    examples = here / "examples"
    old_path = examples / "rules" / "suspicious_powershell_v1.yml"
    new_path = examples / "rules" / "suspicious_powershell_v2.yml"
    events_path = examples / "sample_events" / "events.json"

    if not old_path.exists():
        print(f"Demo files not found under {examples}. Run from the project root.", file=sys.stderr)
        return 3

    result = analyze_files(str(old_path), str(new_path), events_path=str(events_path))
    _print_summary([result])
    html_out = args.html or "demo_report.html"
    json_out = args.json
    _write_outputs([result], html_out, json_out, title="Demo: suspicious_powershell drift")
    return _max_severity_exit_code([result])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="drift-tracker",
        description="Diff detection rule behavior across software/content updates.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_diff = sub.add_parser("diff", help="Diff two rule files directly.")
    p_diff.add_argument("--old", required=True, help="Path to the OLD rule YAML.")
    p_diff.add_argument("--new", required=True, help="Path to the NEW rule YAML.")
    p_diff.add_argument("--events", help="Path to a JSON sample-event corpus for behavioral diffing.")
    p_diff.add_argument("--html", help="Path to write an HTML report.")
    p_diff.add_argument("--json", help="Path to write a JSON report.")
    p_diff.set_defaults(func=_cmd_diff)

    p_hist = sub.add_parser("history", help="Walk a rule file's git history and diff each version transition.")
    p_hist.add_argument("--repo", required=True, help="Path to the git repository.")
    p_hist.add_argument("--rule-path", required=True, help="Path to the rule file, relative to the repo root.")
    p_hist.add_argument("--events", help="Path to a JSON sample-event corpus for behavioral diffing.")
    p_hist.add_argument("--max-count", type=int, default=100, help="Max commits to walk (default 100).")
    p_hist.add_argument("--html", help="Path to write an HTML report.")
    p_hist.add_argument("--json", help="Path to write a JSON report.")
    p_hist.set_defaults(func=_cmd_history)

    p_demo = sub.add_parser("demo", help="Run the bundled example rules and generate a sample report.")
    p_demo.add_argument("--html", help="Path to write an HTML report (default: demo_report.html).")
    p_demo.add_argument("--json", help="Path to write a JSON report.")
    p_demo.set_defaults(func=_cmd_demo)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Exception as e:  # noqa: BLE001 - CLI boundary, want a clean message not a traceback
        print(f"Error: {e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
