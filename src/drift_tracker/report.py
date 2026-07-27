"""
Report generation: a single self-contained HTML file (no external
assets/CDN calls -- safe to open air-gapped or attach to a ticket)
and a machine-readable JSON export for CI pipelines / SOAR ingestion.
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import List

from .models import ChangeType, DriftResult, DriftSeverity

_SEVERITY_COLOR = {
    DriftSeverity.NONE: "#4b5563",
    DriftSeverity.LOW: "#2563eb",
    DriftSeverity.MEDIUM: "#d97706",
    DriftSeverity.HIGH: "#dc2626",
    DriftSeverity.CRITICAL: "#7f1d1d",
}

_CHANGE_LABEL = {
    ChangeType.ADDED: "added",
    ChangeType.REMOVED: "removed",
    ChangeType.MODIFIED: "modified",
    ChangeType.UNCHANGED: "unchanged",
}

_CSS = """
:root { color-scheme: light dark; }
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
       margin: 0; padding: 2rem; background: #0b0f14; color: #e5e7eb; }
h1 { font-size: 1.6rem; margin-bottom: .25rem; }
.subtitle { color: #9ca3af; margin-bottom: 2rem; }
.result { border: 1px solid #1f2937; border-radius: 10px; padding: 1.25rem 1.5rem;
          margin-bottom: 1.5rem; background: #111827; }
.result-header { display: flex; align-items: center; justify-content: space-between;
                 flex-wrap: wrap; gap: .5rem; }
.result-title { font-size: 1.15rem; font-weight: 600; }
.badge { display: inline-block; padding: .2rem .7rem; border-radius: 999px;
         font-size: .78rem; font-weight: 700; text-transform: uppercase;
         letter-spacing: .04em; color: white; }
.versions { color: #9ca3af; font-size: .85rem; margin-top: .25rem; }
.score { font-size: .85rem; color: #d1d5db; margin-top: .35rem; }
table { border-collapse: collapse; width: 100%; margin-top: 1rem; font-size: .85rem; }
th, td { text-align: left; padding: .4rem .6rem; border-bottom: 1px solid #1f2937; vertical-align: top; }
th { color: #9ca3af; font-weight: 600; }
tr.added td.tag { color: #34d399; }
tr.removed td.tag { color: #f87171; }
tr.modified td.tag { color: #fbbf24; }
.notes { margin-top: 1rem; padding: .8rem 1rem; background: #0f172a; border-left: 3px solid #334155;
         border-radius: 4px; font-size: .85rem; }
.notes ul { margin: 0; padding-left: 1.2rem; }
.match-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px,1fr)); gap: .75rem;
              margin-top: 1rem; }
.match-cell { background: #0f172a; border-radius: 8px; padding: .6rem .8rem; }
.match-cell .num { font-size: 1.4rem; font-weight: 700; }
.match-cell.loss .num { color: #f87171; }
.match-cell.gain .num { color: #fbbf24; }
.match-cell.stable .num { color: #34d399; }
.match-cell .label { font-size: .75rem; color: #9ca3af; }
.event-ids { font-size: .72rem; color: #9ca3af; margin-top: .3rem; word-break: break-all; }
.summary-bar { display: flex; gap: .5rem; margin-bottom: 1.5rem; flex-wrap: wrap; }
.summary-chip { background: #111827; border: 1px solid #1f2937; border-radius: 8px; padding: .5rem .9rem;
                font-size: .8rem; }
.summary-chip b { font-size: 1.1rem; display: block; }
footer { margin-top: 2.5rem; color: #6b7280; font-size: .75rem; text-align: center; }
code { background: #0f172a; padding: .1rem .35rem; border-radius: 4px; }
"""


def _esc(v) -> str:
    return html.escape(str(v))


def _severity_badge(sev: DriftSeverity) -> str:
    color = _SEVERITY_COLOR[sev]
    return f'<span class="badge" style="background:{color}">{_esc(sev.value)}</span>'


def _field_changes_table(result: DriftResult) -> str:
    if not result.field_changes:
        return "<p><em>No field-level changes detected.</em></p>"
    rows = []
    for c in result.field_changes:
        rows.append(
            f'<tr class="{c.change_type.value}">'
            f'<td class="tag">{_esc(_CHANGE_LABEL[c.change_type])}</td>'
            f"<td><code>{_esc(c.field_path)}</code></td>"
            f"<td>{_esc(c.old_value) if c.old_value is not None else ''}</td>"
            f"<td>{_esc(c.new_value) if c.new_value is not None else ''}</td>"
            "</tr>"
        )
    return (
        "<table><thead><tr><th>Change</th><th>Field</th><th>Old</th><th>New</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _match_delta_block(result: DriftResult) -> str:
    md = result.match_delta
    if md is None:
        return "<p><em>No sample event corpus supplied -- behavioral drift not evaluated.</em></p>"

    def _ids(lst: List[str], limit: int = 15) -> str:
        shown = lst[:limit]
        extra = f" (+{len(lst) - limit} more)" if len(lst) > limit else ""
        return _esc(", ".join(shown)) + extra if shown else "&mdash;"

    err_block = ""
    if md.errors:
        err_lines = "".join(f"<li>{_esc(e)}</li>" for e in md.errors)
        err_block = f'<div class="notes"><strong>Evaluation errors</strong><ul>{err_lines}</ul></div>'

    return f"""
    <div class="match-grid">
      <div class="match-cell loss"><div class="num">{len(md.no_longer_matched)}</div>
        <div class="label">coverage lost</div>
        <div class="event-ids">{_ids(md.no_longer_matched)}</div></div>
      <div class="match-cell gain"><div class="num">{len(md.newly_matched)}</div>
        <div class="label">newly matched</div>
        <div class="event-ids">{_ids(md.newly_matched)}</div></div>
      <div class="match-cell stable"><div class="num">{len(md.still_matched)}</div>
        <div class="label">still matched</div>
        <div class="event-ids">{_ids(md.still_matched)}</div></div>
      <div class="match-cell"><div class="num">{md.total_events}</div>
        <div class="label">total sample events</div></div>
    </div>
    {err_block}
    """


def _result_block(result: DriftResult) -> str:
    old_label = result.old_ref.commit[:8] if result.old_ref.commit else result.old_ref.label
    new_label = result.new_ref.commit[:8] if result.new_ref.commit else result.new_ref.label
    version_line = f"{_esc(old_label)} &rarr; {_esc(new_label)}"
    if result.old_ref.date or result.new_ref.date:
        version_line += f'  <span style="opacity:.7">({_esc(result.old_ref.date or "?")} &rarr; {_esc(result.new_ref.date or "?")})</span>'

    notes_html = ""
    if result.notes:
        items = "".join(f"<li>{_esc(n)}</li>" for n in result.notes)
        notes_html = f'<div class="notes"><strong>Analysis notes</strong><ul>{items}</ul></div>'

    return f"""
    <div class="result">
      <div class="result-header">
        <div class="result-title">{_esc(result.rule_title)}</div>
        {_severity_badge(result.severity)}
      </div>
      <div class="versions">{version_line}</div>
      <div class="score">Drift score: <b>{result.score:.1f}</b> / 100</div>
      {notes_html}
      <h4 style="margin-bottom:.25rem;">Behavioral drift (sample event corpus)</h4>
      {_match_delta_block(result)}
      <h4 style="margin-bottom:.25rem;margin-top:1.25rem;">Field-level changes</h4>
      {_field_changes_table(result)}
    </div>
    """


def generate_html_report(results: List[DriftResult], title: str = "Detection Drift Report") -> str:
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    sev_counts = {s: 0 for s in DriftSeverity}
    for r in results:
        sev_counts[r.severity] += 1

    chips = "".join(
        f'<div class="summary-chip"><b>{sev_counts[s]}</b>{s.value}</div>' for s in DriftSeverity
    )

    body = "".join(_result_block(r) for r in results) or "<p><em>No drift results to display.</em></p>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{_esc(title)}</title>
<style>{_CSS}</style>
</head>
<body>
  <h1>{_esc(title)}</h1>
  <div class="subtitle">Generated {generated} &middot; {len(results)} version transition(s) analyzed</div>
  <div class="summary-bar">{chips}</div>
  {body}
  <footer>Detection Drift Tracker &middot; github.com/AshwinNHacker/detection-drift-tracker</footer>
</body>
</html>"""


def generate_json_report(results: List[DriftResult]) -> str:
    return json.dumps([r.to_dict() for r in results], indent=2, default=str)
