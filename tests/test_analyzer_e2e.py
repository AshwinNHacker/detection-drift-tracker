from pathlib import Path

from drift_tracker.analyzer import analyze_files
from drift_tracker.models import DriftSeverity
from drift_tracker.report import generate_html_report, generate_json_report

ROOT = Path(__file__).resolve().parent.parent
OLD_RULE = ROOT / "examples" / "rules" / "suspicious_powershell_v1.yml"
NEW_RULE = ROOT / "examples" / "rules" / "suspicious_powershell_v2.yml"
EVENTS = ROOT / "examples" / "sample_events" / "events.json"


def test_demo_rule_pair_shows_expected_drift():
    result = analyze_files(str(OLD_RULE), str(NEW_RULE), events_path=str(EVENTS))

    assert result.condition_changed is True
    assert result.logsource_changed is False

    md = result.match_delta
    assert md is not None
    # e2 (full -EncodedCommand spelling) should be lost by the v2 narrowed match
    assert "e2_full_encodedcommand_powershell" in md.no_longer_matched
    # e1 (short -enc) should remain stable
    assert "e1_short_enc_powershell" in md.still_matched
    # e3 and e5 (pwsh.exe cases) should be newly matched since v1 had no pwsh.exe support
    assert "e3_pwsh_hidden_window" in md.newly_matched
    assert "e5_pwsh_short_enc" in md.newly_matched
    # benign events should never match either version
    assert "e4_benign_cmd" not in md.matched_old
    assert "e4_benign_cmd" not in md.matched_new
    assert "e7_benign_notepad" not in md.matched_old
    assert "e7_benign_notepad" not in md.matched_new

    # coverage loss + condition change should push this at least to MEDIUM
    assert result.severity.rank >= DriftSeverity.MEDIUM.rank


def test_reports_render_without_error():
    result = analyze_files(str(OLD_RULE), str(NEW_RULE), events_path=str(EVENTS))
    html = generate_html_report([result])
    assert "<html" in html.lower()
    assert result.rule_title in html

    payload = generate_json_report([result])
    assert "no_longer_matched" in payload
