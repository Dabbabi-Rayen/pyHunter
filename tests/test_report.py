import json
from datetime import datetime, timezone

from pyhunter.models import Alert, Event
from pyhunter.report import build_report, render_html, write_html, write_json


def sample_report():
    event = Event(
        ts=datetime(2026, 11, 9, tzinfo=timezone.utc),
        source="auth.log",
        kind="auth_failure",
        src_ip="10.0.0.9",
        raw="safe evidence",
    )
    alert = Alert(
        "BF-001", "Brute force", "haute", "T1110", "10.0.0.9",
        event.ts, event.ts, 1, (event.raw,),
    )
    return build_report([event], [alert], metadata={"dataset": "test"})


def test_report_contains_alerts_events_and_metadata():
    report = sample_report()
    assert report["summary"]["events_analyzed"] == 1
    assert report["alerts"][0]["attack"] == "T1110"
    assert report["metadata"]["dataset"] == "test"


def test_json_and_html_writers(tmp_path):
    report = sample_report()
    json_path = tmp_path / "report.json"
    html_path = tmp_path / "report.html"
    write_json(report, str(json_path))
    write_html(report, str(html_path))
    assert json.loads(json_path.read_text())["summary"]["alerts"] == 1
    assert "BF-001" in html_path.read_text()


def test_html_escapes_evidence():
    report = sample_report()
    report["alerts"][0]["evidence"] = ["<script>alert(1)</script>"]
    output = render_html(report)
    assert "<script>alert(1)</script>" not in output
    assert "&lt;script&gt;" in output
