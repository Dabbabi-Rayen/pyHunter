"""Structured JSON and HTML incident reports."""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from .enrich import EnrichmentResult
from .models import Alert, Event


def _timestamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _alert_dict(alert: Alert) -> dict:
    return {
        "rule_id": alert.rule_id,
        "title": alert.title,
        "severity": alert.severity,
        "attack": alert.attack,
        "src_ip": alert.src_ip,
        "first_seen": _timestamp(alert.first_seen),
        "last_seen": _timestamp(alert.last_seen),
        "count": alert.count,
        "evidence": list(alert.evidence),
    }


def _event_dict(event: Event) -> dict:
    return {
        "timestamp": _timestamp(event.ts),
        "source": event.source,
        "kind": event.kind,
        "src_ip": event.src_ip,
        "dst_ip": event.dst_ip,
        "src_port": event.src_port,
        "dst_port": event.dst_port,
        "user": event.user,
        "extra": event.extra,
    }


def build_report(
    events: list[Event],
    alerts: list[Alert],
    enrichments: Iterable[EnrichmentResult] = (),
    metadata: dict | None = None,
) -> dict:
    """Build the single report structure used by both output formats."""
    alert_dicts = [_alert_dict(alert) for alert in alerts]
    return {
        "report_version": "1.0",
        "generated_at": _timestamp(datetime.now(timezone.utc)),
        "metadata": metadata or {},
        "summary": {
            "events_analyzed": len(events),
            "alerts": len(alerts),
            "severity": {
                severity: sum(alert.severity == severity for alert in alerts)
                for severity in sorted({alert.severity for alert in alerts})
            },
        },
        "alerts": alert_dicts,
        "iocs": [
            {
                "ioc": result.ioc,
                "type": result.ioc_type,
                "status": result.status,
                "source": result.source,
                "cached": result.cached,
                "data": result.data,
                "error": result.error,
            }
            for result in enrichments
        ],
        "events": [_event_dict(event) for event in events],
    }


def write_json(report: dict, path: str) -> None:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _rows(report: dict) -> str:
    rows = []
    for alert in report["alerts"]:
        evidence = "<br>".join(html.escape(line) for line in alert["evidence"])
        rows.append(
            "<tr>"
            f"<td>{html.escape(alert['rule_id'])}</td>"
            f"<td>{html.escape(alert['severity'])}</td>"
            f"<td>{html.escape(alert['attack'])}</td>"
            f"<td>{html.escape(str(alert['src_ip'] or '-'))}</td>"
            f"<td>{html.escape(alert['first_seen'])} &rarr; {html.escape(alert['last_seen'])}</td>"
            f"<td>{alert['count']}</td>"
            f"<td>{html.escape(alert['title'])}<br><small>{evidence}</small></td>"
            "</tr>"
        )
    return "".join(rows) or '<tr><td colspan="7">No alerts</td></tr>'


def render_html(report: dict) -> str:
    """Render a self-contained HTML report with escaped evidence."""
    summary = report["summary"]
    metadata = " ".join(
        f"{html.escape(str(key))}={html.escape(str(value))}"
        for key, value in report["metadata"].items()
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>PyHunter incident report</title>
<style>
body {{ font-family: sans-serif; margin: 2rem; color: #202124; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border: 1px solid #ccc; padding: .5rem; text-align: left; vertical-align: top; }}
th {{ background: #f1f3f4; }}
small {{ color: #555; }}
</style>
</head>
<body>
<h1>PyHunter incident report</h1>
<p>Generated: {html.escape(report["generated_at"])}</p>
<p>{metadata}</p>
<ul>
<li>Events analyzed: {summary["events_analyzed"]}</li>
<li>Alerts: {summary["alerts"]}</li>
</ul>
<table>
<thead><tr><th>Rule</th><th>Severity</th><th>ATT&amp;CK</th><th>Source IP</th>
<th>Timeline</th><th>Count</th><th>Finding and evidence</th></tr></thead>
<tbody>{_rows(report)}</tbody>
</table>
</body>
</html>
"""


def write_html(report: dict, path: str) -> None:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render_html(report), encoding="utf-8")
