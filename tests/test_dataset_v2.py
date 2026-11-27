from pyhunter.cli import analyze


def test_dataset_v2_matches_ground_truth():
    events, alerts = analyze(
        "dataset_v2/lab.pcap",
        "dataset_v2/auth.log",
        2026,
        "rules",
    )
    assert len(events) == 337
    assert [(alert.rule_id, alert.src_ip) for alert in alerts] == [
        ("PS-001", "172.20.0.21"),
        ("BF-001", "172.20.0.21"),
        ("CORR-001", "172.20.0.21"),
        ("DNS-001", "172.20.0.21"),
    ]


def test_dataset_v2_does_not_alert_on_slow_or_benign_sources():
    _, alerts = analyze("dataset_v2/lab.pcap", "dataset_v2/auth.log", 2026, "rules")
    sources = {alert.src_ip for alert in alerts}
    assert "172.20.0.22" not in sources
    assert "172.20.0.23" not in sources
    assert "172.20.0.30" not in sources
