from datetime import datetime, timedelta, timezone

from pyhunter.correlate import success_after_bruteforce
from pyhunter.detect import detect_threshold
from pyhunter.models import Alert, Event
from pyhunter.pcap import _dns_entropy
from pyhunter.rules import load_rules


T0 = datetime(2026, 11, 9, 19, 0, tzinfo=timezone.utc)
BF_RULE = load_rules("rules/bruteforce.yaml")[0]
DNS_RULE = load_rules("rules/dns.yaml")[0]
PORT_RULE = load_rules("rules/portscan.yaml")[0]
RDP_RULE = load_rules("rules/rdp.yaml")[0]


def event(offset, *, source, kind, ip, raw="", dst_port=None, **extra):
    return Event(
        ts=T0 + timedelta(seconds=offset),
        source=source,
        kind=kind,
        src_ip=ip,
        dst_ip="10.0.0.10",
        dst_port=dst_port if dst_port is not None else (22 if kind == "conn_syn" else None),
        raw=raw or kind,
        extra=extra,
    )


def test_scenario_benign_activity_produces_no_alerts():
    events = [
        event(i, source="auth.log", kind="auth_failure", ip="10.0.0.9")
        for i in (0, 15, 30)
    ]
    assert detect_threshold(events, BF_RULE) == []


def test_scenario_ssh_attack_isolated_per_source_ip():
    events = [
        event(i, source="auth.log", kind="auth_failure", ip=ip)
        for i in range(10)
        for ip in ("10.0.0.9", "10.0.0.10")
    ]
    alerts = detect_threshold(events, BF_RULE)
    assert len(alerts) == 2
    assert {alert.src_ip for alert in alerts} == {"10.0.0.9", "10.0.0.10"}


def test_scenario_slow_ssh_attack_is_not_detected_by_60_second_rule():
    events = [
        event(i * 7, source="auth.log", kind="auth_failure", ip="10.0.0.9")
        for i in range(10)
    ]
    assert detect_threshold(events, BF_RULE) == []


def test_scenario_two_ssh_bursts_produce_two_alerts():
    events = [
        event(i, source="auth.log", kind="auth_failure", ip="10.0.0.9")
        for i in range(10)
    ] + [
        event(130 + i, source="auth.log", kind="auth_failure", ip="10.0.0.9")
        for i in range(10)
    ]
    alerts = detect_threshold(events, BF_RULE)
    assert len(alerts) == 2
    assert [alert.count for alert in alerts] == [10, 10]


def test_scenario_mixed_events_do_not_cross_contaminate_detectors():
    events = [
        event(i, source="auth.log", kind="auth_failure", ip="10.0.0.9")
        for i in range(10)
    ] + [
        event(i * 0.02, source="pcap", kind="conn_syn", ip="10.0.0.9",
              dst_port=1000 + i)
        for i in range(100)
    ] + [
        event(i, source="pcap", kind="dns_query", ip="10.0.0.9",
              query="a8K2mP9xQ4rT7vN1.example.test",
              entropy=_dns_entropy("a8K2mP9xQ4rT7vN1.example.test"))
        for i in range(3)
    ]
    assert len(detect_threshold(events, BF_RULE)) == 1
    assert len(detect_threshold(events, PORT_RULE)) == 1
    assert len(detect_threshold(events, DNS_RULE)) == 1


def test_scenario_rdp_failures_are_separate_from_ssh_failures():
    events = [
        event(i, source="auth.log", kind="auth_failure", ip="10.0.0.9")
        for i in range(10)
    ] + [
        event(i, source="evtx", kind="auth_failure", ip="10.0.0.9",
              logon_type=10, method="rdp")
        for i in range(10)
    ]
    assert len(detect_threshold(events, BF_RULE)) == 1
    assert len(detect_threshold(events, RDP_RULE)) == 1


def test_scenario_success_after_attack_requires_same_source_ip():
    attack = Alert(
        "BF-001", "Brute force", "haute", "T1110", "10.0.0.9",
        T0, T0 + timedelta(seconds=20), 10,
    )
    success = event(30, source="auth.log", kind="auth_success", ip="10.0.0.9")
    unrelated = event(30, source="auth.log", kind="auth_success", ip="10.0.0.8")
    alerts = success_after_bruteforce([success, unrelated], [attack])
    assert len(alerts) == 1
    assert alerts[0].src_ip == "10.0.0.9"
