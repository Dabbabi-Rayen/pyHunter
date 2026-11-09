from datetime import datetime, timedelta, timezone
from pyhunter.detect import detect_threshold
from pyhunter.models import Event
from pyhunter.pcap import parse_pcap
from pyhunter.rules import load_rules

RULE = load_rules("rules/portscan.yaml")[0]
T0 = datetime(2026, 11, 9, 18, 0, 0, tzinfo=timezone.utc)


def syns(n, ports, ip="10.0.0.9", step=0.02):
    return [Event(ts=T0 + timedelta(seconds=i * step), source="pcap", kind="conn_syn",
                  src_ip=ip, dst_ip="10.0.0.1", dst_port=ports(i), raw=f"syn{i}")
            for i in range(n)]


def test_many_distinct_ports_alerts():
    a = detect_threshold(syns(150, lambda i: 1000 + i), RULE)
    assert len(a) == 1 and a[0].count == 150


def test_busy_client_same_port_no_alert():
    # 500 SYNs to port 443 must not look like a scanner
    assert detect_threshold(syns(500, lambda i: 443), RULE) == []


def test_few_ports_no_alert():
    assert detect_threshold(syns(50, lambda i: 2000 + i), RULE) == []


def test_dataset_scan_detected():
    ev = parse_pcap("dataset_v1/lab.pcap")
    alerts = detect_threshold(ev, RULE)
    print("DATASET SCAN:", [(a.src_ip, a.first_seen, a.last_seen, a.count) for a in alerts])
    assert len(alerts) == 1
    a = alerts[0]
    assert a.src_ip == "172.20.0.20" and a.count >= 900
    assert a.first_seen.isoformat().startswith("2026-11-09T18:48:4")


def test_dataset_benign_window_no_alert():
    ev = parse_pcap("dataset_v1/lab.pcap")
    cutoff = datetime(2026, 11, 9, 18, 48, 30, tzinfo=timezone.utc)
    assert detect_threshold([e for e in ev if e.ts < cutoff], RULE) == []


def test_slow_scan_evades_rule_documented():
    # Known limitation: 150 ports at 1 port/s never exceed ~11 distinct ports per 10 s window.
    assert detect_threshold(syns(150, lambda i: 3000 + i, step=1.0), RULE) == []
