from datetime import datetime, timedelta, timezone

from pyhunter.detect import detect_threshold
from pyhunter.models import Event
from pyhunter.pcap import _dns_entropy
from pyhunter.pcap import parse_pcap
from pyhunter.rules import load_rules
from scapy.all import DNS, DNSQR, Ether, IP, UDP, wrpcap


RULE = load_rules("rules/dns.yaml")[0]
T0 = datetime(2026, 11, 9, 18, 0, tzinfo=timezone.utc)


def dns_events(names):
    return [
        Event(
            ts=T0 + timedelta(seconds=i),
            source="pcap",
            kind="dns_query",
            src_ip="10.0.0.9",
            dst_ip="10.0.0.2",
            raw=name,
            extra={"query": name, "entropy": _dns_entropy(name)},
        )
        for i, name in enumerate(names)
    ]


def test_high_entropy_dns_alerts():
    events = dns_events(["a8K2mP9xQ4rT7vN1.example.test"] * 3)
    alerts = detect_threshold(events, RULE)
    assert len(alerts) == 1 and alerts[0].count == 3


def test_normal_dns_queries_do_not_alert():
    events = dns_events(["www.example.com"] * 10)
    assert detect_threshold(events, RULE) == []


def test_entropy_distinguishes_random_label():
    assert _dns_entropy("www.example.com") < 3.5
    assert _dns_entropy("a8K2mP9xQ4rT7vN1.example.com") >= 3.5


def test_pcap_parser_emits_dns_query(tmp_path):
    path = tmp_path / "dns.pcap"
    packet = (
        Ether()
        / IP(src="10.0.0.9", dst="10.0.0.2")
        / UDP(sport=53000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="a8K2mP9xQ4rT7vN1.example.com"))
    )
    wrpcap(str(path), [packet])
    events = parse_pcap(str(path))
    assert len(events) == 1
    assert events[0].kind == "dns_query"
    assert events[0].extra["query"] == "a8K2mP9xQ4rT7vN1.example.com."
