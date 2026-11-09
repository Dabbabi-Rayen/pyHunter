from datetime import datetime, timedelta, timezone
from pyhunter.auth import parse_file
from pyhunter.correlate import success_after_bruteforce
from pyhunter.detect import detect_threshold
from pyhunter.models import Alert, Event
from pyhunter.rules import load_rules

T0 = datetime(2026, 11, 9, 18, 0, 0, tzinfo=timezone.utc)
BF = Alert("BF-001", "t", "haute", "T1110", "10.0.0.9",
           T0, T0 + timedelta(seconds=30), 12)


def ok(sec, ip="10.0.0.9"):
    return Event(ts=T0 + timedelta(seconds=sec), source="auth.log",
                 kind="auth_success", src_ip=ip, raw=f"ok{sec}")


def test_success_inside_burst_is_flagged():
    assert len(success_after_bruteforce([ok(20)], [BF])) == 1


def test_success_from_other_ip_ignored():
    assert success_after_bruteforce([ok(20, "9.9.9.9")], [BF]) == []


def test_success_before_burst_ignored():
    assert success_after_bruteforce([ok(-5)], [BF]) == []


def test_success_long_after_grace_ignored():
    assert success_after_bruteforce([ok(30 + 121)], [BF]) == []


def test_dataset_compromise_detected():
    ev = parse_file("dataset_v1/auth.log", 2026)
    bf = detect_threshold(ev, load_rules("rules/bruteforce.yaml")[0])
    c = success_after_bruteforce(ev, bf)
    print("CORR:", [(a.first_seen, a.last_seen, a.count) for a in c])
    assert len(c) == 1 and c[0].count == 2
    assert c[0].first_seen.isoformat().startswith("2026-11-09T18:49:29")
