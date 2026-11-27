from datetime import datetime, timedelta, timezone
from pyhunter.auth import parse_file
from pyhunter.detect import detect_threshold
from pyhunter.models import Event
from pyhunter.rules import Rule, load_rules

T0 = datetime(2026, 11, 9, 18, 0, 55, tzinfo=timezone.utc)
RULE = Rule("BF-T", "t", "auth.log", "auth_failure", ">=", 10, 60, "haute", "T1110")


def fails(n, start, step_s, ip="10.0.0.9"):
    return [Event(ts=start + timedelta(seconds=i * step_s), source="auth.log",
                  kind="auth_failure", src_ip=ip, raw=f"f{i}") for i in range(n)]


def test_split_across_minute_boundary_is_caught():
    # 6 failures at :55..:58 and 6 at :05..:08 of the next minute
    evs = fails(6, T0, 1) + fails(6, T0 + timedelta(seconds=10), 1)
    assert len(detect_threshold(evs, RULE)) == 1


def test_below_threshold_no_alert():
    assert detect_threshold(fails(9, T0, 1), RULE) == []


def test_slow_attempts_outside_window_no_alert():
    # 10 failures but 10 s apart: span 90 s > 60 s window
    assert detect_threshold(fails(10, T0, 10), RULE) == []


def test_different_ips_do_not_combine():
    evs = fails(6, T0, 1, ip="1.1.1.1") + fails(6, T0, 1, ip="2.2.2.2")
    assert detect_threshold(evs, RULE) == []


def test_one_burst_one_alert():
    assert len(detect_threshold(fails(30, T0, 1), RULE)) == 1


def test_yaml_rule_loads():
    r = load_rules("rules/bruteforce.yaml")[0]
    assert (r.id, r.threshold, r.window_s, r.kind) == ("BF-001", 10, 60, "auth_failure")


def test_dataset_attack_detected():
    ev = parse_file("dataset_v1/auth.log", 2026)
    alerts = detect_threshold(ev, load_rules("rules/bruteforce.yaml")[0:1][0:1][0])
    assert len(alerts) == 1
    a = alerts[0]
    assert a.src_ip == "172.20.0.20"
    assert a.last_seen.isoformat().startswith("2026-11-09T18:50")
    print("DATASET ALERT:", a.first_seen, a.last_seen, a.count)


def test_benign_window_has_no_alert():
    ev = parse_file("dataset_v1/auth.log", 2026)
    cutoff = datetime(2026, 11, 9, 18, 48, 30, tzinfo=timezone.utc)
    benign = [e for e in ev if e.ts < cutoff]
    assert detect_threshold(benign, load_rules("rules/bruteforce.yaml")[0]) == []


def test_dataset_onset_excludes_benign_typos():
    ev = parse_file("dataset_v1/auth.log", 2026)
    a = detect_threshold(ev, load_rules("rules/bruteforce.yaml")[0])[0]
    print("ONSET:", a.first_seen, a.last_seen, a.count)
    assert a.count == 26
    assert a.first_seen.isoformat().startswith("2026-11-09T18:49:1")


def test_straggler_before_burst_is_trimmed():
    stray = fails(2, T0 - timedelta(seconds=40), 3)
    a = detect_threshold(stray + fails(12, T0, 1), RULE)
    assert len(a) == 1 and a[0].count == 12 and a[0].first_seen == T0
