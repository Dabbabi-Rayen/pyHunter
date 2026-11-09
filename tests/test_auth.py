from pathlib import Path
from pyhunter.auth import parse_line, parse_lines, parse_file

DATASET = Path("dataset_v1/auth.log")


def test_dataset_counts():
    ev = parse_file(str(DATASET), 2026)
    kinds = [e.kind for e in ev]
    assert kinds.count("auth_failure") == 28
    assert kinds.count("auth_success") == 5
    assert kinds.count("auth_maxtries") == 3


def test_timestamps_are_utc_aware():
    ev = parse_file(str(DATASET), 2026)
    assert ev[0].ts.tzinfo is not None
    assert ev[0].ts.isoformat().startswith("2026-11-09T18:48")


def test_invalid_user_line():
    l = "Nov  9 18:49:10 h sshd[5]: Failed password for invalid user admin from 10.0.0.9 port 4444 ssh2"
    e = parse_line(l, 2026)
    assert e.kind == "auth_failure" and e.user == "admin"
    assert e.src_ip == "10.0.0.9" and e.extra["invalid_user"] is True


def test_noise_is_ignored():
    l = "Nov  9 18:48:11 h sshd[11]: pam_systemd(sshd:session): Failed to create session"
    assert parse_line(l, 2026) is None


def test_single_digit_day_with_double_space():
    l = "Nov  9 18:48:11 h sshd[11]: Accepted password for alice from 1.2.3.4 port 22 ssh2"
    assert parse_line(l, 2026).ts.day == 9
