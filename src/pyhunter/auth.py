"""auth.log parser. Produces Events only; no detection logic here."""
from __future__ import annotations
import re
from datetime import datetime, timezone
from typing import Iterable, Optional
from .models import Event

LINE = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+(?P<msg>.*)$"
)
FAILED = re.compile(
    r"^Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)
ACCEPTED = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)
MAXTRIES = re.compile(
    r"^error: maximum authentication attempts exceeded for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)


def _ts(m: re.Match, year: int) -> datetime:
    # auth.log has no year and no timezone: both are ASSUMPTIONS (year given, UTC).
    s = f"{m['mon']} {int(m['day'])} {m['time']} {year}"
    return datetime.strptime(s, "%b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)


def parse_line(line: str, year: int) -> Optional[Event]:
    m = LINE.match(line.rstrip("\n"))
    if not m:
        return None  # not an sshd line: ignored on purpose
    msg, ts = m["msg"], _ts(m, year)
    for rx, kind in ((FAILED, "auth_failure"), (ACCEPTED, "auth_success"),
                     (MAXTRIES, "auth_maxtries")):
        d = rx.match(msg)
        if d:
            return Event(
                ts=ts, source="auth.log", kind=kind,
                src_ip=d["ip"], src_port=int(d["port"]), user=d["user"],
                raw=line.rstrip("\n"),
                extra={"method": d.groupdict().get("method"),
                       "invalid_user": "invalid user" in msg},
            )
    return None  # PAM noise, disconnects, etc.


def parse_lines(lines: Iterable[str], year: int) -> list[Event]:
    events = [e for e in (parse_line(l, year) for l in lines) if e]
    return sorted(events, key=lambda e: e.ts)


def parse_file(path: str, year: int) -> list[Event]:
    with open(path, encoding="utf-8", errors="replace") as f:
        return parse_lines(f, year)
