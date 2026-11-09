from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass(frozen=True)
class Event:
    ts: datetime                      # timezone-aware, always UTC
    source: str                       # "auth.log" | "pcap" | "evtx"
    kind: str                         # auth_failure | auth_success | auth_maxtries | conn_syn | dns_query
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    user: Optional[str] = None
    raw: str = ""
    extra: dict = field(default_factory=dict, compare=False)


@dataclass(frozen=True)
class Alert:
    rule_id: str
    title: str
    severity: str
    attack: str
    src_ip: Optional[str]
    first_seen: datetime
    last_seen: datetime
    count: int
    evidence: tuple = ()              # first raw lines, for the report
