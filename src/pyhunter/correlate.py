"""Correlation: links alerts and events into an incident story. No parsing here."""
from __future__ import annotations
from datetime import timedelta
from .models import Alert, Event


def success_after_bruteforce(events: list[Event], alerts: list[Alert],
                             grace_s: int = 120, prefix: str = "BF-") -> list[Alert]:
    """A successful login from an IP during or shortly after its brute force burst."""
    out = []
    for a in alerts:
        if not a.rule_id.startswith(prefix):
            continue
        end = a.last_seen + timedelta(seconds=grace_s)
        hits = sorted((e for e in events
                       if e.kind == "auth_success" and e.src_ip == a.src_ip
                       and a.first_seen <= e.ts <= end), key=lambda e: e.ts)
        if hits:
            out.append(Alert(
                rule_id="CORR-001",
                title="Connexion reussie apres brute force (compromission probable)",
                severity="critique", attack="T1078", src_ip=a.src_ip,
                first_seen=hits[0].ts, last_seen=hits[-1].ts, count=len(hits),
                evidence=tuple(e.raw for e in hits[:5])))
    return out
