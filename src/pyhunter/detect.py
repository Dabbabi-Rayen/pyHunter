"""Detectors consume Events and emit Alerts. No parsing here."""
from __future__ import annotations
from collections import defaultdict, deque
from .models import Alert, Event
from .rules import Rule


def _measure(rule: Rule, evs) -> int:
    if rule.metric == "distinct_ports":
        return len({e.dst_port for e in evs})
    return len(evs)


def _alert(rule: Rule, ip: str, cur: dict) -> Alert:
    evs = cur["events"]
    return Alert(
        rule_id=rule.id, title=rule.title, severity=rule.severity,
        attack=rule.attack, src_ip=ip,
        first_seen=evs[0].ts, last_seen=evs[-1].ts,
        count=_measure(rule, evs),
        evidence=tuple(e.raw for e in evs[:5]),
    )


def detect_threshold(events: list[Event], rule: Rule) -> list[Alert]:
    """Sliding window per src_ip. One alert per burst, not one per event."""
    groups: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.kind == rule.kind and e.source == rule.source and e.src_ip:
            groups[e.src_ip].append(e)

    alerts: list[Alert] = []
    for ip, evs in groups.items():
        evs.sort(key=lambda e: e.ts)
        win: deque[Event] = deque()
        cur = None
        for e in evs:
            win.append(e)
            while (e.ts - win[0].ts).total_seconds() > rule.window_s:
                win.popleft()
            n = _measure(rule, win)
            fired = n > rule.threshold if rule.op == ">" else n >= rule.threshold
            if cur and (e.ts - cur["events"][-1].ts).total_seconds() > rule.window_s:
                alerts.append(_alert(rule, ip, cur))   # burst ended
                cur = None
            if cur:
                cur["events"].append(e)                # burst continues
            elif fired:
                cur = {"events": list(win)}            # burst starts
        if cur:
            alerts.append(_alert(rule, ip, cur))
    return alerts
