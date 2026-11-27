"""Loads YAML rules. Conditions are parsed with a strict regex, never eval()."""
from __future__ import annotations
import re
from dataclasses import dataclass
import yaml

# metric name -> (measure, Event.kind)
METRICS = {
    "echecs_auth": ("count", "auth_failure"),
    "ports_distincts": ("distinct_ports", "conn_syn"),
    "requêtes_dns": ("high_entropy_dns", "dns_query"),
    "requetes_dns": ("high_entropy_dns", "dns_query"),
}
COND = re.compile(r"^\s*(\w+)\s*(>=|>)\s*(\d+)\s*$")
WIN = re.compile(r"^\s*(\d+)\s*(s|m)\s*$")


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    source: str
    kind: str
    op: str
    threshold: int
    window_s: int
    severity: str
    attack: str
    metric: str = "count"
    entropy_threshold: float = 3.5


def _window(text: str) -> int:
    m = WIN.match(str(text))
    if not m:
        raise ValueError(f"invalid fenetre: {text!r} (expected e.g. 60s or 2m)")
    return int(m[1]) * (60 if m[2] == "m" else 1)


def load_rules(path: str) -> list[Rule]:
    with open(path, encoding="utf-8") as f:
        raw = yaml.safe_load(f)
    rules = []
    for r in raw:
        m = COND.match(str(r["condition"]))
        if not m or m[1] not in METRICS:
            raise ValueError(f"{r.get('id')}: invalid condition {r['condition']!r}; "
                             f"known metrics: {sorted(METRICS)}")
        metric, kind = METRICS[m[1]]
        rules.append(Rule(
            id=r["id"], title=r["titre"], source=r["source"],
            kind=kind, op=m[2], threshold=int(m[3]),
            window_s=_window(r["fenetre"]), severity=r["severite"],
            attack=r["attack"], metric=metric,
            entropy_threshold=float(r.get("entropie_min", 3.5)),
        ))
    return rules
