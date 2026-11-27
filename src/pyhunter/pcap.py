"""PCAP parser for TCP SYN and DNS query Events."""
from __future__ import annotations
from collections import Counter
from datetime import datetime, timezone
from math import log2
from scapy.all import DNS, DNSQR, IP, TCP, UDP, PcapReader
from .models import Event


def _entropy(value: str) -> float:
    counts = Counter(value)
    length = len(value)
    return -sum((n / length) * log2(n / length) for n in counts.values())


def _dns_entropy(query: str) -> float:
    labels = [label for label in query.rstrip(".").split(".") if label]
    return max((_entropy(label) for label in labels), default=0.0)


def parse_pcap(path: str) -> list[Event]:
    events = []
    with PcapReader(path) as reader:
        for pkt in reader:
            if IP not in pkt:
                continue                      # IPv6 ND, ARP, ICMP...: skipped on purpose
            ts = datetime.fromtimestamp(float(pkt.time), tz=timezone.utc)
            if DNS in pkt and DNSQR in pkt and pkt[DNS].qr == 0:
                query = pkt[DNSQR].qname.decode(errors="replace")
                events.append(Event(
                    ts=ts, source="pcap", kind="dns_query",
                    src_ip=pkt[IP].src, dst_ip=pkt[IP].dst,
                    src_port=int(pkt[UDP].sport) if UDP in pkt else int(pkt[TCP].sport),
                    dst_port=int(pkt[UDP].dport) if UDP in pkt else int(pkt[TCP].dport),
                    raw=pkt.summary(),
                    extra={"query": query, "entropy": _dns_entropy(query)},
                ))
            if TCP not in pkt:
                continue
            tcp = pkt[TCP]
            if (int(tcp.flags) & 0x12) != 0x02:
                continue                      # keep SYN only; drop SYN-ACK (the replies)
            events.append(Event(
                ts=ts, source="pcap", kind="conn_syn",
                src_ip=pkt[IP].src, dst_ip=pkt[IP].dst,
                src_port=int(tcp.sport), dst_port=int(tcp.dport),
                raw=pkt.summary(),
            ))
    return sorted(events, key=lambda e: e.ts)
