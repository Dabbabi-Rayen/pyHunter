"""PCAP parser. Produces conn_syn Events only; no detection logic here."""
from __future__ import annotations
from datetime import datetime, timezone
from scapy.all import IP, TCP, PcapReader
from .models import Event


def parse_pcap(path: str) -> list[Event]:
    events = []
    with PcapReader(path) as reader:
        for pkt in reader:
            if IP not in pkt or TCP not in pkt:
                continue                      # IPv6 ND, ARP, ICMP...: skipped on purpose
            tcp = pkt[TCP]
            if (int(tcp.flags) & 0x12) != 0x02:
                continue                      # keep SYN only; drop SYN-ACK (the replies)
            events.append(Event(
                ts=datetime.fromtimestamp(float(pkt.time), tz=timezone.utc),
                source="pcap", kind="conn_syn",
                src_ip=pkt[IP].src, dst_ip=pkt[IP].dst,
                src_port=int(tcp.sport), dst_port=int(tcp.dport),
                raw=pkt.summary(),
            ))
    return sorted(events, key=lambda e: e.ts)
