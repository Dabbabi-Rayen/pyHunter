"""Generate the controlled PCAP for dataset_v2."""
from datetime import datetime, timezone
from pathlib import Path

from scapy.all import DNS, DNSQR, Ether, IP, TCP, UDP, wrpcap


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "dataset_v2" / "lab.pcap"
BASE = datetime(2026, 11, 9, 19, 0, tzinfo=timezone.utc).timestamp()


def packet(seconds, source, destination, layer):
    result = Ether() / IP(src=source, dst=destination) / layer
    result.time = BASE + seconds
    return result


packets = []
packets.extend(
    packet(i * 0.02, "172.20.0.21", "172.20.0.10",
           TCP(sport=40000 + i, dport=1000 + i, flags="S"))
    for i in range(150)
)
packets.extend(
    packet(300 + i, "172.20.0.23", "172.20.0.10",
           TCP(sport=41000 + i, dport=2000 + i, flags="S"))
    for i in range(150)
)
packets.extend(
    packet(500 + i, "172.20.0.21", "172.20.0.53",
           UDP(sport=42000 + i, dport=53)
           / DNS(rd=1, qd=DNSQR(qname="normal.example.test")))
    for i in range(10)
)
packets.extend(
    packet(520 + i, "172.20.0.21", "172.20.0.53",
           UDP(sport=43000 + i, dport=53)
           / DNS(rd=1, qd=DNSQR(qname=f"a8K2mP9xQ4rT7vN{i}.example.test")))
    for i in range(3)
)
wrpcap(str(OUTPUT), packets)
print(f"wrote {len(packets)} packets to {OUTPUT}")
