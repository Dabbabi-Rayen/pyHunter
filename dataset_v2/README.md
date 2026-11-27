# Dataset V2

Dataset V2 is a reproducible laboratory dataset generated only from synthetic
packets and SSH log lines. It is intentionally more difficult than V1:

- three benign SSH failures from `172.20.0.30`;
- ten fast SSH failures and a successful login from `172.20.0.21`;
- ten slow SSH failures from `172.20.0.22`;
- a fast 150-port scan from `172.20.0.21`;
- a slow 150-port scan from `172.20.0.23`;
- normal DNS queries and three high-entropy DNS queries.

Regenerate the PCAP from the repository root with:

```bash
python tools/generate_dataset_v2.py
```

Analyze it with:

```bash
pyhunter analyze --pcap dataset_v2/lab.pcap \
  --auth dataset_v2/auth.log --year 2026 --rules rules
```

The expected findings are recorded in [`ground_truth.txt`](./ground_truth.txt).
