# Expected findings for dataset_v1 (all times UTC)

| ID | Finding | Source | Window | Expected |
|----|---------|--------|--------|----------|
| E1 | Port scan | PCAP | 18:48:48-49 | 172.20.0.20 -> 172.20.0.10, ~1000 distinct dst ports |
| E2 | SSH brute force | auth.log | 18:49:10-18:50:06 | 172.20.0.20, 26 failures (28 minus 2 benign) |
| E3 | Success after failures | auth.log | 18:49:29 | alice from 172.20.0.20 = compromise |
| E4 | Benign activity | both | 18:48:10-28 | 0 alerts (3 logins, 2 failures, 1 ping) |

**Note on E2 (measured, not edited):** PyHunter reports 28 failures from 18:48:20 to 18:50:05.
The 2 benign failures share the attacker's IP and fall within the 60 s window of hydra's first guess,
so a per-IP threshold detector cannot separate them. Known limitation. Mitigation: corroborate the
onset with the PCAP (SYN burst to port 22 from 18:49:10).
