# Expected findings for dataset_v1 (all times UTC)

| ID | Finding | Source | Window | Expected |
|----|---------|--------|--------|----------|
| E1 | Port scan | PCAP | 18:48:48-49 | 172.20.0.20 -> 172.20.0.10, ~1000 distinct dst ports |
| E2 | SSH brute force | auth.log | 18:49:10-18:50:06 | 172.20.0.20, 26 failures (28 minus 2 benign) |
| E3 | Success after failures | auth.log | 18:49:29 | alice from 172.20.0.20 = compromise |
| E4 | Benign activity | both | 18:48:10-28 | 0 alerts (3 logins, 2 failures, 1 ping) |

**Note on E2 (measured, not edited):** PyHunter reports 28 failures from 18:48:20 to 18:50:05.
The 2 benign failures share the attacker's IP and fall within the 60 s window of hydra's first guess,
so a per-IP threshold detector cannot separate them. Known limitation.

**Note on PCAP corroboration (measured):** the capture holds 15 SYNs to port 22 in total:
5 benign, 1 from the nmap scan, 8 from hydra (18:49:10 to 18:50:02, attributed by ground-truth
phase), 1 final access. About 26 guesses travelled over about 8 connections, so connection counts do
not reveal the guess count. SSH is encrypted, so the PCAP cannot show failed passwords. E2 rests on
auth.log alone; the PCAP only shows the same source opening a few connections to port 22.

**E3 (measured):** CORR-001 reports 2 successes from 172.20.0.20 at 18:49:29 (hydra's hit) and
18:50:12 (re-use of the password). Matches ground truth. grace_s=120 is a tuning choice, and the
rule proves "same IP, then success", not that the success used a guessed password.
