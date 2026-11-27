# PyHunter

Offline attack hunting for PCAP files, Linux authentication logs, and Windows
Security EVTX files.

PyHunter normalizes laboratory telemetry into a common event model, applies
configurable YAML detection rules, correlates related findings, optionally
enriches indicators with VirusTotal, and produces JSON or self-contained HTML
incident reports.

> **Scope and safety:** this project is designed for synthetic data and
> isolated laboratory captures. Do not use the Docker scenario against systems
> that you do not own or explicitly have permission to test.

## Features

- PCAP parsing with Scapy:
  - TCP SYN port-scan telemetry;
  - DNS query extraction;
  - high-entropy DNS detection.
- Linux `auth.log` parsing:
  - SSH authentication failures;
  - successful logins;
  - maximum-authentication-attempt events.
- Windows Security EVTX parsing:
  - Event ID 4624 and 4625;
  - RDP identification through `LogonType=10`.
- YAML-configured threshold rules with:
  - source and event kind;
  - threshold and time window;
  - severity;
  - MITRE ATT&CK technique.
- Correlation of brute force activity followed by a successful login.
- Optional VirusTotal enrichment:
  - API key from `VT_API_KEY`;
  - local JSON cache;
  - explicit offline mode;
  - timeout and error handling.
- JSON and self-contained HTML reports.
- Reproducible laboratory datasets and pytest coverage.

## Requirements

- Python 3.11 or newer;
- Docker and Docker Compose, only for the live laboratory scenario;
- Linux/WSL is recommended for the Docker scenario and shell script;
- no VirusTotal account is required for offline analysis.

## Installation

From the repository root:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
```

On Windows, use the Python environment available in your terminal. In WSL,
the equivalent commands are:

```bash
.venv/bin/python -m pip install -e .
.venv/bin/pyhunter --help
```

The package declares its runtime dependencies in
[`pyproject.toml`](./pyproject.toml), and installs the `pyhunter` command.

## Quick start: analyze the included dataset

Dataset V1 contains a port scan, SSH brute force, and a successful login after
the brute force:

```bash
pyhunter analyze \
  --pcap dataset_v1/lab.pcap \
  --auth dataset_v1/auth.log \
  --year 2026 \
  --rules rules
```

Dataset V2 is a broader acceptance dataset containing benign activity, fast
and slow attacks, port scans, and suspicious DNS:

```bash
pyhunter analyze \
  --pcap dataset_v2/lab.pcap \
  --auth dataset_v2/auth.log \
  --year 2026 \
  --rules rules
```

Expected V2 findings:

```text
PS-001    TCP port scan
BF-001    SSH brute force
CORR-001 Successful login after brute force
DNS-001   High-entropy DNS queries
```

All timestamps are normalized and displayed as UTC.

## Generate reports

Reports are generated only when explicitly requested:

```bash
mkdir -p reports

pyhunter analyze \
  --pcap dataset_v2/lab.pcap \
  --auth dataset_v2/auth.log \
  --year 2026 \
  --rules rules \
  --json-output reports/dataset_v2-report.json \
  --html-output reports/dataset_v2-report.html
```

The JSON report contains:

- report metadata and generation time;
- event and alert counts;
- severity summary;
- alert timeline;
- source IP and MITRE ATT&CK technique;
- evidence lines;
- optional IOC enrichment results;
- normalized events.

The HTML report is self-contained and can be opened directly in a browser.
Reports are generated locally and are ignored by Git so that repeated
analyses do not create noisy repository changes. Use the command above to
recreate them when needed.

## VirusTotal enrichment

### Online mode

Set the API key in the shell environment. Never commit it to the repository:

```bash
export VT_API_KEY="your-api-key"
```

Run enrichment explicitly:

```bash
pyhunter analyze \
  --pcap dataset_v2/lab.pcap \
  --auth dataset_v2/auth.log \
  --year 2026 \
  --rules rules \
  --enrich \
  --cache cache/virustotal.json
```

The first successful lookup is written to the local cache. Later lookups reuse
the cache. The `cache/` directory is ignored by Git.

### Offline mode

```bash
pyhunter analyze \
  --pcap dataset_v2/lab.pcap \
  --auth dataset_v2/auth.log \
  --year 2026 \
  --rules rules \
  --enrich \
  --offline \
  --cache cache/virustotal.json
```

Offline behavior is deterministic:

- cached IOC: return the cached result;
- uncached IOC: return `unavailable`;
- no network request is made;
- the cache is not populated.

The included datasets use private laboratory addresses, so VirusTotal may not
have useful intelligence for every indicator.

## Windows EVTX and RDP

Analyze a Windows Security EVTX file with:

```bash
pyhunter analyze \
  --evtx Security.evtx \
  --rules rules
```

You can combine all input types:

```bash
pyhunter analyze \
  --pcap capture.pcap \
  --auth auth.log \
  --evtx Security.evtx \
  --year 2026 \
  --rules rules
```

The `--year` option is required only when `--auth` is supplied, because
traditional syslog timestamps do not contain a year.

## Detection rules

Rules are kept outside the Python source in [`rules/`](./rules/).

Current rules:

| ID | Detection | Source | Default condition | ATT&CK |
|---|---|---|---|---|
| `PS-001` | TCP port scan | PCAP | 100 distinct ports in 10 seconds | T1046 |
| `BF-001` | SSH brute force | `auth.log` | 10 failures in 60 seconds | T1110 |
| `RDP-001` | RDP brute force | EVTX | 10 failures in 60 seconds | T1110.001 |
| `DNS-001` | High-entropy DNS | PCAP | 3 suspicious queries in 60 seconds | T1568.002 |

Example:

```yaml
- id: BF-001
  titre: Brute force SSH
  source: auth.log
  condition: "echecs_auth >= 10"
  fenetre: 60s
  severite: haute
  attack: T1110
```

The rule loader validates conditions and time windows without evaluating
arbitrary Python expressions.

## Laboratory scenario

The Docker laboratory creates an isolated bridge network with:

- `victim`: an SSH server;
- `attacker`: nmap, Hydra, DNS tools, and SSH clients;
- `sniffer`: tcpdump writing to `captures/`.

Build and start the laboratory:

```bash
docker compose up --build -d
```

Run the controlled scenario from a Linux/WSL shell:

```bash
bash run_scenario.sh
```

The scenario writes generated captures to `captures/`, which is intentionally
ignored by Git. Stop and remove the laboratory when finished:

```bash
docker compose down
```

The Docker scenario is not required to use the included datasets or to run the
unit tests.

## Reproducible Dataset V2

Dataset V2 is generated from synthetic packets and log lines. It includes:

- benign SSH failures;
- fast SSH brute force;
- slow SSH failures;
- a successful login after brute force;
- fast and slow port scans;
- normal DNS queries;
- high-entropy DNS queries.

Regenerate its PCAP:

```bash
python tools/generate_dataset_v2.py
```

The expected behavior is documented in
[`dataset_v2/ground_truth.txt`](./dataset_v2/ground_truth.txt), and the
acceptance tests are in
[`tests/test_dataset_v2.py`](./tests/test_dataset_v2.py).

## Testing

Run the complete test suite:

```bash
pytest -q
```

The test suite covers parsers, rules, threshold windows, burst separation,
cross-source isolation, correlation, VirusTotal cache behavior, EVTX
normalization, reports, and Dataset V2 acceptance behavior.

## SOC response procedure

PyHunter is an investigation and reporting tool; it does not automatically
change the victim system. Use this procedure when an alert is raised:

1. **Validate the evidence.** Open the HTML report and review the timeline,
   source IP, event count, and raw evidence lines.
2. **Scope the activity.** Search the same source IP, account, hostname, and
   time range across all available PCAP, `auth.log`, and EVTX inputs.
3. **Classify the finding.** Confirm whether the activity is benign,
   suspicious, or confirmed malicious. Record the relevant ATT&CK technique.
4. **Contain in the authorized environment.** For a confirmed compromise,
   isolate the affected host, disable or reset the affected account, and block
   the source indicator according to the organization's approved procedure.
5. **Preserve evidence.** Keep the original input files, generated JSON report,
   rule versions, and command line used for analysis.
6. **Recover and close.** Remove unauthorized access, validate the host, record
   lessons learned, and document why the case was closed.

Do not perform containment actions automatically based only on a threshold
alert. This repository intentionally leaves response actions to an authorized
analyst.

## Project structure

```text
attacker/              Docker image for the controlled attacker
victim/                Docker image for the controlled SSH victim
captures/              Runtime captures; ignored by Git
dataset_v1/            Original laboratory dataset
dataset_v2/            Reproducible multi-scenario dataset
docs/                  Investigation notes and expected findings
reports/               Generated JSON and HTML reports; ignored by Git
rules/                 YAML detection rules
src/pyhunter/          Application package
tests/                 Unit and acceptance tests
tools/                 Dataset generation utilities
docker-compose.yml     Isolated laboratory topology
run_scenario.sh        Controlled attack scenario
pyproject.toml         Package metadata and dependencies
```

## Code walkthrough

This section is for teammates who want to understand the internals, not just
run the tool.

### Data model (`models.py`)

Everything in the pipeline flows through two frozen dataclasses:

```text
Event
  ts         datetime  always UTC, timezone-aware
  source     str       "auth.log" | "pcap" | "evtx"
  kind       str       "auth_failure" | "auth_success" | "auth_maxtries"
                       "conn_syn" | "dns_query"
  src_ip     str|None
  dst_ip     str|None
  src_port   int|None
  dst_port   int|None
  user       str|None
  raw        str       original log line or packet summary
  extra      dict      parser-specific fields (entropy, method, event_id…)

Alert
  rule_id    str       e.g. "BF-001"
  title      str
  severity   str       e.g. "haute", "critique"
  attack     str       MITRE ATT&CK technique ID
  src_ip     str|None
  first_seen datetime
  last_seen  datetime
  count      int       events that triggered the alert
  evidence   tuple     up to 5 raw lines, for the report
```

Parsers produce `Event` objects. Detectors consume `Event` objects and produce
`Alert` objects. Nothing else crosses module boundaries.

### Module responsibilities

| Module | What it does |
|---|---|
| `models.py` | `Event` and `Alert` dataclasses — the shared language of the pipeline |
| `auth.py` | Parses `auth.log` lines with regex; emits `auth_failure`, `auth_success`, `auth_maxtries` events |
| `pcap.py` | Reads PCAP with Scapy; emits `conn_syn` (TCP SYN only) and `dns_query` events with Shannon entropy |
| `evtx.py` | Reads Windows Security EVTX; emits `auth_failure`/`auth_success` for Event ID 4624/4625 with LogonType 10 (RDP) |
| `rules.py` | Loads YAML rule files; validates conditions with a strict regex — no `eval()` |
| `detect.py` | Sliding-window threshold detector; one alert per burst, not one per event |
| `correlate.py` | Links a brute-force alert to a subsequent successful login from the same IP |
| `enrich.py` | VirusTotal lookups with a local JSON cache; supports online, cached, and offline modes |
| `report.py` | Builds the shared report dict; serializes to JSON and renders self-contained HTML |
| `cli.py` | Wires everything together; argument parsing and console output |

### How the sliding-window detector works (`detect.py`)

For each rule, events are grouped by `src_ip`. Within each group the detector
maintains a sliding deque over the configured time window:

```text
for each event e (sorted by time):
    append e to the window
    drop events older than window_s from the left
    measure the window (count, distinct ports, or high-entropy DNS count)
    if measure >= threshold:
        if no active burst → start one (trim straggler events from the onset)
        if active burst    → extend it
    if active burst and gap since last event > window_s → close and emit alert
emit any still-open burst at end of stream
```

The burst-separation step (`_trim_onset`) drops events that arrived before a
gap wider than `2 × window_s / threshold`. This prevents a handful of benign
failures that happen to precede an attack from inflating the alert's start
time and evidence.

### Why rule conditions are in French

The YAML rule files use French field names (`titre`, `fenetre`, `severite`,
`echecs_auth`, etc.). This is intentional — the project was originally written
for a French-language lab environment. The Python code maps these names to
internal identifiers in `rules.py`; you do not need to change the source to
add rules.

### How to add a new detection rule (no Python required)

1. Create a new YAML file in `rules/` (or add an entry to an existing one).
2. Choose a metric from the supported set:

   | YAML metric name | Measures | Applies to kind |
   |---|---|---|
   | `echecs_auth` | failure count | `auth_failure` |
   | `ports_distincts` | distinct destination ports | `conn_syn` |
   | `requetes_dns` | high-entropy DNS query count | `dns_query` |

3. Write the rule:

   ```yaml
   - id: MY-001
     titre: My new detection
     source: auth.log          # auth.log | pcap | evtx
     condition: "echecs_auth >= 5"
     fenetre: 30s              # e.g. 60s or 2m
     severite: moyenne
     attack: T1110
   ```

4. Run `pytest -q` — the rule is picked up automatically; no code change needed.

## Processing pipeline

```text
PCAP / auth.log / EVTX
          |
          v
  Normalized Event model
          |
          v
    YAML threshold rules
          |
          v
       Alerts
          |
          v
      Correlation
          |
          +--> optional VirusTotal enrichment
          |
          v
       JSON / HTML report
```

## Known limitations

- The included detector is threshold-based and not a full behavioral model.
- Thresholds and windows can miss attacks deliberately spread over a longer
  period.
- Events are grouped by source IP; NAT can merge multiple actors.
- High DNS entropy is a heuristic and can produce false positives.
- PCAP cannot reveal failed SSH passwords because SSH authentication is
  encrypted; authentication results come from `auth.log` or EVTX.
- A successful login after brute force proves temporal and source-IP
  correlation, not that the successful password was one of the observed
  guesses.
- The EVTX implementation currently focuses on Windows Security RDP
  authentication events (4624/4625 with LogonType 10).
- VirusTotal availability and results depend on the API quota and the
  indicator being publicly observable.
- Dataset timestamps and the `auth.log` year are laboratory assumptions.

## Security and privacy

- Use only synthetic or authorized laboratory data.
- Keep `VT_API_KEY` outside the repository.
- Do not commit `.env`, cache contents, runtime captures, or private logs.
- Review generated evidence before sharing reports publicly.
- The Docker scenario is intentionally limited to the local lab network.

## Project status

Implemented:

- PCAP, `auth.log`, and focused EVTX ingestion;
- SSH, RDP, port-scan, and suspicious-DNS detections;
- brute-force success correlation;
- configurable YAML rules;
- VirusTotal online/cache/offline integration;
- JSON and HTML reports;
- reproducible datasets and automated tests.

Before publishing a production deployment, add organization-specific response
automation, stronger identity correlation, retention controls, and a full
operational logging policy.

## Contributing

Keep detection rules in [`rules/`](./rules/), add or update tests with every
behavioral change, and run `pytest -q` before opening a pull request. Do not
include secrets, private logs, uncontrolled traffic, or generated cache files
in a contribution.
