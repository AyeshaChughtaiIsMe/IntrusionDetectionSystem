# intrusionDetection

A passive network intrusion detection tool: it observes traffic on an interface or replays a pcap, runs four heuristic detectors over the
packet metadata, writes alerts to SQLite, and serves them via a read-only Flask dashboard.

This project demonstrates detection logic and a clean data flow, not a production IDS/IPS. It does not capture payloads, does not perform deep packet inspection, and does not block or inject traffic. See [SECURITY.md](SECURITY.md) for the full authorized-use and data-handling policy.

---

## Why this matters

This project is built around the questions a real detection tool has to answer:

- **What is being detected, and what is being missed?** Each detector documents its own false-positive and false-negative tradeoffs, and
  the tests pin the misses as well as the hits (a slow scan is *not* detected, and a test proves it).
- **Where does the data go, and what is stored?** Alerts are stored in SQLite with a deliberately minimal schema: packet metadata only, no payloads, no hostnames, no geolocation. The `events` table is a tailored row per observation, not the raw packet.
- **How do you know it works?** 271 pytest tests and 9 manual end-to-end tests, all documented with measured output. The manual tier is where the live-capture and dashboard paths get exercised, and where two real bugs were found.

---

## What it detects

Four detectors, each its own module, each documented with its tradeoffs:

| Detector          | Detects                                                                           | Module                        |
|-------------------|-----------------------------------------------------------------------------------|-------------------------------|
| **port_scan**     | One source hitting many distinct destination ports in a short window              | `detectors/port_scan.py`      |
| **brute_force**   | One source making many TCP connection attempts (SYNs) to the same sensitive port  | `detectors/brute_force.py`    |
| **spike**         | One source sending an unusually high number of packets                            | `detectors/spike.py`          |
| **global_spike**  | Total packet volume across all sources exceeding a threshold                      | `detectors/global_spike.py`   |

The two spike detectors exist separately because they catch different shapes: a single-host flood trips both, a distributed flood trips only
`global_spike`, and a busy-but-legitimate server trips only `spike`. The tests pin that distinction with a pair of scenarios.

---

## Install

Requires Python 3.12+. On Windows, live capture requires [Npcap](https://npcap.com/) installed and the process run as Administrator. On Linux, live capture requires `CAP_NET_RAW`.

    py -3.12 -m venv .venv
    .venv\Scripts\python -m pip install --upgrade pip
    .venv\Scripts\python -m pip install -e ".[dev]"


(Linux/macOS: use `.venv/bin/python` instead of `.venv\Scripts\python`.)

---

## Usage

The CLI has six subcommands: `capture`, `replay`, `alerts`, `events`, `dashboard`, and `init`.

### Quick demo (no network, no elevation)

For an end-to-end walkthrough — synthesize mixed benign + attack traffic, detect, then pivot from an alert to the traffic behind it — run the bundled demo:

    python examples/demo.py

See [examples/README.md](examples/README.md) for what it does.

### Replay a pcap and view the alerts
    .venv\Scripts\python -m intrusionDetection replay --pcap scan.pcap --db alerts.db
    .venv\Scripts\python -m intrusionDetection alerts --db alerts.db
Real output from a 20-port scan pcap with the default thresholds:
    stop_reason: end_of_pcap
    packets seen: 20
    packets observed: 20
    packets skipped: 0
    alerts written: 1
    packets by proto:
    icmp: 0
    non_ip: 0
    other_ip: 0
    tcp: 20
    udp: 0

    timestamp detector sev src_ip summary
    1 1970-01-01T00:01:41+00:00 port_scan high 10.0.0.5 Port scan from 10.0.0.5: 15 distinct ports in 10s

    1 alert(s).


The `1970-01-01` timestamp is because the pcap's packets are stamped at epoch second 100, not the current time — correct behavior for a historical capture.

### Forensic context: recording observations

By default the tool stores **only alerts** — the detections, not the traffic that produced them. For incident response you often want the other half: "an alert fired for 10.0.0.5; what did 10.0.0.5 actually send?" Passing `--record-events` to `capture` or `replay` persists a compact row per observation (timestamp, src/dst IP, dst port, proto, and a packet kind such as `syn`/`synack`/`udp`) to the `events` table, so an alert can be traced back to its traffic:

    .venv\Scripts\python -m intrusionDetection replay --pcap scan.pcap --db alerts.db --record-events
    .venv\Scripts\python -m intrusionDetection alerts --db alerts.db
    .venv\Scripts\python -m intrusionDetection events --db alerts.db --src-ip 10.0.0.5

`--record-events` is **off by default** on purpose: it adds a per-packet write cost and grows the database roughly in proportion to traffic volume, which is the wrong default for a long-running live capture. Turn it on when you want the forensic trail — a short replay, or a capture you are actively triaging. Writes are buffered and flushed in batches to keep the overhead bounded. The `events` subcommand always exits 0 on a successful read; an empty result most often means the run was done without `--record-events`.

### Live capture

From an Administrator PowerShell:
    .venv\Scripts\python -m intrusionDetection capture --stop-after-seconds 60
Real output from a 5-second run on a home link:
    stop_reason: duration
    packets seen: 793
    packets observed: 783
    packets skipped: 10
    alerts written: 3
    packets by proto:
    icmp: 0
    non_ip: 10
    other_ip: 0
    tcp: 744
    udp: 39


A `WARNING: Socket ... failed with ''. It was closed.` line on stderr is expected; it is scapy's logger on the interrupt path and is documented in [TESTING.md](TESTING.md).

### Dashboard

    .venv\Scripts\python -m intrusionDetection dashboard --db alerts.db

Then open <http://127.0.0.1:5000>. The HTML view is a table of recent alerts; `/api/alerts?limit=N` returns the same data as JSON. When a capture or replay was run with `--record-events`, `/api/events?src_ip=<ip>&limit=N` returns the recorded observations for a given source as JSON — the forensic pivot from an alert to the traffic behind it.

The dashboard is **read-only** and **has no authentication**. It binds to 127.0.0.1 by default. Do not expose it; see [SECURITY.md](SECURITY.md).

### Thresholds

Every detector threshold is a CLI flag derived from `DetectorConfig`'s fields. `--help` on any subcommand lists them.
Examples:
    .venv\Scripts\python -m intrusionDetection replay --pcap scan.pcap
    --port-scan-min-distinct-ports 10
    --brute-force-sensitive-ports 22,3389
    --spike-global-min-packets 5000

---

## Project structure
    src/intrusionDetection/
    ├── __main__.py    CLI (argparse, six subcommands)
    ├── config.py      DetectorConfig dataclass (thresholds, validation)
    ├── packet.py      PacketObservation + from_scapy adapter
    ├── capture.py     Driver: sniff() → detectors → store (+ event recording)
    ├── store.py       SQLite schema, AlertStore, value objects
    ├── dashboard.py   Flask app factory (read-only, HTML + JSON)
    └── detectors/
        ├── __init__.py   Detector protocol + build_detectors factory
        ├── port_scan.py
        ├── brute_force.py
        ├── spike.py
        └── global_spike.py

    tests/     pytest suite: unit tests per detector/module, plus
               end-to-end pcap-replay scenarios in test_scenarios.py and
               incident-response walkthroughs in test_real_world_scenarios.py
    examples/  demo.py — runnable end-to-end walkthrough (no network needed)

Top-level docs: `README.md`, `TESTING.md`, `SECURITY.md`.

The package is import-name `intrusionDetection` (camelCase), installed from the distribution name `intrusion-detection`.

---

## How it's tested

- **271 pytest tests**, 94% branch coverage. Run with `.venv\Scripts\python -m pytest tests/ --cov=intrusionDetection`.
- **9 manual end-to-end tests** covering live capture, the real Flask server, and the error paths that CI cannot reach.
- **Ruff linting** (`ruff check .`), enforced by a dedicated CI job. Config and the few documented rule exceptions are in `pyproject.toml`.

Full test log, coverage table, and the three bugs that testing found: see [TESTING.md](TESTING.md).

CI runs on Ubuntu + Windows × Python 3.12 + 3.13. Live capture is not tested in CI (no Npcap, no elevation on runners); that limitation is named in TESTING.md, not hidden.

---

## Known limitations

These are honest limitations of the current design, not bugs. Each is documented in the relevant module's docstring.

**Detection:**
- **Slow scans are missed.** A scan at one port per 10 seconds never reaches the 10-second-window threshold. Pinned as a known limitation by a test.
- **Connection reuse defeats brute-force detection.** The detector counts SYNs; a spray over one TCP connection produces one SYN.
- **A distributed flood across many sources is only caught by `global_spike`.** No single source is anomalous, so `spike` stays quiet by design.
- **Thresholds are plausible defaults, not tuned.** They are not the result of a measurement campaign.

**Storage:**
- **`STRICT` tables and `typeof` checks do not reject coercible values.** SQLite coerces `"22"` to INTEGER before the check runs; strict enforcement is the value-object layer's job. See the `store.py` module docstring. **No retention or expiry.** The database grows until the operator prunes it. This matters more with `--record-events`, which writes a row per observation; it is off by default for exactly this reason and is intended for bounded replays or active triage, not an always-on live capture.
- **No schema migrations.** A database created by an older version
  will not pick up a new constraint; delete and recreate is the
  workaround.

**Dashboard:**
- **No authentication, no TLS, no CSRF protection, no security headers.** It is a localhost tool. Do not expose it.
- **No pagination, no live updates, no per-alert detail page.** Each is a stated design choice.

**Runtime:**
- **Live capture on Windows requires elevation.** Npcap refuses non-elevated processes.
- **No sampling.** On a saturated link the driver will fall behind and the kernel will drop packets invisibly. For this project's scale this is fine; for production, use a C-based capture library and Python for detection only.
- **The global spike detector's memory grows with packet rate.**  Named as the memory hotspot in its docstring.
- **Detector state is not persisted.** Restarting the tool loses the  rolling-window state.

---

## License

MIT. See [LICENSE](LICENSE).

## Authorized use

This tool is for monitoring networks you own or have written authorization to monitor. Using it on networks you do not administer is a criminal offense in many jurisdictions. Read [SECURITY.md](SECURITY.md) before running it.