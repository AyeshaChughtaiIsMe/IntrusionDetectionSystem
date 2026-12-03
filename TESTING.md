# TESTING

This document has two tiers:

1. **Automated pytest suite** — 271 tests, run on every push via GitHub Actions. Fast, deterministic, no network or elevation required.
2. **Manual test log** — nine end-to-end tests run by me on Windows 11 with Npcap, pasted into this document with the observed output. This tier covers what the automated suite structurally cannot: live capture, the real Flask server, elevation behavior, the scapy socket warning.

Every number in this document is measured. The test count is from a
real `pytest` run; the coverage percentages are from a real
`--cov-report`; the manual-test outputs are pasted verbatim from real
runs. Nothing here is estimated or "should pass."

---

## Automated suite

### Summary

| Test files            | 12                                    |
| Tests                 | 271 passed, 0 failed                  |
| Runtime               | 4.41s (Linux, Python 3.13.18)         |
| Overall coverage      | 94%                                   |
| CI matrix             | Ubuntu + Windows × Python 3.12 + 3.13 |
| CI coverage policy    | Report only, no `--cov-fail-under`    |

### Test files and counts

| File                           | Tests | What it covers                                                                                                            |
|--------------------------------|-------|---------------------------------------------------------------------------------------------------------------------------|
| `test_packet.py`               | 14    | `PacketObservation` dataclass, `from_scapy` adapter, TCP flag constants                                                   |
| `test_config.py`               | 33    | `DetectorConfig` defaults, validation, `from_overrides`, immutability                                                     |
| `test_store.py`                | 53    | SQLite schema, alert + event reads/writes, transactions, `STRICT` tables, value-object validation                         |
| `test_port_scan.py`            | 19    | Port-scan detector: firing, filtering, cooldown, reset                                                                    |
| `test_brute_force.py`          | 21    | Brute-force detector: SYN filtering, per-port keying, cooldown                                                            |
| `test_spike.py`                | 17    | Per-source spike detector: no-proto-filter, per-source keying                                                             |
| `test_global_spike.py`         | 19    | Global spike detector: aggregate keying, scalar cooldown, sentinel                                                        |
| `test_capture.py`              | 26    | `run_pcap`/`run_capture` with mocked `sniff`, empty-input guards, `_event_kind`, `_EventRecorder` batching                |
| `test_cli.py`                  | 26    | All six subcommands (incl. `events`), `--record-events`, exit codes, flag plumbing, error paths                           |
| `test_dashboard.py`            | 26    | Flask routes, `/api/alerts` + `/api/events` JSON, HTML escaping, `503` on unopenable DB                                   |
| `test_scenarios.py`            | 6     | Pipeline scenarios: SSH spray, nmap scan, DDoS, benign browsing, mixed attacks, slow scan                                 |
| `test_real_world_scenarios.py` | 11    | Incident-response workflows: FTP/RDP brute force, multi-host recon, two simultaneous attackers, alert-storm               |
|    <continuation>              |       | suppression, cooldown-expiry re-attack, analyst triage + forensic pivot (store, CLI, dashboard), off-by-default recording |

### Coverage by module

| Module                    | Coverage  | What's uncovered                                                                                        |
|---------------------------|-----------|---------------------------------------------------------------------------------------------------------|
| `__init__.py`,            |           |                                                                                                         | 
|`config.py`,               |           |                                                                                                         |
|`packet.py`,               |           |                                                                                                         |
|`detectors/__init__.py`,   |100%       | (8 files at complete coverage)                                                                          |
|`port_scan.py`,            |           |                                                                                                         |
|`brute_force.py`,          |           |                                                                                                         | 
|`spike.py`,                |           |                                                                                                         |
|`global_spike.py`          |           |                                                                                                         |
| `__main__.py`             | 81%       | `_cmd_dashboard` body (Flask server, needs a subprocess), some `except` arms needing real SQLite errors |
| `capture.py`              | 95%       | `KeyboardInterrupt` branch, some error-path lines                                                       |
| `dashboard.py`            | 96%       | Lines 226–227 (the `_cmd_dashboard` `KeyboardInterrupt` branch, tested manually)                        |
| `store.py`                | 99%       | Line 242 (one branch of the type-check helpers)                                                         |
|TOTAL                      |94%        |                                                                                                         |

### What the automated suite does not test, and why

- **Live capture in CI.** GitHub Actions runners have no Npcap, no elevation, and no network interface the tests can rely on. The capture driver's logic is tested via a mocked `scapy.sniff` (`tests/test_capture.py`); the live path is in the manual test log below. This is stated in `README.md` as a known limitation.
- **Real Flask server.** The dashboard is tested via Flask's `test_client`, not a running server. The manual test log covers the real server.
- **Multi-process concurrency.** WAL mode's rationale is one writer + N readers in separate processes. Testing it for real needs `multiprocessing`, which is flaky on CI. The pragmas are tested; SQLite's concurrent-access behavior is SQLite's contract.
- **Crash recovery.** Would need a subprocess + SIGKILL; out of scope. The transactional guarantee is tested; process-kill recovery is SQLite's.
- **Schema migrations.** There is no migration framework; there is nothing to test. Documented as a limitation in `store.py`.

### Fixtures (`tests/conftest.py`)

- `alerts_db` — an open `AlertStore` in `tmp_path`, closed on teardown.
- `alerts_db_path` — the path to a fresh DB, not opened (for dashboard tests).
- `seeded_store` — `alerts_db` with three known alerts.
- `make_obs`, `make_tcp_syn`, `make_tcp_synack`, `make_udp`, `make_icmp` — `PacketObservation` factories with defaults.
- `packet_seq` — builds N observations at controlled timestamps.
- `fast_config` — a `DetectorConfig` with low thresholds, opt-in per test.
- `synthetic_pcap` — writes a pcap to `tmp_path` (never the repo).

**No autouse fixtures.** Each test constructs the config it uses; a reader of a test file sees the config in front of them rather than having to guess what an autouse fixture overrode.

---

## Manual test log

Nine manual tests run on Windows 11, Python 3.12.10, Npcap installed. 
Every command below is run from the project root. 
The `$env:TEMP\ids_test` working directory is created once at the start of the session.

### Manual test 1 — live capture, 5 seconds
Command:
    .venv\Scripts\python -m intrusionDetection capture --stop-after-seconds 5
    echo "exit: $LASTEXITCODE"
Result:
    WARNING: Socket <scapy.arch.libpcap.L2pcapListenSocket object at 0x000001B6AA35A650> failed with ''. It was closed.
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
    exit: 0


**Proves:** Live capture works end-to-end on a real interface with a real (elevated) process. The driver classified 783 packets, dropped 10 as non-IP, fired 3 alerts against the production default thresholds, and exited cleanly on the time limit. This is the one path the automated suite structurally cannot test.

**Notes:** The `WARNING: Socket ... failed with ''. It was closed.` line is scapy's own logger, emitted on the interrupt path. It is cosmetic, goes to stderr, and is documented as a known artifact — it does not indicate a failure.

### Manual test 2 — pcap replay produces an alert
Command:
    @'
    from scapy.layers.inet import IP, TCP
    from scapy.utils import wrpcap
    import os
    path = os.path.join(os.environ["TEMP"], "ids_test", "test_scan.pcap")
    pkts = []
    for i in range(20):
    p = IP(src="10.0.0.5", dst="10.0.0.9") / TCP(dport=1000 + i, flags="S")
    p.time = 100.0 + i * 0.1
    pkts.append(p)
    wrpcap(path, pkts)
    print("wrote", path)
    '@ | Out-File -FilePath "$env:TEMP\ids_test\make_scan.py" -Encoding utf8

    .venv\Scripts\python "env:TEMP\ids_test\make_scan.py" .venv\Scripts\python -m intrusionDetection replay --pcap "env:TEMP\ids_test\test_scan.pcap" --db "env:TEMP\ids_test\test_scan.db" .venv\Scripts\python -m intrusionDetection alerts --db "env:TEMP\ids_test\test_scan.db"
    echo "alerts exit: $LASTEXITCODE"
Result:
    wrote C:\Users\********\AppData\Local\Temp\ids_test\test_scan.pcap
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
    alerts exit: 0


**Proves:** The full offline pipeline works: a 20-port scan pcap is read, the port-scan detector fires at the 15-port default threshold, the alert is written to SQLite, and the `alerts` CLI reads it back. The `1970-01-01` timestamp is because the test sets `p.time = 100.0` (the pcap's epoch), not the current time — that is correct behavior for a historical capture.

### Manual test 3 — `alerts` on an empty database
Command:
    .venv\Scripts\python -m intrusionDetection init --db "env:TEMP\ids_test\empty_test.db" .venv\Scripts\python -m intrusionDetection alerts --db "env:TEMP\ids_test\empty_test.db"
    echo "alerts exit: $LASTEXITCODE"
Result:
    Initialized database at C:\Users\********\AppData\Local\Temp\ids_test\empty_test.db
    No alerts in C:\Users\********\AppData\Local\Temp\ids_test\empty_test.db.
    alerts exit: 0


**Proves:** `init` creates the schema, `alerts` on a fresh DB prints the empty-state message, and the exit code is **0** — the deliberate exception to the 0/1/2 convention. "No alerts" is a normal empty result, not a negative one.

### Manual test 4 — dashboard happy path
Command:
    Start-Process -NoNewWindow -FilePath ".venv\Scripts\python.exe" -ArgumentList '-m','intrusionDetection','dashboard','--db',"env:TEMP\ids_test\test_scan.db",'--port','5070' -RedirectStandardOutput "env:TEMP\ids_test\dash_out.txt" -RedirectStandardError "$env:TEMP\ids_test\dash_err.txt"
    Start-Sleep -Seconds 3

    (Second Terminal Window)
    try { (Invoke-WebRequest -Uri http://127.0.0.1:5070/api/alerts -UseBasicParsing).Content } catch { _.ErrorDetails.Message } try { (Invoke-WebRequest -Uri http://127.0.0.1:5070/ -UseBasicParsing).StatusCode } catch { _.Exception.Response.StatusCode.value__ }
Result:
    {"alerts":[{"detail":{"distinct_ports":15,"sample_ports":[1000,1001,1002,1003,1004,1005,1006,1007,1008,1009],"window_seconds":10.0},"detector":"port_scan","dst_ip":null,"severity":"high","src_ip":"10.0.0.5","summary":"Port scan from 10.0.0.5: 15 distinct ports in 10s","timestamp":101.4,"timestamp_iso":"1970-01-01T00:01:41+00:00"}],"count":1,"limit":50,"total":1}

    200


**Proves:** The real Flask server, on a real port, serves the real alert from the real database. The JSON `detail` is a parsed object (not a double-encoded string), `timestamp_iso` is formatted, `count`/`total`/`limit` are present, and the HTML view returns 200. The test client tests in `test_dashboard.py` cover the same routes; this manual test proves the same behavior in a real browser-facing server.

### Manual test 5 — dashboard returns 503 on an unopenable database
Command:
    Start-Process -NoNewWindow -FilePath ".venv\Scripts\python.exe" -ArgumentList '-m','intrusionDetection','dashboard','--db',"C:\no\such\dir\alerts.db",'--port','5071' -RedirectStandardOutput "env:TEMP\ids_test\dash_out2.txt" -RedirectStandardError "env:TEMP\ids_test\dash_err2.txt"
    Start-Sleep -Seconds 3

    (Second Terminal Window)
    try { Invoke-WebRequest -Uri http://127.0.0.1:5071/api/alerts -UseBasicParsing } catch { .ErrorDetails.Message }
    try { Invoke-WebRequest -Uri http://127.0.0.1:5071/ -UseBasicParsing } catch { $.Exception.Response.StatusCode.value__ }
Result:
    503
    {"error":"The alerts database could not be opened. The configured database path is invalid or the file is unreadable."}

    503


**Proves:** A bad `--db` path produces a clean **503** with a structured error on both routes, not a 500 with a traceback. The HTML route returns the "Dashboard unavailable" page; the JSON route returns `{"error": "..."}`. This is the fix for the bug found by the manual tier — see the Findings section.

### Manual test 6 — dashboard with no `--db` uses `alerts.db` in the CWD
Command:
    New-Item -ItemType Directory -Path "env:TEMP\ids_test\nodb" -Force | Out-Null Set-Location "env:TEMP\ids_test\nodb"
    & "C:\Users\********\IntrusionDetection.venv\Scripts\python.exe" -m intrusionDetection dashboard --port 5072

    (Second Terminal Window)
    try { (Invoke-WebRequest -Uri http://127.0.0.1:5072/api/alerts -UseBasicParsing).Content } catch { $_.ErrorDetails.Message }
Result:
    Serving Flask app 'intrusionDetection.dashboard'

    Debug mode: off

    Running on http://127.0.0.1:5072
    ...
    127.0.0.1 - - [02/Dec/2026 17:16:16] "GET /api/alerts HTTP/1.1" 200 -

    (And in first terminal after pressing "Ctrl+C")
    Test-Path "$env:TEMP\ids_test\nodb\alerts.db"
    True


**Proves:** The default `--db` is `alerts.db` in the current working directory, and the dashboard creates it on first request. The file lands in the CWD, which is what the `--db` help text says.

### Manual test 7 — replay on a missing pcap is a usage error
Command:
    .venv\Scripts\python -m intrusionDetection replay --pcap "env:TEMP\ids_test\nope.pcap" --db "env:TEMP\ids_test\x.db"
    echo "exit: $LASTEXITCODE"
Result:
    [error] pcap file not found: C:\Users\********\AppData\Local\Temp\ids_test\nope.pcap
    exit: 2


**Proves:** The CLI's `[error]` prefix appears on stderr, the message names the path, and the exit code is 2 (usage error). This is the "fail loudly at the boundary" behavior for a file the user named but that doesn't exist.

### Manual test 8 — a typo'd flag is a usage error
Command:
    .venv\Scripts\python -m intrusionDetection capture --port-scan-min-portz 5
    echo "exit: $LASTEXITCODE"
Result:
    usage: intrusion-detection [-h] COMMAND ...
    intrusion-detection: error: unrecognized arguments: --port-scan-min-portz 5
    exit: 2


**Proves:** A typo'd threshold flag is rejected by argparse with a clear message and exit 2, not silently ignored. If argparse accepted unknown flags, a mistyped `--port-scan-min-portz` would silently leave the default threshold in place — the exact "my flag didn't do anything" failure the CLI's strict parsing prevents.

### Manual test 9 — the scapy socket warning on the interrupted-pcap path
Command:
    @'
    from scapy.layers.inet import IP, TCP
    from scapy.utils import wrpcap
    import os
    path = os.path.join(os.environ["TEMP"], "ids_test", "long.pcap")
    pkts = [IP() / TCP(dport=80) for _ in range(100)]
    for i, p in enumerate(pkts):
    p.time = 100.0 + i
    wrpcap(path, pkts)
    print("wrote", path)
    '@ | Out-File -FilePath "$env:TEMP\ids_test\make_long.py" -Encoding utf8

    .venv\Scripts\python "env:TEMP\ids_test\make_long.py" .venv\Scripts\python -m intrusionDetection replay --pcap "env:TEMP\ids_test\long.pcap" --db "$env:TEMP\ids_test\long.db" --stop-after-packets 10
Result:
    wrote C:\Users\********\AppData\Local\Temp\ids_test\long.pcap
    WARNING: Socket <scapy.utils.PcapReader object at 0x000001AAD66C1220> failed with ''. It was closed.
    stop_reason: packet_limit
    packets seen: 10
    packets observed: 10
    packets skipped: 0
    alerts written: 0
    packets by proto:
    icmp: 0
    non_ip: 0
    other_ip: 0
    tcp: 10
    udp: 0


**Proves:** `--stop-after-packets 10` stops at exactly 10 (not 11), and `stop_reason` is the accurate `packet_limit` — this is the regression test for `stop_reason` bug (see Findings). The scapy socket warning is the same cosmetic artifact as manual test 1; it appears when the pcap reader is interrupted, goes to stderr, and does not affect the stats.

---

## Findings

Bugs found during the project, in the order they were found. Each entry: what it was, how it was found, root cause, fix, and the test that pins it.

### 1. `stop_reason` lied when the packet cap was hit

- **Found by:** manual verification of `run_pcap` with `--stop-after-packets`.
- **Symptom:** `stop_reason` reported `end_of_pcap` on a 100-packet pcap that was stopped at 10 by the packet cap. `packets_seen` was correctly 10, so the count was right and the reason was wrong.
- **Root cause:** scapy's `PcapReader` catches the `_StopCapture` exception we raise from the `prn` callback in offline mode and closes the reader, returning as if the file ended. The `except_StopCapture` block never ran, so `stop_reason` fell through to the "normal end" branch.
- **Fix:** `_StopSignal` dataclass mutated by the callback *before* it raises; the driver reads the signal's reason after `sniff()` returns (whether it returned normally or via exception). The state carries the reason, not the control flow.
- **Pinned by:** `test_run_pcap_with_stop_after_packets` (asserts `stop_reason == "packet_limit"`) and manual test 9.

### 2. `typeof` and `STRICT` do not reject coercible wrong-typed values

- **Found by:** automated test-writing. A test asserting that `timestamp="NOT A FLOAT"` would be rejected by the `typeof(timestamp) = 'real'` CHECK passed, and a test asserting `dst_port="22"` would be rejected by `STRICT` **did not** — SQLite coerced `"22"` to INTEGER 22, the stored value was INTEGER, and both constraints passed.
- **Root cause:** SQLite applies type affinity to values on insert *before* checking `STRICT` and *before* evaluating `typeof`. A coercible string becomes the target type, so `typeof` sees the coerced type. `STRICT` rejects only non-coercible values.
- **Fix:** value-object `__post_init__` validation in `Alert` and `EventRow`, which checks the *Python* type at construction — rejecting `"22"`, `True` (a bool that `isinstance(x, int)` would accept), and dicts where a JSON string is expected.
- **Pinned by:** `test_value_object_event_rejects_coercible_string_dst_port` (the value-object layer) paired with `test_schema_accepts_coercible_string_dst_port` (the schema layer) — together they document *why* both layers exist. Also `test_value_object_alert_rejects_bool_timestamp`, `test_value_object_alert_rejects_dict_detail_json`.
- **Documented in:** `store.py`'s module docstring ("Type enforcement: three layers") and `README.md`'s limitations.

### 3. Dashboard returned 500 instead of 503 for an unopenable database

- **Found by:** Manual test tier. `dashboard --db C:\no\such\dir\alerts.db` returned the correct HTML error page on `/` (503) but Flask's default 500 on `/api/alerts`.
- **Root cause:** the JSON branch of `_open_store_or_error` returned a 3-tuple `(None, jsonify(...), 503)` where the helper's contract is a 2-tuple `(AlertStore | None, Response | None)`. The caller unpacked the 3-tuple into 2 names, raising `ValueError`, which Flask turned into a 500. The HTML branch returned a 2-tuple and worked.
- **Fix:** set `status_code = 503` on the `jsonify` response and return a 2-tuple. Two-line change.
- **Pinned by:** `test_index_unopenable_db_returns_503_html`, `test_api_unopenable_db_returns_503_json`, `test_api_bad_limit_still_400_before_db_open` (the last pins the ordering: bad `?limit` is a 400, not a 503).
- **Process note:** the three tests that would have caught this existed before the manual test, but were not in the file when pytest ran (a paste omission, not a code issue). The manual tier found the bug; the tests were then confirmed to be in the file and to fail against the broken code before the fix was applied. This is the manual tier doing its job.

---

## Known limitations

These are honest limitations, not bugs. Each is stated in the relevant module's docstring and in `README.md` where a user would see it.

- **Live capture is not tested in CI.** No Npcap, no elevation, no reliable NIC on CI runners. Covered by manual tests 1 and 9 only.
- **The dashboard is not tested against a real browser in CI.** Flask test client only; manual tests 4–6 cover the real server.
- **Slow scans are missed.** The port-scan detector's 10-second window cannot see one port per 10 seconds. Pinned by `test_scenario_slow_scan_is_missed`, which asserts the miss so a future fix forces a conscious documentation change.
- **Connection reuse defeats brute-force detection.** A spray over one TCP connection produces one SYN. The detector counts SYNs.
- **`STRICT` and `typeof` do not enforce strict typing for coercible values.** Value-object validation is the strict layer. See Finding 2.
- **No retention or expiry.** The database grows until the operator prunes it. Documented in `SECURITY.md`.
- **No schema migrations.** `CREATE TABLE IF NOT EXISTS` will not apply a new constraint to an existing database. Delete and recreate is the workaround until a migration framework is added.
- **The dashboard has no authentication, no pagination, no live updates, and no detail view.** Each is a stated design choice, not an oversight.
- **Global spike detector memory grows with packet rate.** The per-source detector's list is bounded by source count; the global detector's window is bounded by total packet rate. On a saturated link this is the memory hotspot.
- **Detector state is not persisted.** Restart loses rolling-window state. Windows are seconds-to-minutes, so a restart loses at most one window.

---

## How to run

### Automated suite (any machine, no elevation)
Command:
    .venv\Scripts\python -m pip install -e ".[dev]"
    .venv\Scripts\python -m pytest tests/ --cov=intrusionDetection --cov-report=term-missing
Result:
    271 passed
    Total 94%

### Manual tier (Windows 11 + Npcap)

The nine manual tests in this document are run from an elevated PowerShell for the live-capture tests, and a normal PowerShell for the rest. The working directory `$env:TEMP\ids_test` is created once at the start. Each test's command and observed output are in this document; the commands are copy-pasteable as-is.