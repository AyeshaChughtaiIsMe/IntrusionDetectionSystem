"""Tests for ``intrusionDetection.__main__``.

The CLI is tested via ``main(argv)`` rather than by spawning a
subprocess. That is the whole point of the ``main(argv=None) -> int``
contract: a test passes a list of args, gets back an exit code, and
captures stdout/stderr. A subprocess test would be slower, platform-
specific (Windows subprocess quirks), and would lose traceback detail
on failure.

**Two exit mechanisms, both tested.** ``main()`` returns an int for
subcommand dispatch, but argparse's own errors (missing subcommand,
unknown flag) raise ``SystemExit`` — see the ``__main__`` module
docstring. The tests pin both halves: ``test_help_exits_0`` and
``test_no_args_exits_2`` use ``pytest.raises(SystemExit)``; the
subcommand tests assert on ``main()``'s returned int.

What is tested:

- **Exit codes** for every subcommand (0/1/2 per the module's
  convention) and for argparse's parse-error paths (via
  ``SystemExit.code``).
- **Stdout format** for ``capture``/``replay`` (the multi-line human
  format) and ``alerts`` (the table).
- **The "no alerts → exit 0" decision** — a deliberate departure
  from the 0/1/2 convention, and the one place a test can pin it
  unambiguously.
- **Config flag plumbing** — a ``--port-scan-min-distinct-ports 5``
  actually reaches the detector (via an alert with the right
  summary), not just "argparse accepted it."
- **Error paths** — missing pcap, typo'd flag, bad DB path — produce
  exit 2 with a message on stderr.

What is *not* tested here:

- **``dashboard``** — it blocks on a server and is tested in
  ``test_dashboard.py`` via ``create_app`` + test client. The CLI
  wrapper is a thin call to ``app.run()`` that isn't usefully
  testable without a subprocess.
- **``capture`` end-to-end with a live interface** — needs a NIC
  and elevation. The mocked-``sniff`` tests in ``test_capture.py``
  cover the driver; the CLI's ``_cmd_capture`` is tested with a
  mocked ``run_capture`` here (the CLI's job is to print stats and
  return the exit code, which is testable without scapy).
- **The scapy socket warning on the interrupted-pcap path** —
  documented as cosmetic in TESTING.md; a test that asserted
  "stderr is empty" would be testing scapy, not us.

Capturing stdout/stderr: pytest's ``capsys`` fixture, which is
preferred over monkeypatching ``sys.stdout`` because it restores
state automatically and handles encoding. Every assertion on printed
output goes through ``capsys.readouterr()``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from intrusionDetection.__main__ import main
from intrusionDetection.store import Alert, AlertStore

# ---------------------------------------------------------------------------
# Top-level parser behavior
# ---------------------------------------------------------------------------


def test_no_args_exits_2(capsys):
    """Running with no subcommand is a usage error (exit 2), not help (exit 0).

    argparse raises ``SystemExit(2)`` on a required-argument miss; it
    does not return 2 from ``main()``. This is argparse's stdlib
    contract, and it's the same mechanism ``test_help_exits_0`` uses
    (for exit 0). The distinction — "subcommand returns a code" vs.
    "argparse raises on a parse error" — is the CLI's actual two-part
    contract, and both parts are pinned here.

    The stderr assertion is the second half: argparse also prints a
    usage message, and the message names the missing argument.
    """
    with pytest.raises(SystemExit) as excinfo:
        main([])
    assert excinfo.value.code == 2
    err = capsys.readouterr().err
    assert "COMMAND" in err or "required" in err.lower()


def test_help_exits_0(capsys):
    """``--help`` is a success exit (0)."""
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    # argparse's --help raises SystemExit(0), not returns. That's the
    # stdlib contract, and it's why this test uses raises rather than
    # asserting on main's return value.
    assert excinfo.value.code == 0


def test_unknown_subcommand_exits_2(capsys):
    """An unknown subcommand is a usage error (argparse exits 2)."""
    with pytest.raises(SystemExit) as excinfo:
        main(["notacommand"])
    assert excinfo.value.code == 2


# ---------------------------------------------------------------------------
# init
# ---------------------------------------------------------------------------


def test_init_creates_database(tmp_path, capsys):
    """``init --db PATH`` creates the database file and exits 0."""
    db = tmp_path / "test.db"
    rc = main(["init", "--db", str(db)])
    assert rc == 0
    assert db.exists()
    out = capsys.readouterr().out
    assert "Initialized database" in out


def test_init_default_db_is_alerts_db_in_cwd(tmp_path, monkeypatch, capsys):
    """With no ``--db``, the database is ``alerts.db`` in the CWD."""
    monkeypatch.chdir(tmp_path)
    rc = main(["init"])
    assert rc == 0
    assert (tmp_path / "alerts.db").exists()


# ---------------------------------------------------------------------------
# alerts
# ---------------------------------------------------------------------------


def test_alerts_empty_database_exits_0(tmp_path, capsys):
    """``alerts`` on an empty DB is exit 0 with a "No alerts" line.

    This is the deliberate departure from the 0/1/2 convention: "no
    alerts" is a normal empty result, not a negative result. Pinned
    here so a future change to exit 1 is a conscious decision.
    """
    db = tmp_path / "test.db"
    main(["init", "--db", str(db)])
    capsys.readouterr()  # discard init output
    rc = main(["alerts", "--db", str(db)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "No alerts" in out


def test_alerts_with_rows_prints_table(tmp_path, capsys):
    """``alerts`` on a populated DB prints the header and the rows."""
    db = tmp_path / "test.db"
    with AlertStore(db) as s:
        s.write_alert(Alert(
            timestamp=1700000000.0, detector="port_scan",
            src_ip="10.0.0.5", dst_ip=None, severity="high",
            summary="test scan",
        ))
    capsys.readouterr()  # discard any setup output
    rc = main(["alerts", "--db", str(db)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "port_scan" in out
    assert "10.0.0.5" in out
    assert "test scan" in out
    assert "1 alert(s)" in out


def test_alerts_limit(tmp_path, capsys):
    """``alerts --limit N`` caps the number of printed rows."""
    db = tmp_path / "test.db"
    with AlertStore(db) as s:
        for i in range(5):
            s.write_alert(Alert(
                timestamp=float(i), detector="t", src_ip="10.0.0.1",
                dst_ip=None, severity="low", summary=f"alert-{i}",
            ))
    capsys.readouterr()
    rc = main(["alerts", "--db", str(db), "--limit", "2"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "alert-4" in out
    assert "alert-3" in out
    assert "alert-0" not in out


# ---------------------------------------------------------------------------
# replay
# ---------------------------------------------------------------------------


def _write_scan_pcap(path: Path) -> None:
    """Write a pcap of five SYNs to five ports, for replay tests."""
    from scapy.layers.inet import IP, TCP
    from scapy.utils import wrpcap
    pkts = []
    for i, port in enumerate([22, 23, 80, 443, 8080]):
        p = IP(src="10.0.0.5", dst="10.0.0.9") / TCP(dport=port, flags="S")
        p.time = 100.0 + i
        pkts.append(p)
    wrpcap(str(path), pkts)


def test_replay_prints_stats_and_exits_0(tmp_path, capsys):
    """``replay`` prints the stats block and exits 0 on a clean run."""
    pcap = tmp_path / "scan.pcap"
    _write_scan_pcap(pcap)
    db = tmp_path / "test.db"
    rc = main([
        "replay", "--pcap", str(pcap), "--db", str(db),
        "--port-scan-min-distinct-ports", "5",
        "--port-scan-window-seconds", "10.0",
        "--port-scan-cooldown-seconds", "60.0",
        "--brute-force-min-attempts", "99",
        "--spike-per-source-min-packets", "99",
        "--spike-global-min-packets", "99",
    ])
    assert rc == 0
    out = capsys.readouterr().out
    assert "stop_reason: end_of_pcap" in out
    assert "packets seen: 5" in out
    assert "alerts written: 1" in out


def test_replay_config_flag_reaches_detector(tmp_path, capsys):
    """``--port-scan-min-distinct-ports 99`` prevents port_scan from firing.

    This pins the *plumbing*: the flag reaches ``DetectorConfig`` and
    therefore the detector. If the flag were silently ignored, the
    detector would fire on 15 ports (which is exactly the default
    threshold, so a scan of exactly 15 ports fires by default). The
    test uses a 15-port scan pcap and sets the threshold to 99 to
    prove the override lands.

    The earlier draft of this test used 5 ports, which is below the
    default threshold of 15, so the default detector would not have
    fired either — the test would have passed regardless of whether
    the flag reached the config. That was a test bug, caught and
    fixed before the test was committed. The comment is left in
    because the reasoning is non-obvious from the test alone.
    """
    from scapy.layers.inet import IP, TCP
    from scapy.utils import wrpcap
    pkts = []
    for i in range(15):
        p = IP(src="10.0.0.5", dst="10.0.0.9") / TCP(dport=1000 + i, flags="S")
        p.time = 100.0 + i
        pkts.append(p)
    pcap = tmp_path / "scan15.pcap"
    wrpcap(str(pcap), pkts)

    db = tmp_path / "test.db"
    rc = main([
        "replay", "--pcap", str(pcap), "--db", str(db),
        "--port-scan-min-distinct-ports", "99",  # above the 15 seen
        "--port-scan-window-seconds", "60.0",
        "--port-scan-cooldown-seconds", "60.0",
        "--brute-force-min-attempts", "99",
        "--spike-per-source-min-packets", "99",
        "--spike-global-min-packets", "99",
    ])
    assert rc == 0
    out = capsys.readouterr().out
    assert "alerts written: 0" in out


def test_replay_missing_pcap_exits_2_with_error(tmp_path, capsys):
    """A missing pcap file is exit 2 with an ``[error]`` line on stderr."""
    rc = main([
        "replay", "--pcap", str(tmp_path / "nope.pcap"),
        "--db", str(tmp_path / "test.db"),
    ])
    assert rc == 2
    err = capsys.readouterr().err
    assert "[error]" in err
    assert "not found" in err.lower()


def test_replay_empty_pcap_exits_2(tmp_path, capsys):
    """An empty pcap is exit 2 with an ``[error]`` line."""
    empty = tmp_path / "empty.pcap"
    empty.write_bytes(b"")
    rc = main([
        "replay", "--pcap", str(empty),
        "--db", str(tmp_path / "test.db"),
    ])
    assert rc == 2
    err = capsys.readouterr().err
    assert "[error]" in err


def test_replay_record_events_reports_count(tmp_path, capsys):
    """``replay --record-events`` records a row per packet and reports it."""
    pcap = tmp_path / "scan.pcap"
    _write_scan_pcap(pcap)
    db = tmp_path / "test.db"
    rc = main(["replay", "--pcap", str(pcap), "--db", str(db), "--record-events"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "events recorded: 5" in out


def test_replay_without_record_events_reports_zero(tmp_path, capsys):
    """Without the flag the stats report zero events (the honest default)."""
    pcap = tmp_path / "scan.pcap"
    _write_scan_pcap(pcap)
    rc = main(["replay", "--pcap", str(pcap), "--db", str(tmp_path / "t.db")])
    assert rc == 0
    assert "events recorded: 0" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# events
# ---------------------------------------------------------------------------


def test_events_empty_database_exits_0(tmp_path, capsys):
    """``events`` on an empty DB exits 0 and hints at --record-events."""
    db = tmp_path / "test.db"
    main(["init", "--db", str(db)])
    capsys.readouterr()
    rc = main(["events", "--db", str(db)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "No events" in out
    assert "--record-events" in out


def test_events_with_rows_prints_table(tmp_path, capsys):
    """``events`` prints the recorded observations after a recording replay."""
    pcap = tmp_path / "scan.pcap"
    _write_scan_pcap(pcap)
    db = tmp_path / "test.db"
    main(["replay", "--pcap", str(pcap), "--db", str(db), "--record-events"])
    capsys.readouterr()
    rc = main(["events", "--db", str(db)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "10.0.0.5" in out
    assert "5 event(s)." in out


def test_events_src_ip_filter(tmp_path, capsys):
    """``events --src-ip`` filters to one source; a non-match is empty, exit 0."""
    pcap = tmp_path / "scan.pcap"
    _write_scan_pcap(pcap)
    db = tmp_path / "test.db"
    main(["replay", "--pcap", str(pcap), "--db", str(db), "--record-events"])
    capsys.readouterr()

    rc = main(["events", "--db", str(db), "--src-ip", "10.0.0.5"])
    assert rc == 0
    assert "5 event(s)." in capsys.readouterr().out

    rc = main(["events", "--db", str(db), "--src-ip", "203.0.113.1"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "No events for src_ip 203.0.113.1" in out


def test_events_bad_db_path_exits_2(tmp_path, capsys):
    """An unusable ``--db`` (a directory) is a clean ``[error]``, exit 2.

    Pins that the ``events`` subcommand converts a SQLite open failure
    into a one-line error and usage exit code, the same contract the
    ``alerts`` subcommand has — not a traceback.
    """
    a_dir = tmp_path / "not_a_db"
    a_dir.mkdir()
    rc = main(["events", "--db", str(a_dir)])
    assert rc == 2
    assert "[error]" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# capture — mocked, because live capture needs elevation
# ---------------------------------------------------------------------------


def test_capture_permission_error_exits_2(tmp_path, capsys, monkeypatch):
    """A ``CaptureError`` from ``run_capture`` becomes exit 2 with ``[error]``.

    The real-world trigger is Npcap without elevation on Windows.
    This mocks ``run_capture`` to raise ``CaptureError`` and pins
    the CLI's conversion (exit 2 + stderr), without needing a real
    interface.
    """
    from intrusionDetection import __main__ as cli_mod
    from intrusionDetection.capture import CaptureError

    def fake_run_capture(*args, **kwargs):
        raise CaptureError("simulated permission denied: run as Administrator")

    monkeypatch.setattr(cli_mod, "run_capture", fake_run_capture)
    rc = main(["capture", "--db", str(tmp_path / "test.db")])
    assert rc == 2
    err = capsys.readouterr().err
    assert "[error]" in err
    assert "permission" in err.lower() or "administrator" in err.lower()


def test_capture_prints_stats_and_exits_0(tmp_path, capsys, monkeypatch):
    """A successful ``run_capture`` prints stats and exits 0."""
    from intrusionDetection import __main__ as cli_mod
    from intrusionDetection.capture import CaptureStats

    def fake_run_capture(*args, **kwargs):
        s = CaptureStats(
            packets_seen=100,
            packets_observed=80,
            packets_skipped=20,
            alerts_written=2,
            stop_reason="duration",
        )
        s.packets_by_proto = {"tcp": 80, "udp": 0, "icmp": 0, "other_ip": 0, "non_ip": 20}
        return s

    monkeypatch.setattr(cli_mod, "run_capture", fake_run_capture)
    rc = main(["capture", "--db", str(tmp_path / "test.db")])
    assert rc == 0
    out = capsys.readouterr().out
    assert "stop_reason: duration" in out
    assert "packets seen: 100" in out
    assert "alerts written: 2" in out


def test_capture_interface_error_exits_1(tmp_path, capsys, monkeypatch):
    """A capture that ended with ``interface_error`` is "ran but negative" (exit 1)."""
    from intrusionDetection import __main__ as cli_mod
    from intrusionDetection.capture import CaptureStats

    def fake_run_capture(*args, **kwargs):
        s = CaptureStats(stop_reason="interface_error")
        s.packets_by_proto = {"tcp": 0, "udp": 0, "icmp": 0, "other_ip": 0, "non_ip": 0}
        return s

    monkeypatch.setattr(cli_mod, "run_capture", fake_run_capture)
    rc = main(["capture", "--db", str(tmp_path / "test.db")])
    assert rc == 1
    out = capsys.readouterr().out
    assert "stop_reason: interface_error" in out


# ---------------------------------------------------------------------------
# Threshold flag plumbing — every flag actually reaches the config
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "flag,value,field,expected",
    [
        ("--port-scan-min-distinct-ports", "7", "port_scan_min_distinct_ports", 7),
        ("--port-scan-window-seconds", "3.5", "port_scan_window_seconds", 3.5),
        ("--brute-force-min-attempts", "9", "brute_force_min_attempts", 9),
        ("--spike-per-source-min-packets", "42", "spike_per_source_min_packets", 42),
        ("--spike-global-min-packets", "123", "spike_global_min_packets", 123),
    ],
)
def test_threshold_flag_reaches_config(
    flag, value, field, expected, tmp_path, capsys,
):
    """Each threshold flag is parsed and reaches the ``DetectorConfig``.

    Calls ``_build_parser`` and ``_config_from_args`` directly to
    assert on the config, rather than running the whole CLI. The
    private-function call is the smallest test that proves the
    plumbing — a public-CLI test would also re-test everything else
    and would be slower. The tradeoff (private function coupling) is
    acceptable because ``_build_parser`` and ``_config_from_args``
    exist specifically for this plumbing and are unlikely to change
    shape without the test needing to change with them.
    """
    from intrusionDetection.__main__ import _build_parser, _config_from_args
    parser = _build_parser()
    args = parser.parse_args(["replay", "--pcap", "x.pcap", flag, value])
    cfg = _config_from_args(args)
    assert getattr(cfg, field) == expected
