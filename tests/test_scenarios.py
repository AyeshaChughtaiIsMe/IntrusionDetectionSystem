"""Real-world scenario tests — end-to-end, in the situation a user faces.

These tests are different from the module-level tests. Where
``test_port_scan.py`` asks "does the port-scan detector fire on the
right input," a scenario here asks "when a user runs the tool over a
day's worth of mixed traffic, do they get the alerts a security
engineer would expect, and *only* those?"

Each scenario has a **name**, a **setup**, and **expected alerts**. The
name describes the situation, not the code path — "ssh_spray" not
"test_multiple_syns_to_port_22." That is the point of a scenario test:
it should read like a paragraph of a security report.

What scenarios are here and why:

- **``ssh_spray``** — the canonical credential spray. One source,
  many SYNs to port 22 in a short window. *Should* fire brute_force.
  Does it? Does anything else fire spuriously?
- **``nmap_syn_scan``** — a port scan. One source, many ports, short
  window. *Should* fire port_scan. Does the spike detector also fire
  (it shouldn't — 50 SYNs is 50 packets, below the 200-packet
  per-source threshold), and do we want it to?
- **``distributed_dos``** — many sources, one target, high packet
  rate. *Should* fire global_spike, *should not* fire per-source
  spike (no single source is anomalous) or brute_force (no single
  sensitive port) or port_scan (each source hits 10 ports, below the
  15-port threshold).
- **``benign_browsing``** — one user, mixed HTTP, HTTPS, DNS. *Should
  not* fire anything. This is the false-positive test: an IDS that
  fires on ordinary traffic is worse than an IDS that misses attacks,
  because it gets turned off.
- **``mixed_attacks``** — a port scan followed by an SSH spray
  against the same target from the same attacker. Both alerts
  should fire; the cooldowns are per-(detector, source), so a scan
  that trips port_scan does not suppress the later brute_force
  alert.
- **``slow_scan_is_missed``** — a patient attacker scanning one
  port per 10 seconds. *Should not* fire, and the test documents
  the limitation explicitly: the detector's window is too short
  to catch slow scans. This is a test that pins a *known limitation*
  as a known limitation, not a bug.

The scenario tests use a real ``run_pcap`` call end-to-end where
possible, because the whole pipeline is what a user cares about.
The slow-scan test uses the detectors directly because it is a pure
detector-behavior test with controlled timestamps and no pcap file
is needed.

Scenario tests are **slower** than module tests (they build pcaps,
read them, write to a store) and there are fewer of them. That is
intentional: a scenario is high-value and low-count. Module tests
are high-count and fast; scenarios are the opposite.
"""

from __future__ import annotations

import pytest

from intrusionDetection.capture import run_pcap
from intrusionDetection.config import DetectorConfig
from intrusionDetection.detectors import build_detectors
from intrusionDetection.packet import (
    PROTO_TCP,
    TCP_SYN,
    PacketObservation,
)
from intrusionDetection.store import AlertStore


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _build_syn_pcap(path, packets_spec):
    """Write a pcap of TCP SYN packets from a list of (src, dst, port, t).

    ``packets_spec`` is a list of tuples; ``t`` is the packet's
    timestamp (so the test can control the window without ``sleep``).
    Building the spec as a list-of-tuples keeps the traffic visible
    in the test body, not hidden in a loop.
    """
    from scapy.layers.inet import IP, TCP
    from scapy.utils import wrpcap
    pkts = []
    for src, dst, port, t in packets_spec:
        p = IP(src=src, dst=dst) / TCP(dport=port, flags="S")
        p.time = t
        pkts.append(p)
    wrpcap(str(path), pkts)
    return path


def _run_scenario(pcap_path, tmp_path, *, config=None):
    """Replay ``pcap_path``, return (alerts, stats).

    A thin wrapper around ``run_pcap`` that opens a fresh store in
    ``tmp_path``, reads the alerts back, and returns them alongside
    the stats.

    The default ``config`` is the production ``DetectorConfig()``,
    not ``fast_config`` — the scenarios are meant to reflect what a
    user sees with the tool's own defaults, and a scenario that only
    fires with a lowered threshold is not a real scenario.
    """
    if config is None:
        config = DetectorConfig()
    db = tmp_path / "scenario.db"
    with AlertStore(db) as store:
        stats = run_pcap(pcap_path, config, store)
        alerts = store.recent_alerts(limit=1000)
    return alerts, stats


# ---------------------------------------------------------------------------
# Scenario: SSH spray
# ---------------------------------------------------------------------------


def test_scenario_ssh_spray(synthetic_pcap, tmp_path):
    """An SSH password spray from one source fires exactly one brute_force alert.

    The setup: 20 SYNs from 10.0.0.5 to 10.0.0.9:22 over one second.
    The production default (10 attempts in 30 seconds) fires once on
    the 10th attempt, then the cooldown silences the rest.

    Expected alerts: exactly one brute_force. No port_scan (one
    distinct port), no spike (20 packets is below the 200 per-source
    threshold), no global_spike (20 packets is below 2000).
    """
    from scapy.layers.inet import IP, TCP
    pkts = []
    for i in range(20):
        p = IP(src="10.0.0.5", dst="10.0.0.9") / TCP(dport=22, flags="S")
        p.time = 100.0 + i * 0.05
        pkts.append(p)
    pcap = synthetic_pcap(packets=pkts)
    alerts, stats = _run_scenario(pcap, tmp_path)
    detectors = [a.detector for a in alerts]
    assert "brute_force" in detectors
    assert "port_scan" not in detectors
    assert "spike" not in detectors
    assert detectors.count("brute_force") == 1


# ---------------------------------------------------------------------------
# Scenario: nmap SYN scan
# ---------------------------------------------------------------------------


def test_scenario_nmap_syn_scan(synthetic_pcap, tmp_path):
    """A port scan from one source fires exactly one port_scan alert.

    The setup: 50 SYNs from 10.0.0.5 to 10.0.0.9 on 50 distinct
    ports in half a second. The production default (15 distinct
    ports in 10 seconds) fires once on the 15th port, then the
    cooldown silences the rest.

    Expected: port_scan fires once. brute_force does not (no single
    sensitive port hit 10 times). spike does not (50 packets is
    below 200).
    """
    from scapy.layers.inet import IP, TCP
    pkts = []
    for i in range(50):
        p = IP(src="10.0.0.5", dst="10.0.0.9") / TCP(dport=1000 + i, flags="S")
        p.time = 100.0 + i * 0.01
        pkts.append(p)
    pcap = synthetic_pcap(packets=pkts)
    alerts, stats = _run_scenario(pcap, tmp_path)
    detectors = [a.detector for a in alerts]
    assert "port_scan" in detectors
    assert detectors.count("port_scan") == 1
    assert "brute_force" not in detectors
    assert "spike" not in detectors


# ---------------------------------------------------------------------------
# Scenario: distributed DoS
# ---------------------------------------------------------------------------


def test_scenario_distributed_dos(synthetic_pcap, tmp_path):
    """Many sources, one target, high total volume fires global_spike only.

    The setup: 2500 SYNs spread across 250 sources (10 each) to one
    destination, all within 1 second. Each source sent 10 packets,
    so no single source is anomalous. Total is 2500, above the global
    threshold of 2000.

    Expected: global_spike fires. Per-source spike does not (each
    source is 10, below 200). brute_force does not (ports are in the
    ephemeral range, not sensitive). port_scan does not (10 ports per
    source is below 15).
    """
    from scapy.layers.inet import IP, TCP
    pkts = []
    for src_idx in range(250):
        src = f"10.0.0.{src_idx % 250 + 1}"
        for p in range(10):
            pkt = IP(src=src, dst="10.0.0.99") / TCP(dport=5000 + p, flags="S")
            pkt.time = 100.0 + src_idx * 0.004 + p * 0.0001
            pkts.append(pkt)
    pcap = synthetic_pcap(packets=pkts)
    alerts, stats = _run_scenario(pcap, tmp_path)
    detectors = [a.detector for a in alerts]
    assert "global_spike" in detectors
    assert "spike" not in detectors
    assert "brute_force" not in detectors
    assert "port_scan" not in detectors


# ---------------------------------------------------------------------------
# Scenario: benign browsing — the false-positive test
# ---------------------------------------------------------------------------


def test_scenario_benign_browsing(synthetic_pcap, tmp_path):
    """Ordinary web browsing does not fire any detector.

    The setup: one user, 30 seconds, 8 HTTPS sessions (handshake +
    a few data packets each) and 2 DNS lookups. Total ~40 packets over
    30 seconds. None of the thresholds are anywhere close.

    This is the *most important* test in the file. An IDS that fires
    on normal traffic gets turned off. A tool that stays quiet on
    benign traffic and fires on attacks is usable; one that does the
    opposite is not.

    Expected: zero alerts.
    """
    from scapy.layers.inet import IP, TCP, UDP
    pkts = []
    base = 100.0
    for session in range(8):
        src = f"10.0.0.{session + 10}"
        t = base + session * 3.0
        for flag in ("S", "SA", "A"):
            p = IP(src=src, dst="93.184.216.34") / TCP(dport=443, flags=flag)
            p.time = t
            pkts.append(p)
            t += 0.02
        for _ in range(3):
            p = IP(src=src, dst="93.184.216.34") / TCP(dport=443, flags="A")
            p.time = t
            pkts.append(p)
            t += 0.5
    for dns_idx in range(2):
        p = IP(src="10.0.0.1", dst="8.8.8.8") / UDP(dport=53)
        p.time = base + dns_idx * 5.0
        pkts.append(p)
    pcap = synthetic_pcap(packets=pkts)
    alerts, stats = _run_scenario(pcap, tmp_path)
    assert alerts == [], (
        f"benign browsing produced alerts: "
        f"{[(a.detector, a.summary) for a in alerts]}"
    )


# ---------------------------------------------------------------------------
# Scenario: mixed attacks
# ---------------------------------------------------------------------------


def test_scenario_mixed_attacks(synthetic_pcap, tmp_path):
    """A scan followed by a spray from the same source produces both alerts.

    The setup: source 10.0.0.5 scans 20 ports (port_scan fires at
    t=100..100.2, cooldown until t=160), then two minutes later
    sprays 15 SYNs at port 22 (brute_force fires at t=220). The two
    detectors' cooldowns are independent, so the port_scan cooldown
    does not suppress the brute_force alert.

    Expected: both port_scan and brute_force appear in the alert list.
    """
    from scapy.layers.inet import IP, TCP
    pkts = []
    for i in range(20):
        p = IP(src="10.0.0.5", dst="10.0.0.9") / TCP(dport=1000 + i, flags="S")
        p.time = 100.0 + i * 0.01
        pkts.append(p)
    for i in range(15):
        p = IP(src="10.0.0.5", dst="10.0.0.9") / TCP(dport=22, flags="S")
        p.time = 220.0 + i * 0.1
        pkts.append(p)
    pcap = synthetic_pcap(packets=pkts)
    alerts, stats = _run_scenario(pcap, tmp_path)
    detectors = [a.detector for a in alerts]
    assert "port_scan" in detectors
    assert "brute_force" in detectors


# ---------------------------------------------------------------------------
# Scenario: slow scan is a documented limitation
# ---------------------------------------------------------------------------


def test_scenario_slow_scan_is_missed():
    """A patient attacker scanning one port per 10 seconds is NOT detected.

    This test pins a *known limitation*: the port-scan detector's
    window is 10 seconds, and a 10-second step between ports means
    at most one port is in the window at a time, so the threshold is
    never reached.

    The test asserts ``no alerts`` — not because that's the right
    behavior, but because it's the current behavior and it should be
    a conscious choice. If a future change to the window (or a new
    "slow scan" detector) makes this scenario fire, this test fails
    and the README's limitation needs updating. That is the point.

    Uses the detectors directly (not ``run_pcap``) because this is
    a pure detector-behavior test — the pcap pipeline is covered by
    the scenarios above.
    """
    detectors = build_detectors(DetectorConfig())
    for i in range(30):
        obs = PacketObservation(
            timestamp=100.0 + i * 10.0,
            src_ip="10.0.0.5",
            dst_ip="10.0.0.9",
            dst_port=1000 + i,
            proto=PROTO_TCP,
            tcp_flags=TCP_SYN,
        )
        for d in detectors:
            alert = d.observe(obs)
            assert alert is None, (
                f"slow scan unexpectedly fired {d.name}: "
                f"{alert.summary if alert else ''}. "
                f"If this is now detected, update the README's slow-scan limitation."
            )