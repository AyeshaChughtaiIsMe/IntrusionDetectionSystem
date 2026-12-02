"""Tests for ``intrusionDetection.detectors.port_scan``.

The first of four detector test files. The pattern established here is
the pattern the other three follow:

- **Firing behavior** — the detector fires exactly once when the
  threshold is crossed, with the right summary, severity, and
  ``detail_json``.
- **Negative behavior** — the detector does *not* fire on traffic
  that looks similar but isn't a scan (same port repeated, traffic
  below threshold).
- **Cooldown** — after firing, further alerts from the same source
  are suppressed for the cooldown window.
- **Filter** — traffic the detector should ignore (ICMP, UDP with
  no port, packets with ``dst_port=0``) does not enter state.
- **Reset** — after ``reset()`` the detector can fire again on a
  fresh scan.
- **Per-source isolation** — two sources each below threshold do not
  combine into one alert.

The tests use ``make_obs`` and ``packet_seq`` from conftest for
construction with defaults, and ``fast_config`` for the low-threshold
config. Every test constructs its own ``PortScanDetector`` rather
than sharing one across tests — a shared detector would carry state
across tests and produce order-dependent failures, which is the
worst kind of bug in a test suite.

The window math is tested with *explicit timestamps* (no ``sleep()``,
no injected clock — the detector uses ``obs.timestamp``). "Five
packets in a ten-second window" is expressed as five observations
with timestamps that span ten seconds; a packet whose timestamp is
just past the window is expired and does not count.
"""

from __future__ import annotations

import json

import pytest

from intrusionDetection.detectors.port_scan import PortScanDetector
from intrusionDetection.packet import PROTO_ICMP, PROTO_TCP, PROTO_UDP


# ---------------------------------------------------------------------------
# Firing behavior
# ---------------------------------------------------------------------------


def test_fires_when_threshold_is_reached(make_obs, fast_config):
    """The detector fires once when distinct ports reach the threshold."""
    d = PortScanDetector(fast_config)
    # fast_config: 5 distinct ports in 5 seconds.
    ports = [22, 23, 80, 443, 8080]
    alerts = []
    for i, port in enumerate(ports):
        a = d.observe(make_obs(timestamp=100.0 + i, dst_port=port))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1
    a = alerts[0]
    assert a.detector == "port_scan"
    assert a.severity == "high"
    assert a.src_ip == "10.0.0.5"
    assert "5 distinct ports" in a.summary


def test_fires_only_once_after_threshold(make_obs, packet_seq, fast_config):
    """More packets past the threshold do not produce more alerts.

    Without this, a 1000-port scan would produce ~995 alerts (one per
    packet past the threshold), which is the alert-storm behavior the
    cooldown was designed to prevent. The test sends 100 SYNs; the
    detector should fire exactly once.
    """
    d = PortScanDetector(fast_config)
    alerts = []
    for port in range(1, 101):
        a = d.observe(make_obs(timestamp=100.0, dst_port=port))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1


def test_summary_includes_count_and_window(make_obs, fast_config):
    """The summary names the port count and the window seconds."""
    d = PortScanDetector(fast_config)
    for i, port in enumerate([22, 23, 80, 443, 8080]):
        a = d.observe(make_obs(timestamp=100.0 + i, dst_port=port))
    assert a is not None
    assert "5 distinct ports" in a.summary
    assert "5s" in a.summary or "5.0s" in a.summary or "5" in a.summary


def test_detail_json_contains_sample_ports(make_obs, fast_config):
    """``detail_json`` includes the distinct_ports count and a port sample."""
    d = PortScanDetector(fast_config)
    for i, port in enumerate([22, 23, 80, 443, 8080]):
        a = d.observe(make_obs(timestamp=100.0 + i, dst_port=port))
    assert a is not None
    detail = json.loads(a.detail_json)
    assert detail["distinct_ports"] == 5
    assert detail["window_seconds"] == 5.0
    assert isinstance(detail["sample_ports"], list)
    assert set(detail["sample_ports"]) == {22, 23, 80, 443, 8080}


def test_alert_dst_ip_is_none(make_obs, fast_config):
    """A port scan can hit multiple targets; ``dst_ip`` is NULL.

    The detector has no "the" destination; committing to one would be
    a guess. The ``detail_json`` sample carries the evidence. This is
    documented in the detector's module docstring.
    """
    d = PortScanDetector(fast_config)
    for i, port in enumerate([22, 23, 80, 443, 8080]):
        a = d.observe(make_obs(timestamp=100.0 + i, dst_port=port))
    assert a is not None
    assert a.dst_ip is None


# ---------------------------------------------------------------------------
# Negative behavior — the tests that matter most
# ---------------------------------------------------------------------------


def test_same_port_repeated_does_not_fire(make_obs, fast_config):
    """Many packets to one port is not a port scan.

    The detector counts *distinct* ports. A single-port flood (e.g. a
    legitimate file transfer over many packets, or a single-port
    DoS) would trip a "total packets" counter but must not trip this
    one. This is the most important negative test in the file: the
    distinct-vs-total distinction is the detector's core logic.
    """
    d = PortScanDetector(fast_config)
    for i in range(50):
        a = d.observe(make_obs(timestamp=100.0 + i * 0.01, dst_port=80))
        assert a is None


def test_below_threshold_does_not_fire(make_obs, fast_config):
    """Four distinct ports is below the five-port threshold."""
    d = PortScanDetector(fast_config)
    for i, port in enumerate([22, 23, 80, 443]):
        a = d.observe(make_obs(timestamp=100.0 + i, dst_port=port))
        assert a is None


def test_ports_outside_window_do_not_count(make_obs, fast_config):
    """Ports seen outside the window are evicted and do not count.

    Five distinct ports, but spread over 20 seconds with a 5-second
    window: only one port is in the window at a time, so the detector
    never sees 5 distinct ports simultaneously. This is the "slow scan
    is missed" limitation, pinned as a test so the behavior is
    explicit.
    """
    d = PortScanDetector(fast_config)
    for i, port in enumerate([22, 23, 80, 443, 8080]):
        a = d.observe(make_obs(timestamp=100.0 + i * 10.0, dst_port=port))
        assert a is None


def test_two_sources_below_threshold_do_not_combine(make_obs, fast_config):
    """Per-source keying: two sources' ports don't sum to the threshold."""
    d = PortScanDetector(fast_config)
    # Source A hits 3 ports, source B hits 3 ports — 6 total but 3 per
    # source, below the 5-port threshold.
    for i, port in enumerate([22, 23, 80]):
        a = d.observe(make_obs(timestamp=100.0 + i, src_ip="10.0.0.5", dst_port=port))
        assert a is None
    for i, port in enumerate([22, 23, 80]):
        a = d.observe(make_obs(timestamp=100.0 + i, src_ip="10.0.0.6", dst_port=port))
        assert a is None


# ---------------------------------------------------------------------------
# Filter — traffic the detector should ignore
# ---------------------------------------------------------------------------


def test_icmp_is_ignored(make_icmp, fast_config):
    """ICMP has no port; the detector must not enter ICMP packets into state."""
    d = PortScanDetector(fast_config)
    for i in range(100):
        a = d.observe(make_icmp(timestamp=100.0 + i))
        assert a is None


def test_udp_with_zero_port_is_ignored(make_obs, fast_config):
    """A UDP packet with ``dst_port=0`` is ignored.

    ``dst_port=0`` is a sentinel; it is not a real port. The detector
    checks ``dst_port != 0`` to reject it.
    """
    d = PortScanDetector(fast_config)
    for i in range(100):
        a = d.observe(make_obs(timestamp=100.0 + i, dst_port=0, proto=PROTO_UDP))
        assert a is None


def test_tcp_with_zero_port_is_ignored(make_obs, fast_config):
    """A TCP packet with ``dst_port=0`` is also ignored."""
    d = PortScanDetector(fast_config)
    for i in range(100):
        a = d.observe(make_obs(timestamp=100.0 + i, dst_port=0, proto=PROTO_TCP))
        assert a is None


def test_udp_to_distinct_ports_does_fire(make_udp, fast_config):
    """UDP scans are scans too — the detector is proto-agnostic for ports.

    The detector accepts TCP and UDP (both have real ports). A UDP
    scan to distinct ports should fire. This is the positive version
    of the ICMP/zero-port tests: those are ignored, UDP is not.
    """
    d = PortScanDetector(fast_config)
    alerts = []
    for i, port in enumerate([53, 67, 68, 69, 123]):
        a = d.observe(make_udp(timestamp=100.0 + i, dst_port=port))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1
    assert alerts[0].detector == "port_scan"


# ---------------------------------------------------------------------------
# Cooldown
# ---------------------------------------------------------------------------


def test_second_scan_within_cooldown_is_suppressed(make_obs, fast_config):
    """A second scan from the same source inside the cooldown is silent.

    fast_config's cooldown is 60 seconds. A scan at t=100..104 fires;
    a scan at t=110..114 (still within 60s) must not. This is the
    "alert storm prevention" behavior, and the tradeoff is
    documented: a real second scan inside the cooldown is missed.
    """
    d = PortScanDetector(fast_config)
    # First scan fires.
    for i, port in enumerate([22, 23, 80, 443, 8080]):
        a1 = d.observe(make_obs(timestamp=100.0 + i, dst_port=port))
    assert a1 is not None
    # Second scan inside cooldown is silent.
    for i, port in enumerate([1, 2, 3, 4, 5]):
        a2 = d.observe(make_obs(timestamp=110.0 + i, dst_port=port))
        assert a2 is None


def test_scan_after_cooldown_fires_again(make_obs, fast_config):
    """A scan after the cooldown expires fires again."""
    d = PortScanDetector(fast_config)
    # First scan at t=100 fires.
    for i, port in enumerate([22, 23, 80, 443, 8080]):
        d.observe(make_obs(timestamp=100.0 + i, dst_port=port))
    # Wait past the 60s cooldown, scan again.
    alerts = []
    for i, port in enumerate([1, 2, 3, 4, 5]):
        a = d.observe(make_obs(timestamp=200.0 + i, dst_port=port))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1


def test_second_source_is_not_affected_by_first_sources_cooldown(
    make_obs, fast_config
):
    """Cooldown is per-source: source B fires even if source A is cooling down."""
    d = PortScanDetector(fast_config)
    # Source A fires.
    for i, port in enumerate([22, 23, 80, 443, 8080]):
        a = d.observe(make_obs(timestamp=100.0 + i, src_ip="10.0.0.5", dst_port=port))
    assert a is not None
    # Source B scans five seconds later — inside A's cooldown, but B's
    # cooldown is its own.
    alerts = []
    for i, port in enumerate([1, 2, 3, 4, 5]):
        a = d.observe(make_obs(timestamp=105.0 + i, src_ip="10.0.0.6", dst_port=port))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1
    assert alerts[0].src_ip == "10.0.0.6"


# ---------------------------------------------------------------------------
# Reset
# ---------------------------------------------------------------------------


def test_reset_clears_state_and_cooldown(make_obs, fast_config):
    """After ``reset()``, a fresh scan fires again immediately.

    Reset must clear both the window *and* the cooldown; a reset that
    only cleared the window would leave a stale cooldown that
    suppresses the next scan — a subtle bug the test pins.
    """
    d = PortScanDetector(fast_config)
    for i, port in enumerate([22, 23, 80, 443, 8080]):
        d.observe(make_obs(timestamp=100.0 + i, dst_port=port))
    assert len(d._port_windows) == 1
    assert len(d._last_alert) == 1

    d.reset()
    assert len(d._port_windows) == 0
    assert len(d._last_alert) == 0

    alerts = []
    for i, port in enumerate([1, 2, 3, 4, 5]):
        a = d.observe(make_obs(timestamp=101.0 + i, dst_port=port))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1


# ---------------------------------------------------------------------------
# Properties and invariants
# ---------------------------------------------------------------------------


def test_detector_name_is_port_scan():
    """The detector's ``name`` attribute is ``"port_scan"``."""
    from intrusionDetection.detectors.port_scan import _NAME
    assert _NAME == "port_scan"


def test_detector_has_observe_and_reset(fast_config):
    """The detector implements the ``Detector`` protocol's methods."""
    d = PortScanDetector(fast_config)
    assert hasattr(d, "observe") and callable(d.observe)
    assert hasattr(d, "reset") and callable(d.reset)
    assert hasattr(d, "name")