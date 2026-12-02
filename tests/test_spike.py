"""Tests for ``intrusionDetection.detectors.spike`` (per-source spike).

Same six-category shape as the previous two detector test files. The
distinguishing property of this detector is that it counts *every*
packet from a source, regardless of protocol or port. That means the
test file has more "positive" cases (UDP counts, ICMP counts) and
fewer "filter" cases (there is only one filter — the per-source
keying) than the previous two files.

The per-source vs. per-*port* distinction from ``port_scan`` and
per-``(source, port)`` from ``brute_force`` is tested here by a
negative: traffic from many sources is *not* summed. That's the
property that makes ``spike`` and ``global_spike`` different
detectors, and the tests pin it so a refactor that conflated them
would fail loudly.

Severity is ``"medium"`` (not ``"high"``), because a per-source
traffic spike is often benign (a backup, a file transfer). Pinned in
the firing test and documented as a deliberate choice — see the
detector's module docstring for the reasoning.
"""

from __future__ import annotations

import json

import pytest

from intrusionDetection.detectors.spike import PerSourceSpikeDetector
from intrusionDetection.packet import PROTO_ICMP, PROTO_TCP, PROTO_UDP


# ---------------------------------------------------------------------------
# Firing behavior
# ---------------------------------------------------------------------------


def test_fires_when_threshold_reached(make_obs, fast_config):
    """The detector fires once when packets from one source reach the threshold."""
    d = PerSourceSpikeDetector(fast_config)
    # fast_config: 10 packets in 5 seconds from one source.
    alerts = []
    for i in range(10):
        a = d.observe(make_obs(timestamp=100.0 + i * 0.1))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1
    a = alerts[0]
    assert a.detector == "spike"
    assert a.severity == "medium"  # not "high" — see module docstring
    assert a.src_ip == "10.0.0.5"
    assert "10 packets" in a.summary


def test_fires_only_once_after_threshold(make_obs, fast_config):
    """More packets past the threshold do not produce more alerts."""
    d = PerSourceSpikeDetector(fast_config)
    alerts = []
    for i in range(100):
        a = d.observe(make_obs(timestamp=100.0, dst_port=80))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1


def test_detail_json_contains_count_and_rate(make_obs, fast_config):
    """``detail_json`` carries the count, window, and computed rate."""
    d = PerSourceSpikeDetector(fast_config)
    for i in range(10):
        a = d.observe(make_obs(timestamp=100.0 + i * 0.1))
    assert a is not None
    detail = json.loads(a.detail_json)
    assert detail["count"] == 10
    assert detail["window_seconds"] == 5.0
    assert "rate_pps" in detail
    assert detail["rate_pps"] == 2.0  # 10 packets / 5 seconds


def test_alert_dst_ip_is_none(make_obs, fast_config):
    """A spike may target many destinations; ``dst_ip`` is NULL."""
    d = PerSourceSpikeDetector(fast_config)
    for i in range(10):
        a = d.observe(make_obs(timestamp=100.0 + i * 0.1))
    assert a is not None
    assert a.dst_ip is None


# ---------------------------------------------------------------------------
# Negative behavior
# ---------------------------------------------------------------------------


def test_below_threshold_does_not_fire(make_obs, fast_config):
    """Nine packets is below the ten-packet threshold."""
    d = PerSourceSpikeDetector(fast_config)
    for i in range(9):
        a = d.observe(make_obs(timestamp=100.0 + i * 0.1))
        assert a is None


def test_packets_outside_window_do_not_count(make_obs, fast_config):
    """Ten packets spread over 100 seconds with a 5s window never reaches 10 at once."""
    d = PerSourceSpikeDetector(fast_config)
    for i in range(10):
        a = d.observe(make_obs(timestamp=100.0 + i * 10.0))
        assert a is None


def test_many_sources_do_not_combine(make_obs, fast_config):
    """Per-source keying: 100 sources × 1 packet each is not a spike.

    This is the property that distinguishes ``spike`` from
    ``global_spike``. A detector that summed across sources would
    fire here; the per-source detector must not.
    """
    d = PerSourceSpikeDetector(fast_config)
    for i in range(100):
        a = d.observe(make_obs(
            timestamp=100.0 + i * 0.01,
            src_ip=f"10.0.0.{i % 100 + 1}",
        ))
        assert a is None


# ---------------------------------------------------------------------------
# No proto/port filter — the detector's distinguishing property
# ---------------------------------------------------------------------------


def test_udp_counts(make_udp, fast_config):
    """UDP packets count toward the spike.

    Unlike the port_scan and brute_force detectors, this one has no
    protocol filter — every packet counts. A UDP flood should fire.
    """
    d = PerSourceSpikeDetector(fast_config)
    alerts = []
    for i in range(10):
        a = d.observe(make_udp(timestamp=100.0 + i * 0.1, dst_port=53))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1


def test_icmp_counts(make_icmp, fast_config):
    """ICMP packets count toward the spike — no protocol filter."""
    d = PerSourceSpikeDetector(fast_config)
    alerts = []
    for i in range(10):
        a = d.observe(make_icmp(timestamp=100.0 + i * 0.1))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1


def test_mixed_protocols_count_together(make_obs, fast_config):
    """TCP, UDP, and ICMP from one source all count toward the same window.

    The window is per-source, not per-(source, proto). This pins
    that a mixed-protocol flood fires; a detector that keyed on
    (source, proto) would need 10 of *each* and would miss this.
    """
    d = PerSourceSpikeDetector(fast_config)
    protos = [PROTO_TCP, PROTO_UDP, PROTO_ICMP]
    alerts = []
    for i in range(10):
        proto = protos[i % 3]
        port = 0 if proto == PROTO_ICMP else 80
        a = d.observe(make_obs(
            timestamp=100.0 + i * 0.1, proto=proto, dst_port=port,
        ))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1


def test_dst_port_zero_counts(make_obs, fast_config):
    """A packet with ``dst_port=0`` (e.g. ICMP) still counts.

    This detector does not filter on port. ``dst_port=0`` is the
    sentinel for "no port" and is irrelevant to a total-packet
    counter.
    """
    d = PerSourceSpikeDetector(fast_config)
    alerts = []
    for i in range(10):
        a = d.observe(make_obs(
            timestamp=100.0 + i * 0.1, dst_port=0, proto=PROTO_ICMP,
        ))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1


# ---------------------------------------------------------------------------
# Cooldown
# ---------------------------------------------------------------------------


def test_second_burst_within_cooldown_is_suppressed(make_obs, fast_config):
    """A second burst inside the cooldown is silent."""
    d = PerSourceSpikeDetector(fast_config)
    for i in range(10):
        a1 = d.observe(make_obs(timestamp=100.0 + i * 0.1))
    assert a1 is not None
    for i in range(10):
        a2 = d.observe(make_obs(timestamp=110.0 + i * 0.1))
        assert a2 is None


def test_burst_after_cooldown_fires_again(make_obs, fast_config):
    """A burst after the cooldown expires fires again."""
    d = PerSourceSpikeDetector(fast_config)
    for i in range(10):
        d.observe(make_obs(timestamp=100.0 + i * 0.1))
    # fast_config cooldown is 60s.
    alerts = []
    for i in range(10):
        a = d.observe(make_obs(timestamp=200.0 + i * 0.1))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1


def test_other_source_is_not_affected_by_first_sources_cooldown(
    make_obs, fast_config
):
    """Cooldown is per-source; source B fires while A is cooling down."""
    d = PerSourceSpikeDetector(fast_config)
    for i in range(10):
        d.observe(make_obs(timestamp=100.0 + i * 0.1, src_ip="10.0.0.5"))
    alerts = []
    for i in range(10):
        a = d.observe(make_obs(timestamp=102.0 + i * 0.1, src_ip="10.0.0.6"))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1
    assert alerts[0].src_ip == "10.0.0.6"


# ---------------------------------------------------------------------------
# Reset
# ---------------------------------------------------------------------------


def test_reset_clears_state_and_cooldown(make_obs, fast_config):
    """After ``reset()`` a fresh burst fires again immediately."""
    d = PerSourceSpikeDetector(fast_config)
    for i in range(10):
        d.observe(make_obs(timestamp=100.0 + i * 0.1))
    assert len(d._windows) == 1
    assert len(d._last_alert) == 1

    d.reset()
    assert len(d._windows) == 0
    assert len(d._last_alert) == 0

    alerts = []
    for i in range(10):
        a = d.observe(make_obs(timestamp=101.0 + i * 0.1))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1


# ---------------------------------------------------------------------------
# Properties and protocol conformance
# ---------------------------------------------------------------------------


def test_detector_name_is_spike():
    """The detector's ``name`` is ``"spike"``."""
    from intrusionDetection.detectors.spike import _NAME
    assert _NAME == "spike"


def test_detector_has_observe_and_reset(fast_config):
    """The detector implements the ``Detector`` protocol's methods."""
    d = PerSourceSpikeDetector(fast_config)
    assert hasattr(d, "observe") and callable(d.observe)
    assert hasattr(d, "reset") and callable(d.reset)
    assert hasattr(d, "name")