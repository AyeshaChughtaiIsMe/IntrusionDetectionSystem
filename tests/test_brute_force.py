"""Tests for ``intrusionDetection.detectors.brute_force``.

Same six-category shape as ``test_port_scan.py``: firing, negative,
filter, cooldown, reset, and protocol conformance. Two categories are
expanded here because the brute-force detector has more surface:

- **SYN filtering** gets its own category because that's the
  detector's distinguishing behavior. A SYN counts; a SYN-ACK does
  not; an ACK-only does not; a FIN/RST does not. Each is its own
  test because each is a distinct bit pattern and a regression in
  any of them is a distinct bug.
- **Per-port keying** gets its own tests: the detector keys on
  ``(source, port)``, not ``(source,)`` and not
  ``(source, any sensitive port)``. So spraying 3 attempts at port
  22 and 3 at port 3389 is *not* 6 attempts at either — it's below
  threshold on both, and must not fire.

The TCP-flag tests use the specific flag constants
(``TCP_SYN``, ``TCP_ACK``) rather than raw integers, because the
constants are what the detector's filter uses — a test using a raw
``2`` would pass even if ``TCP_SYN`` were wrong, which would make
``test_tcp_flag_constants_match_wire_bits`` (in
``test_packet.py``) the only test protecting that invariant.
Using the constants here means both tests protect it.

``tcp_flags=None`` on a TCP observation is a programming-error
case the detector raises on (contract in ``detectors/__init__.py``).
That gets its own test in the "programming error" section.
"""

from __future__ import annotations

import json

import pytest

from intrusionDetection.detectors.brute_force import BruteForceDetector
from intrusionDetection.packet import (
    PROTO_ICMP,
    PROTO_TCP,
    PROTO_UDP,
    TCP_ACK,
    TCP_FIN,
    TCP_RST,
    TCP_SYN,
)


# ---------------------------------------------------------------------------
# Firing behavior
# ---------------------------------------------------------------------------


def test_fires_when_threshold_reached(make_tcp_syn, fast_config):
    """The detector fires once when SYN attempts reach the threshold."""
    d = BruteForceDetector(fast_config)
    # fast_config: 5 attempts to the same sensitive port in 10 seconds.
    alerts = []
    for i in range(5):
        a = d.observe(make_tcp_syn(timestamp=100.0 + i, dst_port=22))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1
    a = alerts[0]
    assert a.detector == "brute_force"
    assert a.severity == "high"
    assert a.src_ip == "10.0.0.5"
    assert a.dst_ip == "10.0.0.9"
    assert "5 SYN attempts" in a.summary
    assert "port 22" in a.summary


def test_fires_only_once_after_threshold(make_tcp_syn, fast_config):
    """More attempts past the threshold do not produce more alerts."""
    d = BruteForceDetector(fast_config)
    alerts = []
    for i in range(50):
        a = d.observe(make_tcp_syn(timestamp=100.0, dst_port=22))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1


def test_detail_json_contains_attempts_and_port(make_tcp_syn, fast_config):
    """``detail_json`` carries the attempt count, port, and destination."""
    d = BruteForceDetector(fast_config)
    for i in range(5):
        a = d.observe(make_tcp_syn(timestamp=100.0 + i, dst_port=22))
    assert a is not None
    detail = json.loads(a.detail_json)
    assert detail["attempts"] == 5
    assert detail["dst_port"] == 22
    assert detail["dst_ip"] == "10.0.0.9"
    assert detail["window_seconds"] == 10.0


# ---------------------------------------------------------------------------
# SYN filtering — the detector's defining behavior
# ---------------------------------------------------------------------------


def test_synack_does_not_count(make_tcp_synack, fast_config):
    """SYN-ACKs are server responses, not client attempts.

    A server receiving many connection attempts sends many SYN-ACKs.
    If those counted, the detector would fire on the *server* during
    a legitimate connection burst — exactly backwards. The filter is
    SYN set, ACK clear.
    """
    d = BruteForceDetector(fast_config)
    for i in range(50):
        a = d.observe(make_tcp_synack(timestamp=100.0 + i, dst_port=22))
        assert a is None


def test_ack_only_does_not_count(make_obs, fast_config):
    """ACK-only packets are mid-connection, not attempts."""
    d = BruteForceDetector(fast_config)
    for i in range(50):
        a = d.observe(make_obs(
            timestamp=100.0 + i, dst_port=22, proto=PROTO_TCP, tcp_flags=TCP_ACK,
        ))
        assert a is None


def test_fin_only_does_not_count(make_obs, fast_config):
    """FIN packets are connection teardown, not attempts."""
    d = BruteForceDetector(fast_config)
    for i in range(50):
        a = d.observe(make_obs(
            timestamp=100.0 + i, dst_port=22, proto=PROTO_TCP, tcp_flags=TCP_FIN,
        ))
        assert a is None


def test_rst_only_does_not_count(make_obs, fast_config):
    """RST packets are connection resets, not attempts."""
    d = BruteForceDetector(fast_config)
    for i in range(50):
        a = d.observe(make_obs(
            timestamp=100.0 + i, dst_port=22, proto=PROTO_TCP, tcp_flags=TCP_RST,
        ))
        assert a is None


def test_syn_with_other_flags_counts(make_obs, fast_config):
    """A SYN with additional flags (e.g. SYN|FIN) is still a SYN attempt.

    The filter is ``SYN set AND ACK clear``. A packet with SYN|FIN
    has SYN set and ACK clear, so it counts. This is a deliberate
    loosening: some scan tools send unusual flag combinations, and
    a SYN-scan variant that sets extra bits should still be caught.
    """
    d = BruteForceDetector(fast_config)
    alerts = []
    for i in range(5):
        a = d.observe(make_obs(
            timestamp=100.0 + i, dst_port=22, proto=PROTO_TCP,
            tcp_flags=TCP_SYN | TCP_FIN,
        ))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1


# ---------------------------------------------------------------------------
# Per-port keying
# ---------------------------------------------------------------------------


def test_attempts_split_across_ports_do_not_sum(make_tcp_syn, fast_config):
    """3 attempts to port 22 + 3 to port 3389 is not 6 to either port.

    The detector keys on ``(source, port)``, not ``(source,)``. This
    is the design choice documented in the detector's docstring: an
    admin touching several sensitive services once each is normal;
    the same admin hitting one service 50 times is not. Summing
    across ports would fire on the first pattern.
    """
    d = BruteForceDetector(fast_config)
    # 3 attempts to port 22.
    for i in range(3):
        a = d.observe(make_tcp_syn(timestamp=100.0 + i, dst_port=22))
        assert a is None
    # 3 attempts to port 3389 — still below 5, and per-port keying
    # means they don't sum with the port-22 attempts.
    for i in range(3):
        a = d.observe(make_tcp_syn(timestamp=100.0 + i, dst_port=3389))
        assert a is None


def test_one_port_at_threshold_fires(make_tcp_syn, fast_config):
    """5 attempts to one port fires, even if other ports have zero."""
    d = BruteForceDetector(fast_config)
    alerts = []
    for i in range(5):
        a = d.observe(make_tcp_syn(timestamp=100.0 + i, dst_port=22))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1
    assert "port 22" in alerts[0].summary


# ---------------------------------------------------------------------------
# Filter — sensitive ports, non-TCP, zero-port
# ---------------------------------------------------------------------------


def test_non_sensitive_port_does_not_fire(make_tcp_syn, fast_config):
    """SYNs to a port not in the sensitive list are ignored.

    fast_config's sensitive ports are ``(22, 3389)``. Port 80 is not
    in the list. A SYN flood to port 80 is a DoS, not a credential
    spray, and the detector should not fire.
    """
    d = BruteForceDetector(fast_config)
    for i in range(50):
        a = d.observe(make_tcp_syn(timestamp=100.0 + i, dst_port=80))
        assert a is None


def test_udp_to_sensitive_port_is_ignored(make_udp, fast_config):
    """UDP traffic to a sensitive port is ignored — only TCP has a handshake."""
    d = BruteForceDetector(fast_config)
    for i in range(50):
        a = d.observe(make_udp(timestamp=100.0 + i, dst_port=22))
        assert a is None


def test_icmp_is_ignored(make_icmp, fast_config):
    """ICMP is not TCP, so the detector ignores it entirely."""
    d = BruteForceDetector(fast_config)
    for i in range(50):
        a = d.observe(make_icmp(timestamp=100.0 + i))
        assert a is None


def test_udp_to_sensitive_port_with_zero_dst_port_is_ignored(
    make_udp, fast_config
):
    """UDP with ``dst_port=0`` is doubly irrelevant — non-TCP and no port."""
    d = BruteForceDetector(fast_config)
    for i in range(50):
        a = d.observe(make_udp(timestamp=100.0 + i, dst_port=0))
        assert a is None


# ---------------------------------------------------------------------------
# Programmatic-error contract
# ---------------------------------------------------------------------------


def test_tcp_with_tcp_flags_none_raises(make_obs, fast_config):
    """A TCP observation with ``tcp_flags=None`` raises ``ValueError``.

    ``from_scapy`` guarantees ``tcp_flags is not None`` when
    ``proto == PROTO_TCP``. A caller that bypassed ``from_scapy`` and
    constructed a broken observation should fail loudly here, not be
    silently treated as "not a SYN" (which would drop every packet
    from the buggy caller).
    """
    d = BruteForceDetector(fast_config)
    with pytest.raises(ValueError) as excinfo:
        d.observe(make_obs(
            timestamp=100.0, dst_port=22, proto=PROTO_TCP, tcp_flags=None,
        ))
    assert "tcp_flags" in str(excinfo.value).lower()


# ---------------------------------------------------------------------------
# Cooldown
# ---------------------------------------------------------------------------


def test_second_spray_within_cooldown_is_suppressed(make_tcp_syn, fast_config):
    """A second spray inside the cooldown is silent."""
    d = BruteForceDetector(fast_config)
    for i in range(5):
        a1 = d.observe(make_tcp_syn(timestamp=100.0 + i, dst_port=22))
    assert a1 is not None
    for i in range(5):
        a2 = d.observe(make_tcp_syn(timestamp=110.0 + i, dst_port=22))
        assert a2 is None


def test_spray_after_cooldown_fires_again(make_tcp_syn, fast_config):
    """A spray after the cooldown expires fires again."""
    d = BruteForceDetector(fast_config)
    for i in range(5):
        d.observe(make_tcp_syn(timestamp=100.0 + i, dst_port=22))
    # fast_config cooldown is 60s.
    alerts = []
    for i in range(5):
        a = d.observe(make_tcp_syn(timestamp=200.0 + i, dst_port=22))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1


def test_other_source_is_not_affected_by_first_sources_cooldown(
    make_tcp_syn, fast_config
):
    """Cooldown is per-source; source B fires while A is cooling down."""
    d = BruteForceDetector(fast_config)
    for i in range(5):
        d.observe(make_tcp_syn(timestamp=100.0 + i, src_ip="10.0.0.5", dst_port=22))
    alerts = []
    for i in range(5):
        a = d.observe(make_tcp_syn(timestamp=102.0 + i, src_ip="10.0.0.6", dst_port=22))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1
    assert alerts[0].src_ip == "10.0.0.6"


# ---------------------------------------------------------------------------
# Reset
# ---------------------------------------------------------------------------


def test_reset_clears_state_and_cooldown(make_tcp_syn, fast_config):
    """After ``reset()`` a fresh spray fires again immediately."""
    d = BruteForceDetector(fast_config)
    for i in range(5):
        d.observe(make_tcp_syn(timestamp=100.0 + i, dst_port=22))
    assert len(d._syn_windows) == 1
    assert len(d._last_alert) == 1

    d.reset()
    assert len(d._syn_windows) == 0
    assert len(d._last_alert) == 0

    alerts = []
    for i in range(5):
        a = d.observe(make_tcp_syn(timestamp=101.0 + i, dst_port=22))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1


# ---------------------------------------------------------------------------
# Properties and protocol conformance
# ---------------------------------------------------------------------------


def test_detector_name_is_brute_force():
    """The detector's ``name`` is ``"brute_force"``."""
    from intrusionDetection.detectors.brute_force import _NAME
    assert _NAME == "brute_force"


def test_detector_has_observe_and_reset(fast_config):
    """The detector implements the ``Detector`` protocol's methods."""
    d = BruteForceDetector(fast_config)
    assert hasattr(d, "observe") and callable(d.observe)
    assert hasattr(d, "reset") and callable(d.reset)
    assert hasattr(d, "name")