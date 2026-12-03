"""Tests for ``intrusionDetection.detectors.global_spike``.

The last detector test file. Same six-category shape as the previous
three, with three distinguishing properties this detector has and the
others don't:

1. **No per-source keying.** Traffic from many sources sums into one
   aggregate. ``test_many_sources_combine`` is the counterpart to
   ``test_spike.py``'s ``test_many_sources_do_not_combine`` — the two
   tests together are what makes the two spike detectors meaningfully
   different, and a refactor that merged them would fail exactly one
   of the two.

2. **Scalar cooldown, not per-source.** The detector has one
   ``_last_alert`` float, not a dict. After firing, the *whole
   detector* is in cooldown — a second spike from a *different*
   source inside the cooldown is silent (because the detector is
   keyed on "the link", not "a source"). This is a deliberate design
   consequence, tested so a refactor that "helpfully" added per-source
   cooldown would fail loudly.

3. **``src_ip`` is the sentinel ``"__global__"``.** The store schema
   requires ``src_ip`` NOT NULL; the global detector has no source.
   See ``store.py`` and ``global_spike.py`` for the sentinel rationale.
   Pinned in the firing test.

The window is one list of timestamps, shared across all sources. The
memory note from the detector's docstring (this is the memory
hotspot at high packet rates) is not something a unit test can
measure meaningfully — a test asserting "memory grows with packet
count" would be flaky and would pin Python's allocator behavior
rather than the code. That limitation is documented in the detector
and README; the tests here pin behavior, not memory.
"""

from __future__ import annotations

import json

import pytest

from intrusionDetection.detectors.global_spike import (
    _GLOBAL_SRC,
    GlobalSpikeDetector,
)
from intrusionDetection.packet import PROTO_ICMP, PROTO_TCP, PROTO_UDP

# ---------------------------------------------------------------------------
# Firing behavior
# ---------------------------------------------------------------------------


def test_fires_when_global_threshold_reached(make_obs, fast_config):
    """The detector fires once when total packets reach the threshold."""
    d = GlobalSpikeDetector(fast_config)
    # fast_config: 20 packets in 5 seconds, across all sources.
    alerts = []
    for i in range(20):
        a = d.observe(make_obs(
            timestamp=100.0 + i * 0.1,
            src_ip=f"10.0.0.{i % 5 + 1}",
        ))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1
    a = alerts[0]
    assert a.detector == "global_spike"
    assert a.severity == "medium"
    assert "20 packets" in a.summary


def test_src_ip_is_global_sentinel(make_obs, fast_config):
    """The alert's ``src_ip`` is ``"__global__"``, not None.

    The store schema has ``src_ip`` NOT NULL, so a global-scope alert
    cannot use NULL. The sentinel is the documented replacement. Pinned
    here because the schema constraint and the sentinel are coupled:
    a refactor that changed the sentinel would be a breaking change
    for queries grouping by ``src_ip``.
    """
    d = GlobalSpikeDetector(fast_config)
    for i in range(20):
        a = d.observe(make_obs(timestamp=100.0 + i * 0.1))
    assert a is not None
    assert a.src_ip == "__global__"
    assert a.src_ip == _GLOBAL_SRC  # the module constant matches


def test_alert_dst_ip_is_none(make_obs, fast_config):
    """A global spike has no specific destination; ``dst_ip`` is NULL."""
    d = GlobalSpikeDetector(fast_config)
    for i in range(20):
        a = d.observe(make_obs(timestamp=100.0 + i * 0.1))
    assert a is not None
    assert a.dst_ip is None


def test_detail_json_contains_count_and_rate(make_obs, fast_config):
    """``detail_json`` carries the count, window, and computed rate."""
    d = GlobalSpikeDetector(fast_config)
    for i in range(20):
        a = d.observe(make_obs(timestamp=100.0 + i * 0.1))
    assert a is not None
    detail = json.loads(a.detail_json)
    assert detail["count"] == 20
    assert detail["window_seconds"] == 5.0
    assert detail["rate_pps"] == 4.0  # 20 / 5


def test_fires_only_once_after_threshold(make_obs, fast_config):
    """More packets past the threshold do not produce more alerts."""
    d = GlobalSpikeDetector(fast_config)
    alerts = []
    for i in range(100):
        a = d.observe(make_obs(
            timestamp=100.0 + i * 0.01,
            src_ip=f"10.0.0.{i % 10 + 1}",
        ))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1


# ---------------------------------------------------------------------------
# No per-source keying — this is what distinguishes it from ``spike``
# ---------------------------------------------------------------------------


def test_many_sources_combine(make_obs, fast_config):
    """One packet from each of 20 sources sums to 20 — the detector fires.

    This is the exact scenario ``per-source spike`` would *not* fire
    on. The two tests (this one and ``test_spike.py``'s
    ``test_many_sources_do_not_combine``) are the pair that makes the
    two detectors meaningfully distinct. If they ever converged to
    the same behavior, one of the two tests would fail.
    """
    d = GlobalSpikeDetector(fast_config)
    alerts = []
    for i in range(20):
        a = d.observe(make_obs(
            timestamp=100.0 + i * 0.1,
            src_ip=f"10.0.0.{i + 1}",  # each packet a distinct source
        ))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1
    assert "20 packets" in alerts[0].summary


def test_single_source_can_also_fire(make_obs, fast_config):
    """A single-source flood also trips global (both detectors fire)."""
    d = GlobalSpikeDetector(fast_config)
    alerts = []
    for i in range(20):
        a = d.observe(make_obs(timestamp=100.0 + i * 0.1, src_ip="10.0.0.5"))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1


# ---------------------------------------------------------------------------
# Negative behavior
# ---------------------------------------------------------------------------


def test_below_threshold_does_not_fire(make_obs, fast_config):
    """Nineteen packets is below the twenty-packet threshold."""
    d = GlobalSpikeDetector(fast_config)
    for i in range(19):
        a = d.observe(make_obs(timestamp=100.0 + i * 0.1))
        assert a is None


def test_packets_outside_window_do_not_count(make_obs, fast_config):
    """Twenty packets spread over 200 seconds with a 5s window never reaches 20 at once."""
    d = GlobalSpikeDetector(fast_config)
    for i in range(20):
        a = d.observe(make_obs(timestamp=100.0 + i * 10.0))
        assert a is None


# ---------------------------------------------------------------------------
# No proto/port filter — same as per-source spike
# ---------------------------------------------------------------------------


def test_udp_counts(make_udp, fast_config):
    """UDP packets count — no protocol filter."""
    d = GlobalSpikeDetector(fast_config)
    alerts = []
    for i in range(20):
        a = d.observe(make_udp(timestamp=100.0 + i * 0.1, dst_port=53))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1


def test_icmp_counts(make_icmp, fast_config):
    """ICMP packets count — no protocol filter."""
    d = GlobalSpikeDetector(fast_config)
    alerts = []
    for i in range(20):
        a = d.observe(make_icmp(timestamp=100.0 + i * 0.1))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1


def test_mixed_protocols_and_sources_count_together(make_obs, fast_config):
    """Mixed sources and protocols all sum into the same global window."""
    d = GlobalSpikeDetector(fast_config)
    protos = [PROTO_TCP, PROTO_UDP, PROTO_ICMP]
    alerts = []
    for i in range(20):
        proto = protos[i % 3]
        port = 0 if proto == PROTO_ICMP else 80
        a = d.observe(make_obs(
            timestamp=100.0 + i * 0.1,
            src_ip=f"10.0.0.{i % 5 + 1}",
            proto=proto,
            dst_port=port,
        ))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1


# ---------------------------------------------------------------------------
# Cooldown — scalar, shared across all sources
# ---------------------------------------------------------------------------


def test_second_spike_within_cooldown_is_suppressed(make_obs, fast_config):
    """A second spike inside the cooldown is silent."""
    d = GlobalSpikeDetector(fast_config)
    for i in range(20):
        a1 = d.observe(make_obs(timestamp=100.0 + i * 0.1))
    assert a1 is not None
    for i in range(20):
        a2 = d.observe(make_obs(timestamp=110.0 + i * 0.1))
        assert a2 is None


def test_spike_after_cooldown_fires_again(make_obs, fast_config):
    """A spike after the cooldown expires fires again."""
    d = GlobalSpikeDetector(fast_config)
    for i in range(20):
        d.observe(make_obs(timestamp=100.0 + i * 0.1))
    # fast_config cooldown is 60s.
    alerts = []
    for i in range(20):
        a = d.observe(make_obs(timestamp=200.0 + i * 0.1))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1


def test_cooldown_is_scalar_not_per_source(make_obs, fast_config):
    """A second spike from a *different* source is still suppressed.

    This is the property that distinguishes global_spike's cooldown
    from the per-source detectors'. The global detector's cooldown is
    the whole detector's — once it fires, it stays silent for the
    cooldown regardless of which sources drive the next spike. A
    per-source cooldown would let a different source fire again
    immediately, which is not what "global" means.
    """
    d = GlobalSpikeDetector(fast_config)
    # Source A drives the first spike.
    for i in range(20):
        a1 = d.observe(make_obs(timestamp=100.0 + i * 0.1, src_ip="10.0.0.5"))
    assert a1 is not None
    # Source B drives a second spike 2 seconds later, still inside
    # cooldown. It must be silent — the detector is in cooldown, not
    # just "source A is in cooldown."
    for i in range(20):
        a2 = d.observe(make_obs(timestamp=102.0 + i * 0.1, src_ip="10.0.0.6"))
        assert a2 is None


# ---------------------------------------------------------------------------
# Reset
# ---------------------------------------------------------------------------


def test_reset_clears_state_and_cooldown(make_obs, fast_config):
    """After ``reset()`` a fresh spike fires again immediately."""
    d = GlobalSpikeDetector(fast_config)
    for i in range(20):
        d.observe(make_obs(timestamp=100.0 + i * 0.1))
    assert len(d._window) == 20
    assert d._last_alert is not None

    d.reset()
    assert len(d._window) == 0
    assert d._last_alert is None

    alerts = []
    for i in range(20):
        a = d.observe(make_obs(timestamp=101.0 + i * 0.1))
        if a is not None:
            alerts.append(a)
    assert len(alerts) == 1


# ---------------------------------------------------------------------------
# Properties and protocol conformance
# ---------------------------------------------------------------------------


def test_detector_name_is_global_spike():
    """The detector's ``name`` is ``"global_spike"``."""
    from intrusionDetection.detectors.global_spike import _NAME
    assert _NAME == "global_spike"


def test_global_src_sentinel_is_distinct_string():
    """``_GLOBAL_SRC`` is a non-empty string that is not a valid IP.

    A sentinel that could collide with a real IP would make queries
    that group by ``src_ip`` ambiguous. ``"__global__"`` is not a
    valid IPv4 or IPv6 string, so it cannot collide.
    """
    assert isinstance(_GLOBAL_SRC, str)
    assert len(_GLOBAL_SRC) > 0
    # Not a valid IP — a quick sanity check.
    import ipaddress
    with pytest.raises(ValueError):
        ipaddress.ip_address(_GLOBAL_SRC)


def test_detector_has_observe_and_reset(fast_config):
    """The detector implements the ``Detector`` protocol's methods."""
    d = GlobalSpikeDetector(fast_config)
    assert hasattr(d, "observe") and callable(d.observe)
    assert hasattr(d, "reset") and callable(d.reset)
    assert hasattr(d, "name")
