"""Tests for ``intrusionDetection.capture``.

``capture.py`` is the driver: it takes scapy packets, classifies
them, feeds them through the detectors, and writes alerts. It is the
one module that touches a live interface or reads a pcap file, and
its two entry points have different shapes:

- ``run_pcap(path, ...)`` — testable end-to-end. A test writes a
  synthetic pcap with ``wrpcap`` (via the ``synthetic_pcap`` fixture),
  calls ``run_pcap``, and asserts on the ``CaptureStats`` and the
  store contents. These tests are real, run in CI, and cover the
  entire pipeline from file to alert.

- ``run_capture(iface, ...)`` — **not testable end-to-end in CI**.
  It calls ``scapy.sniff(iface=..., ...)``, which needs a real
  interface and (on Windows) elevation. The tests below *mock*
  ``scapy.all.sniff`` to run the driver's logic (the callback, the
  stop-reason handling, the permission-error path) without a real
  interface. Mocking ``sniff`` is the only way to test the
  ``run_capture`` code path at all; it is a real tradeoff and is
  documented here and in TESTING.md's limitations.

Mocking approach — same mock, two views
---------------------------------------

``unittest.mock.patch("scapy.all.sniff", ...)`` replaces the symbol
``run_capture`` imports locally. That means the mock *is* the thing
the driver calls, and the driver's logic (build the ``prn`` callback,
call the mock, catch the exceptions the mock raises) runs for real.
What is *not* tested is scapy's own capture machinery, which is
scapy's job.

The mock's job is to *call the callback with the packets the test
wants*, then return. A helper ``_invoke_sniff`` below builds the
right mock for each test so the tests read as "these packets flowed
through" rather than "here is the mock configuration."

What is not tested and why
--------------------------

- **Real live capture.** No CI runner has Npcap + elevation. Manual
  tests in TESTING.md cover this. The limitation is named in README
  and in TESTING.md's findings section.
- **scapy's own capture behavior.** "Does ``sniff`` actually read
  packets from a NIC?" is scapy's contract, not ours. Testing it
  would be testing a dependency.
- **The exact log format of the scapy socket warning** — cosmetic,
  stderr-only, and documented as a known artifact.

These three are the "we test our code, not our dependencies" line.
The tests below are what's on our side of it.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from intrusionDetection.capture import (
    _EVENT_FLUSH_BATCH,
    CaptureError,
    CaptureStats,
    _classify_packet,
    _event_kind,
    _EventRecorder,
    run_capture,
    run_pcap,
)
from intrusionDetection.packet import (
    PROTO_ICMP,
    PROTO_TCP,
    PROTO_UDP,
    TCP_ACK,
    TCP_SYN,
    PacketObservation,
)
from intrusionDetection.store import AlertStore

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_pcap_packets():
    """Return a handful of scapy packets for pcap tests."""
    from scapy.layers.inet import IP, TCP
    pkts = []
    for i, port in enumerate([22, 23, 80, 443, 8080]):
        pkt = IP(src="10.0.0.5", dst="10.0.0.9") / TCP(dport=port, flags="S")
        pkt.time = 100.0 + i
        pkts.append(pkt)
    return pkts


def _invoke_sniff(packets, *, raise_exc=None):
    """Return a replacement for ``scapy.all.sniff`` that feeds ``packets``.

    Signature matches what ``run_capture`` passes:
    ``sniff(iface=, filter=, prn=, store=)``. Calls ``prn(pkt)`` for
    each packet in order, then returns. If ``raise_exc`` is not
    None, raises it *after* feeding the packets — simulating "scapy
    delivered packets, then hit an interface error or stop signal."

    The helper exists so each test reads as "these packets flowed
    through" rather than embedding a closure in every test. The cost
    is one layer of indirection; the benefit is that a test's payload
    is obviously the packet list.
    """
    def fake_sniff(*, iface=None, filter=None, prn=None, store=None, **kwargs):
        for pkt in packets:
            prn(pkt)
        if raise_exc is not None:
            raise raise_exc
    return fake_sniff


# ---------------------------------------------------------------------------
# run_pcap — the end-to-end path
# ---------------------------------------------------------------------------


def test_run_pcap_drives_detectors_and_writes_alerts(
    synthetic_pcap, alerts_db, fast_config,
):
    """A pcap of five SYNs to five ports fires port_scan and writes one alert."""
    pcap = synthetic_pcap(packets=_make_pcap_packets())
    stats = run_pcap(pcap, fast_config, alerts_db)
    assert stats.stop_reason == "end_of_pcap"
    assert stats.packets_seen == 5
    assert stats.packets_observed == 5
    assert stats.packets_skipped == 0
    assert stats.alerts_written == 1
    assert alerts_db.count_alerts() == 1


def test_run_pcap_populates_proto_counts(
    synthetic_pcap, alerts_db, fast_config,
):
    """The proto breakdown counts TCP, UDP, ICMP, other_ip, non_ip.

    A pcap with one TCP, one UDP, one ICMP, one raw-IP packet:
    TCP=1, UDP=1, ICMP=1, other_ip=1, non_ip=0. This pins the
    classification logic end-to-end through the driver.
    """
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.packet import Raw

    pkts = [
        IP(src="10.0.0.5", dst="10.0.0.9") / TCP(dport=80),
        IP(src="10.0.0.5", dst="10.0.0.9") / UDP(dport=53),
        IP(src="10.0.0.5", dst="10.0.0.9") / ICMP(),
        IP(src="10.0.0.5", dst="10.0.0.9") / Raw(load=b"\x00\x00\x00\x00"),
    ]
    for i, p in enumerate(pkts):
        p.time = 100.0 + i
    pcap = synthetic_pcap(packets=pkts)
    stats = run_pcap(pcap, fast_config, alerts_db)
    assert stats.packets_by_proto == {
        "tcp": 1, "udp": 1, "icmp": 1, "other_ip": 1, "non_ip": 0,
    }
    assert stats.packets_observed == 3
    assert stats.packets_skipped == 1


def test_run_pcap_with_stop_after_packets(
    synthetic_pcap, alerts_db, fast_config,
):
    """``stop_after_packets`` caps the run and reports ``packet_limit``.

    Regression test for the ``stop_reason`` bug: before the
    ``_StopSignal`` fix, an interrupted pcap reported ``end_of_pcap``
    even when the cap was the real reason.
    """
    from scapy.layers.inet import IP, TCP
    pkts = []
    for i in range(100):
        p = IP(src="10.0.0.5", dst="10.0.0.9") / TCP(dport=80)
        p.time = 100.0 + i
        pkts.append(p)
    pcap = synthetic_pcap(packets=pkts)
    stats = run_pcap(pcap, fast_config, alerts_db, stop_after_packets=10)
    assert stats.stop_reason == "packet_limit"
    assert stats.packets_seen == 10


def test_run_pcap_missing_file_raises_file_not_found(tmp_path, alerts_db, fast_config):
    """A nonexistent pcap path raises ``FileNotFoundError``."""
    with pytest.raises(FileNotFoundError) as excinfo:
        run_pcap(tmp_path / "nope.pcap", fast_config, alerts_db)
    assert "nope.pcap" in str(excinfo.value)


def test_run_pcap_empty_file_raises_value_error(tmp_path, alerts_db, fast_config):
    """A zero-byte pcap raises ``ValueError`` (the empty-input guard)."""
    empty = tmp_path / "empty.pcap"
    empty.write_bytes(b"")
    with pytest.raises(ValueError) as excinfo:
        run_pcap(empty, fast_config, alerts_db)
    assert "empty" in str(excinfo.value).lower()


def test_run_pcap_no_ip_packets_raises_value_error(
    synthetic_pcap, alerts_db, fast_config,
):
    """A pcap with only non-IP packets raises ``ValueError``.

    ARP-only or malformed-link-layer captures produce no observations
    — the user almost certainly intended IP traffic. The error names
    the file and says what was found.

    The assertion pins the exact phrasing (capital I and P). This is
    a case-sensitive assert on purpose: the message is deliberately
    worded and a future refactor that lowercased it should be a
    conscious decision, not a silent pass. (The previous version of
    this test lowercased the message but not the expected substring,
    which caused a false failure — the fix is to assert without
    lowercasing, on both sides.)
    """
    from scapy.layers.l2 import ARP
    pkts = [ARP() for _ in range(3)]
    pcap = synthetic_pcap(packets=pkts)
    with pytest.raises(ValueError) as excinfo:
        run_pcap(pcap, fast_config, alerts_db)
    assert "no IP packets" in str(excinfo.value)


# ---------------------------------------------------------------------------
# run_capture — the mocked path
#
# These tests patch ``scapy.all.sniff``. What is tested is the driver
# (the callback, the stop-reason handling, the error conversion), not
# scapy. See the module docstring.
# ---------------------------------------------------------------------------


def test_run_capture_drives_detectors_with_mocked_sniff(
    alerts_db, fast_config,
):
    """``run_capture`` builds the right ``prn`` and drives the detectors.

    The mock feeds five SYN packets to the callback and returns. The
    driver classifies them, feeds them to the detectors, and writes
    the port-scan alert to the store.

    The mock returns without our ``_StopCapture`` firing and without
    ``KeyboardInterrupt``; the driver treats that as ``interface_error``
    (a live capture that ends without a stop condition means the
    interface closed). Pinned here so a refactor that changed the
    fallback would fail and force a conscious decision.
    """
    from scapy.layers.inet import IP, TCP
    pkts = []
    for i, port in enumerate([22, 23, 80, 443, 8080]):
        p = IP(src="10.0.0.5", dst="10.0.0.9") / TCP(dport=port, flags="S")
        p.time = 100.0 + i
        pkts.append(p)

    with patch("scapy.all.sniff", _invoke_sniff(pkts)):
        stats = run_capture(None, fast_config, alerts_db)

    assert stats.stop_reason == "interface_error"
    assert stats.packets_seen == 5
    assert stats.packets_observed == 5
    assert stats.alerts_written == 1
    assert alerts_db.count_alerts() == 1


def test_run_capture_packet_limit_via_mock(alerts_db, fast_config):
    """``stop_after_packets`` reports ``packet_limit``.

    The mock feeds 100 packets; the driver's callback raises
    ``_StopCapture`` after 10 (the limit), the driver catches it,
    and ``stop_reason`` is ``packet_limit``.
    """
    from scapy.layers.inet import IP, TCP
    pkts = []
    for i in range(100):
        p = IP(src="10.0.0.5", dst="10.0.0.9") / TCP(dport=80)
        p.time = 100.0 + i
        pkts.append(p)

    with patch("scapy.all.sniff", _invoke_sniff(pkts)):
        stats = run_capture(
            None, fast_config, alerts_db, stop_after_packets=10,
        )
    assert stats.stop_reason == "packet_limit"
    assert stats.packets_seen == 10


def test_run_capture_keyboard_interrupt_stops_cleanly(alerts_db, fast_config):
    """A ``KeyboardInterrupt`` from the mock is caught and reported as ``interrupted``."""
    from scapy.layers.inet import IP, TCP
    pkts = []
    for i in range(20):
        p = IP(src="10.0.0.5", dst="10.0.0.9") / TCP(dport=80)
        p.time = 100.0 + i
        pkts.append(p)

    with patch(
        "scapy.all.sniff",
        _invoke_sniff(pkts, raise_exc=KeyboardInterrupt()),
    ):
        stats = run_capture(None, fast_config, alerts_db)
    assert stats.stop_reason == "interrupted"
    assert stats.packets_seen == 20


def test_run_capture_permission_error_becomes_capture_error(alerts_db, fast_config):
    """A ``PermissionError`` from ``sniff`` is converted to ``CaptureError``.

    The real-world case: Npcap on Windows without elevation raises
    ``PermissionError``. The driver converts it to a ``CaptureError``
    with a message naming the fix. The test pins the conversion.
    """
    with patch(
        "scapy.all.sniff",
        side_effect=PermissionError("no Npcap"),
    ), pytest.raises(CaptureError) as excinfo:
        run_capture(None, fast_config, alerts_db)
    msg = str(excinfo.value).lower()
    assert "permission" in msg or "administrator" in msg


def test_run_capture_oserror_becomes_capture_error(alerts_db, fast_config):
    """An ``OSError`` from ``sniff`` (e.g. bad interface name) is converted."""
    with patch(
        "scapy.all.sniff",
        side_effect=OSError("no such interface"),
    ), pytest.raises(CaptureError) as excinfo:
        run_capture(None, fast_config, alerts_db)
    assert "interface" in str(excinfo.value).lower()


# ---------------------------------------------------------------------------
# _classify_packet — the pure classification helper
# ---------------------------------------------------------------------------


def test_classify_tcp():
    from scapy.layers.inet import IP, TCP
    assert _classify_packet(IP() / TCP()) == "tcp"


def test_classify_udp():
    from scapy.layers.inet import IP, UDP
    assert _classify_packet(IP() / UDP()) == "udp"


def test_classify_icmp():
    from scapy.layers.inet import ICMP, IP
    assert _classify_packet(IP() / ICMP()) == "icmp"


def test_classify_non_ip():
    from scapy.layers.l2 import ARP
    assert _classify_packet(ARP()) == "non_ip"


def test_classify_other_ip():
    from scapy.layers.inet import IP
    from scapy.packet import Raw
    assert _classify_packet(IP() / Raw(load=b"\x00\x00\x00\x00")) == "other_ip"


# ---------------------------------------------------------------------------
# _event_kind — the forensic event_kind vocabulary
# ---------------------------------------------------------------------------


def _obs(proto, tcp_flags=None, *, dst_port=80):
    return PacketObservation(
        timestamp=1.0, src_ip="10.0.0.5", dst_ip="10.0.0.9",
        dst_port=dst_port, proto=proto, tcp_flags=tcp_flags,
    )


def test_event_kind_syn():
    """A SYN with ACK clear is a connection attempt — ``"syn"``."""
    assert _event_kind(_obs(PROTO_TCP, TCP_SYN)) == "syn"


def test_event_kind_synack():
    """SYN+ACK is a server accepting — ``"synack"``."""
    assert _event_kind(_obs(PROTO_TCP, TCP_SYN | TCP_ACK)) == "synack"


def test_event_kind_other_tcp_is_plain_tcp():
    """A bare ACK (data/mid-connection) classifies as ``"tcp"``."""
    assert _event_kind(_obs(PROTO_TCP, TCP_ACK)) == "tcp"


def test_event_kind_tcp_without_flags_is_plain_tcp():
    """A TCP observation with no flags falls back to ``"tcp"``, not a crash."""
    assert _event_kind(_obs(PROTO_TCP, None)) == "tcp"


def test_event_kind_udp_and_icmp_pass_through():
    """Non-TCP protocols are their own kind."""
    assert _event_kind(_obs(PROTO_UDP, dst_port=53)) == "udp"
    assert _event_kind(_obs(PROTO_ICMP, dst_port=0)) == "icmp"


# ---------------------------------------------------------------------------
# _EventRecorder — buffering and batch flush
# ---------------------------------------------------------------------------


def test_event_recorder_flushes_remainder_on_explicit_flush(tmp_path):
    """A sub-batch of records is persisted by the final ``flush()``.

    Fewer than ``_EVENT_FLUSH_BATCH`` records stay buffered until
    ``flush()`` is called — which the driver does in its ``finally`` —
    so a run that stops mid-batch still persists every observation.
    """
    with AlertStore(tmp_path / "rec.db") as store:
        stats = CaptureStats()
        rec = _EventRecorder(store, stats)
        for _ in range(5):
            rec.record(_obs(PROTO_TCP, TCP_SYN, dst_port=22))
        # Nothing written yet: the batch size is not reached.
        assert store.count_events() == 0
        rec.flush()
        assert store.count_events() == 5
        assert stats.events_written == 5


def test_event_recorder_auto_flushes_at_batch_size(tmp_path):
    """Reaching ``_EVENT_FLUSH_BATCH`` records triggers an automatic flush.

    This proves the buffer does not grow without bound on a long run:
    once a full batch accumulates it is written and the buffer resets,
    so memory stays O(batch), not O(packets).
    """
    with AlertStore(tmp_path / "rec.db") as store:
        stats = CaptureStats()
        rec = _EventRecorder(store, stats)
        for _ in range(_EVENT_FLUSH_BATCH):
            rec.record(_obs(PROTO_TCP, TCP_SYN, dst_port=22))
        # The batch boundary flushed without an explicit flush() call.
        assert store.count_events() == _EVENT_FLUSH_BATCH
        assert stats.events_written == _EVENT_FLUSH_BATCH


def test_event_recorder_empty_flush_is_noop(tmp_path):
    """Flushing an empty recorder writes nothing and does not error."""
    with AlertStore(tmp_path / "rec.db") as store:
        rec = _EventRecorder(store, CaptureStats())
        rec.flush()
        assert store.count_events() == 0


# ---------------------------------------------------------------------------
# CaptureStats and CaptureError
# ---------------------------------------------------------------------------


def test_capture_error_is_runtime_error():
    """``CaptureError`` is a ``RuntimeError`` so it's distinguishable from other exceptions."""
    assert issubclass(CaptureError, RuntimeError)


def test_capture_stats_defaults():
    """A fresh ``CaptureStats`` has zero counters and an unknown stop reason."""
    s = CaptureStats()
    assert s.packets_seen == 0
    assert s.packets_observed == 0
    assert s.packets_skipped == 0
    assert s.alerts_written == 0
    assert s.stop_reason == "unknown"
