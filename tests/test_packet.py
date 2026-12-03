"""Tests for ``intrusionDetection.packet``.

``packet.py`` is the boundary between scapy and everything else. A bug
here poisons every detector downstream, so the tests are split into two
groups:

- **Pure** tests that construct ``PacketObservation`` directly and
  verify the dataclass behavior (frozen, slots, equality, defaults).
  These do not import scapy and run on any CI runner.
- **Adapter** tests that build scapy packets and feed them through
  ``from_scapy``. These do import scapy (lazily, inside the test) and
  verify the field extraction — the part that a scapy version bump
  could break.

The split matters for CI: if scapy is ever unavailable on a runner,
the pure tests should still run. In this project scapy is a required
runtime dep, so both groups always run; the split is about *what each
group is testing*, not about skip logic. If that ever changes, the
adapter tests get a ``pytest.importorskip("scapy")`` and the pure
tests keep running.

The tests use the ``make_obs`` and ``packet_seq`` fixtures from
conftest for construction with defaults, but the tests that care
about a *specific* field (e.g. ``test_from_scapy_extracts_tcp_flags``)
construct the observation or packet explicitly — using a fixture to
hide the field under test would defeat the test.
"""

from __future__ import annotations

import pytest

from intrusionDetection.packet import (
    PROTO_ICMP,
    PROTO_TCP,
    PROTO_UDP,
    TCP_ACK,
    TCP_FIN,
    TCP_PSH,
    TCP_RST,
    TCP_SYN,
    TCP_URG,
    PacketObservation,
    from_scapy,
)

# ---------------------------------------------------------------------------
# Pure tests — no scapy
# ---------------------------------------------------------------------------


def test_packet_observation_is_frozen(make_obs):
    """``PacketObservation`` must be immutable.

    A mutable observation would let one detector corrupt the view of
    every detector called after it in the same loop iteration. The
    test pins the freeze because "we don't mutate it" is a convention,
    and conventions regress.
    """
    obs = make_obs(timestamp=1.0)
    with pytest.raises(Exception) as excinfo:
        obs.src_ip = "10.0.0.99"  # type: ignore[misc]
    # FrozenInstanceError is a subclass of AttributeError; assert on
    # the class name rather than importing dataclasses in every test
    # file. If the exception type changes (it won't — it's a stdlib
    # guarantee), the test fails and we update the import.
    assert "FrozenInstanceError" in type(excinfo.value).__name__


def test_packet_observation_equality(make_obs):
    """Two observations with identical fields compare equal.

    Equality matters because the store's round-trip tests compare
    "what I wrote" against "what I read back." If equality were
    identity-based, those tests would need field-by-field comparison
    everywhere.
    """
    a = make_obs(timestamp=1.0, src_ip="10.0.0.5", dst_port=22)
    b = make_obs(timestamp=1.0, src_ip="10.0.0.5", dst_port=22)
    assert a == b
    assert hash(a) == hash(b)  # frozen dataclasses are hashable


def test_packet_observation_tcp_flags_default_is_none(make_obs):
    """``tcp_flags`` defaults to ``None``, not ``0``.

    This is the sentinel choice documented in ``packet.py``: ``None``
    means "not a TCP packet"; ``0`` means "TCP with no flags set."
    Conflating them would let a brute-force detector's
    ``obs.tcp_flags & TCP_SYN`` silently match UDP traffic if the
    ``is not None`` check were forgotten. The test pins the
    distinction.
    """
    obs = make_obs(timestamp=1.0)  # default tcp_flags
    assert obs.tcp_flags is None
    # And explicitly: a tcp_flags=0 observation is distinct from None.
    obs_zero = make_obs(timestamp=1.0, tcp_flags=0)
    assert obs_zero.tcp_flags == 0
    assert obs_zero.tcp_flags is not None


def test_packet_observation_uses_slots():
    """``PacketObservation`` declares ``slots=True``.

    The test accesses ``__slots__`` on the class, which is the
    only way to pin "this class uses slots" without a memory
    measurement (which would be flaky). The reason to pin it: slots
    is a deliberate memory choice for a per-packet allocation, and a
    refactor that removes it would be invisible otherwise.
    """
    assert hasattr(PacketObservation, "__slots__")
    assert "timestamp" in PacketObservation.__slots__
    assert "src_ip" in PacketObservation.__slots__


def test_tcp_flag_constants_match_wire_bits():
    """The TCP flag constants must equal their wire-format bit values.

    These values are not arbitrary: they are the TCP header flag
    bits, and ``from_scapy`` extracts the flags as an integer in that
    encoding. If a constant were wrong, a detector's bit test would
    silently match the wrong flag — e.g. ``TCP_ACK = 0x02`` would
    make the brute-force detector count SYN-ACKs as client attempts
    and fire on server responses.

    Pinning the values here is the only way to catch that class of
    bug: the detector tests use the constants *by name*, so a wrong
    constant would produce wrong-but-consistent behavior that no
    higher-level test could detect.
    """
    assert TCP_FIN == 0x01
    assert TCP_SYN == 0x02
    assert TCP_RST == 0x04
    assert TCP_PSH == 0x08
    assert TCP_ACK == 0x10
    assert TCP_URG == 0x20


def test_proto_constants_are_distinct():
    """The three protocol constants must be distinct strings.

    A typo (e.g. ``PROTO_TCP = "tcp"`` and ``PROTO_UDP = "tcp"``)
    would make a detector's proto filter match the wrong traffic.
    Trivial test, but the failure mode is silent and catastrophic.
    """
    protos = {PROTO_TCP, PROTO_UDP, PROTO_ICMP}
    assert len(protos) == 3
    assert PROTO_TCP == "tcp"
    assert PROTO_UDP == "udp"
    assert PROTO_ICMP == "icmp"


# ---------------------------------------------------------------------------
# Adapter tests — these use scapy
# ---------------------------------------------------------------------------


def test_from_scapy_extracts_tcp_packet():
    """A scapy IP/TCP packet becomes a TCP observation with the right fields."""
    from scapy.layers.inet import IP, TCP

    pkt = IP(src="10.0.0.5", dst="10.0.0.9") / TCP(dport=22, flags="S")
    pkt.time = 1234.5

    obs = from_scapy(pkt)

    assert obs is not None
    assert obs.timestamp == 1234.5
    assert obs.src_ip == "10.0.0.5"
    assert obs.dst_ip == "10.0.0.9"
    assert obs.dst_port == 22
    assert obs.proto == PROTO_TCP
    assert obs.tcp_flags is not None
    assert obs.tcp_flags & TCP_SYN
    assert not (obs.tcp_flags & TCP_ACK)


def test_from_scapy_extracts_udp_packet():
    """A UDP packet becomes a UDP observation with ``tcp_flags=None``."""
    from scapy.layers.inet import IP, UDP

    pkt = IP(src="10.0.0.5", dst="10.0.0.9") / UDP(dport=53)
    pkt.time = 1.0

    obs = from_scapy(pkt)

    assert obs is not None
    assert obs.dst_port == 53
    assert obs.proto == PROTO_UDP
    assert obs.tcp_flags is None


def test_from_scapy_extracts_icmp_packet():
    """An ICMP packet becomes an ICMP observation with ``dst_port=0``.

    ``dst_port=0`` is the documented sentinel for "no port." The
    port-aware detectors must check ``proto`` before trusting
    ``dst_port``; the spike detectors ignore ``dst_port`` entirely.
    """
    from scapy.layers.inet import ICMP, IP

    pkt = IP(src="10.0.0.5", dst="10.0.0.9") / ICMP()
    pkt.time = 1.0

    obs = from_scapy(pkt)

    assert obs is not None
    assert obs.proto == PROTO_ICMP
    assert obs.dst_port == 0
    assert obs.tcp_flags is None


def test_from_scapy_returns_none_for_non_ip():
    """A non-IP packet (ARP) returns ``None``.

    The adapter's contract is "IP traffic or ``None``." A non-IP
    packet must not raise — see the module docstring in
    ``packet.py``: one bad packet must not kill the capture loop.
    """
    from scapy.layers.l2 import ARP

    pkt = ARP()
    assert from_scapy(pkt) is None


def test_from_scapy_returns_none_for_ip_without_transport():
    """An IP packet with no recognized transport returns ``None``.

    Raw IP, GRE, ESP — none of these have a transport layer the
    detectors understand, so ``from_scapy`` returns ``None``. This is
    the ``other_ip`` case that ``capture._classify_packet`` counts
    separately from ``non_ip``.
    """
    from scapy.layers.inet import IP
    from scapy.packet import Raw

    pkt = IP(src="10.0.0.5", dst="10.0.0.9") / Raw(load=b"\x00\x00\x00\x00")
    assert from_scapy(pkt) is None


def test_from_scapy_extracts_synack_flags():
    """A SYN-ACK packet has both SYN and ACK bits set.

    This is the case the brute-force detector must *not* count as a
    client attempt. Pinning the extraction here means a scapy change
    that altered how flags are reported would fail this test before
    it caused a behavioral regression in the detector.
    """
    from scapy.layers.inet import IP, TCP

    pkt = IP(src="10.0.0.9", dst="10.0.0.5") / TCP(dport=22, flags="SA")
    pkt.time = 1.0

    obs = from_scapy(pkt)

    assert obs is not None
    assert obs.tcp_flags is not None
    assert obs.tcp_flags & TCP_SYN
    assert obs.tcp_flags & TCP_ACK


def test_from_scapy_extracts_ack_only():
    """An ACK-only packet has ACK set and SYN clear.

    Mid-connection traffic. The brute-force detector ignores it
    (not a SYN, so not a client attempt). Pinning here.
    """
    from scapy.layers.inet import IP, TCP

    pkt = IP(src="10.0.0.5", dst="10.0.0.9") / TCP(dport=22, flags="A")
    pkt.time = 1.0

    obs = from_scapy(pkt)

    assert obs is not None
    assert obs.tcp_flags is not None
    assert obs.tcp_flags & TCP_ACK
    assert not (obs.tcp_flags & TCP_SYN)


def test_from_scapy_handles_multiple_packets():
    """The adapter is stateless: calling it twice returns independent observations.

    A stateful adapter (one that reused an internal buffer) would
    couple packets from different points in a stream. Pinning
    statelessness here.
    """
    from scapy.layers.inet import IP, TCP

    pkt1 = IP(src="10.0.0.5", dst="10.0.0.9") / TCP(dport=22, flags="S")
    pkt1.time = 1.0
    pkt2 = IP(src="10.0.0.6", dst="10.0.0.9") / TCP(dport=80, flags="S")
    pkt2.time = 2.0

    obs1 = from_scapy(pkt1)
    obs2 = from_scapy(pkt2)

    assert obs1 is not None and obs2 is not None
    assert obs1.src_ip == "10.0.0.5" and obs1.dst_port == 22
    assert obs2.src_ip == "10.0.0.6" and obs2.dst_port == 80
    # And they are not the same object.
    assert obs1 is not obs2
