"""Packet metadata extraction — the boundary between scapy and our logic.

This module exists so that **detectors never import scapy**. Everything
downstream of the capture driver works on ``PacketObservation`` dataclasses,
which are cheap to construct, trivial to serialize, and — critically —
trivial to synthesize in tests. A detector unit test builds a list of
``PacketObservation`` objects and a fake clock; it never needs a network
interface, a pcap file, Npcap on Windows, or root/CAP_NET_RAW.

The tradeoff: we lose access to anything scapy exposes that isn't in
``PacketObservation``. That is deliberate. The detectors' decisions are
based on source IP, destination IP, destination port, protocol, TCP flags
(for brute-force SYN detection), and timestamp, and nothing else. If a
future detector needs another field, the right fix is to add the field
here — a deliberate, reviewable schema change — not to leak a scapy
object into a detector.

``from_scapy`` returns ``None`` for anything we don't care about (non-IP
traffic, malformed packets, packets with no usable metadata). Returning
``None`` rather than raising is a contract choice: the capture loop must
never crash because one packet in a stream was odd. A crash in the middle
of a capture loses the rest of the stream, which for a monitoring tool is
strictly worse than silently skipping one packet. The counter is that we
also do not log skipped packets here — logging is the caller's job, and
the caller (capture driver) will count skips.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final

# Protocols we recognize. Anything else is dropped by ``from_scapy``.
# Keeping this as an explicit allowlist (rather than passing through
# whatever scapy says) means a detector can switch on ``obs.proto`` and
# trust the value is one of these. The cost is that a new protocol is a
# two-line change here; the benefit is no silent surprise values.
PROTO_TCP: Final = "tcp"
PROTO_UDP: Final = "udp"
PROTO_ICMP: Final = "icmp"
_SUPPORTED_PROTOS: Final = frozenset({PROTO_TCP, PROTO_UDP, PROTO_ICMP})

# TCP flag bits, matching the wire format. Only the bits we actually use
# are named here. ``from_scapy`` extracts the raw flags byte; detectors
# test specific bits with ``&``.
TCP_FIN: Final = 0x01
TCP_SYN: Final = 0x02
TCP_RST: Final = 0x04
TCP_PSH: Final = 0x08
TCP_ACK: Final = 0x10
TCP_URG: Final = 0x20


@dataclass(frozen=True, slots=True)
class PacketObservation:
    """One packet, reduced to the metadata detectors are allowed to see.

    ``frozen=True`` because observations are passed by reference through
    the detector chain; a detector that mutated one would corrupt the
    view of every downstream detector in the same loop iteration. The
    cost of frozen is small (no attribute assignment post-construction)
    and it eliminates a whole class of "detector A saw a different
    packet than detector B" bugs.

    ``slots=True`` for memory: a live capture allocates one of these per
    packet, which on a busy interface is thousands per second. Slots
    roughly halve the per-instance footprint vs. a plain dataclass.

    ``timestamp`` is a POSIX float from ``time.time()``, not a
    ``datetime``. Reason: detectors compare timestamps arithmetically
    against a rolling window, and float subtraction is faster and less
    error-prone than tz-aware datetime arithmetic. The cost is that
    logs and the dashboard must format it explicitly; the store layer
    does that conversion once, at the boundary, rather than every
    detector doing it.

    ``src_ip`` / ``dst_ip`` are strings, not ``ipaddress.IPv4Address``,
    for the same reason: detectors use them as dict keys and compare
    for equality; string is the natural form for both, and parsing to
    ``IPv4Address`` for every packet is wasted work. The cost is that
    two textual forms of the same IP would be treated as different
    hosts — acceptable because scapy emits one canonical form.

    ``tcp_flags`` is ``None`` for non-TCP packets (UDP, ICMP) and an
    integer bitmask for TCP. The reason for a bitmask rather than a
    frozenset of flag names: detectors test individual bits with
    ``obs.tcp_flags & TCP_SYN``, which is a single integer op; a set
    would allocate per packet. The cost is that callers must remember
    the flag constants — provided in this module and re-exported by the
    brute-force detector's docs. The default of ``None`` (rather than
    0) is deliberate: 0 is a valid "no flags set" value, and conflating
    "non-TCP packet" with "TCP packet with no flags" would let a
    brute-force detector accidentally count UDP traffic. Checking
    ``obs.tcp_flags is not None`` before bit-testing is the contract.

    On TCP flag detection: the SYN bit is set on the first packet of
    a connection handshake. A brute-force credential attempt (e.g. SSH
    password spraying) opens many connections, so it produces many
    SYNs. A *completed* connection also includes ACK/data packets, so
    counting all TCP packets to a sensitive port over-counts; counting
    only SYNs is the standard approximation, and it is what the
    brute-force detector does. This is not perfect: a smart attacker
    doing connection reuse (one TCP connection, many auth attempts)
    produces one SYN, which the detector misses. Documented in README.
    """

    timestamp: float
    src_ip: str
    dst_ip: str
    dst_port: int
    proto: str  # one of PROTO_TCP / PROTO_UDP / PROTO_ICMP
    tcp_flags: int | None = None


def from_scapy(pkt: Any) -> PacketObservation | None:
    """Adapt one scapy packet to ``PacketObservation``, or ``None``.

    Parameters
    ----------
    pkt:
        Any scapy packet. Typed as ``Any`` rather than ``scapy.packet.Packet``
        so that importing this module does **not** import scapy. That
        matters for test speed and for CI: the test suite can import
        ``packet`` and exercise ``PacketObservation`` without scapy
        installed. The annotation is honest about the fact that we
        duck-type the input.

    Returns
    -------
    A ``PacketObservation`` for IP/TCP, IP/UDP, or IP/ICMP packets.
    ``None`` for everything else (ARP, IPv6, non-IP, malformed, etc.).

    Why ``None`` and not ``raise``: see module docstring. One bad packet
    must not kill the capture loop. Why no logging here: a monitoring
    tool that logs every skipped packet on a busy link produces log
    spam that buries the alerts; the caller decides what to count.
    """
    # Local import keeps scapy out of the import graph for callers that
    # only need the dataclass (tests, type checkers, docs tooling).
    # The cost is a per-call import lookup — Python caches module
    # imports, so this is a dict hit, not a disk read.
    from scapy.layers.inet import ICMP, IP, TCP, UDP  # noqa: PLC0415

    if not pkt.haslayer(IP):
        return None

    ip_layer = pkt[IP]
    src_ip = str(ip_layer.src)
    dst_ip = str(ip_layer.dst)

    # Order matters: TCP/UDP are checked before ICMP because a packet
    # cannot be both, but checking the more common protocols first is
    # a marginal speed win on real traffic mixes.
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        return PacketObservation(
            timestamp=float(pkt.time),
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=int(tcp.dport),
            proto=PROTO_TCP,
            tcp_flags=int(tcp.flags),
        )
    if pkt.haslayer(UDP):
        return PacketObservation(
            timestamp=float(pkt.time),
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=int(pkt[UDP].dport),
            proto=PROTO_UDP,
            tcp_flags=None,
        )
    if pkt.haslayer(ICMP):
        # ICMP has no ports. Using 0 as a sentinel is honest: it is not
        # a real port, and detectors that care about ports (port scan,
        # brute force) must check ``obs.dst_port != 0`` or, better,
        # check ``obs.proto in {PROTO_TCP, PROTO_UDP}`` before treating
        # the port as meaningful. The global spike detector does not
        # care about ports at all, so it is unaffected.
        return PacketObservation(
            timestamp=float(pkt.time),
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=0,
            proto=PROTO_ICMP,
            tcp_flags=None,
        )

    # IP packet with no transport layer we recognize (e.g. raw IP,
    # GRE, ESP). Drop it — detectors cannot use it.
    return None
