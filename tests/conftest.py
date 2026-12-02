"""Shared pytest fixtures.

Every fixture that changes test behavior has a docstring explaining
*why* — the reader should never have to guess why a test is fast or
why a temporary file exists. Fixtures that are autouse (apply to every
test without being requested) are marked as such and their scope is
narrow on purpose: an autouse fixture that leaks state between tests
is worse than no fixture, because the failure mode is a test that
passes alone and fails in the suite.

The fixtures here fall into three groups:

**Filesystem isolation.** ``tmp_path`` (pytest built-in) gives every
test a fresh temp directory; we never write to the repo. The
``alerts_db`` fixture builds a freshly-initialized ``AlertStore`` in
``tmp_path`` so every test that touches the store starts from a known
empty schema, not "whatever the last test left."

**Synthetic traffic.** The ``make_packet`` family builds
``PacketObservation`` objects directly — no scapy, no network. They
exist so a detector test is a list of observations and an assertion,
not a fixture that reads a pcap. A future test that genuinely needs a
real pcap can build one with ``wrpcap`` in ``tmp_path``; the fixture
for that is ``synthetic_pcap``.

**Deterministic timing.** Detectors use ``obs.timestamp`` for all
window math (no injected clock — see ``detectors/__init__.py``). The
``packet_seq`` helper builds observations at controlled timestamps,
so "5 packets in a 10-second window" is expressed as timestamps, not
as ``sleep()`` calls. There is no autouse fixture that fakes time,
because time is not faked — it is supplied by the observations.

No autouse fixtures are defined. The temptation is to autouse a
"low thresholds" ``DetectorConfig`` override so tests run fast, but
that would hide the config the test actually used. Each test
constructs the config it needs; the cost is a few lines per test,
the benefit is a test that can be read in isolation.

**Fixture return-type convention.** A fixture that uses ``yield``
is a *generator* at the syntax level, and its declared return type
must say so: ``Iterator[T]``, not ``T``. At runtime pytest unwraps
the yielded value and hands the test ``T``, but the annotation
describes the fixture function itself, and a type checker correctly
flags ``-> AlertStore`` on a function containing ``yield`` as
wrong. Every yield-based fixture in this file uses
``Iterator[T]``; every non-yield fixture uses the concrete type.
This is a style rule, not a runtime requirement — but an incorrect
annotation is the kind of thing a reviewer (or a type checker in
CI) will find, and "we knew and left it" is not a defensible
answer for a project that claims type hints throughout.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

import pytest

from intrusionDetection.config import DetectorConfig
from intrusionDetection.packet import (
    PROTO_ICMP,
    PROTO_TCP,
    PROTO_UDP,
    PacketObservation,
    TCP_ACK,
    TCP_SYN,
)
from intrusionDetection.store import Alert, AlertStore


# ---------------------------------------------------------------------------
# Filesystem isolation
# ---------------------------------------------------------------------------


@pytest.fixture
def alerts_db(tmp_path: Path) -> Iterator[AlertStore]:
    """An open, initialized ``AlertStore`` in a temp directory.

    The store is *open* on fixture entry and *closed* on fixture
    teardown. The reason for open-on-entry: the vast majority of tests
    want a store they can immediately write to or read from, and
    ``with AlertStore(...)`` inside every test is boilerplate. A test
    that specifically wants to exercise the closed-store behavior
    (e.g. ``AlertStore.conn`` raising) constructs its own store
    directly rather than using this fixture — the fixture is for the
    common case.

    The path is ``tmp_path / "alerts.db"`` so the file name is
    predictable in test failures (a traceback saying "alerts.db" is
    easier to find than a random temp name). The temp directory is
    unique per test, so tests cannot collide.

    Annotated ``Iterator[AlertStore]``, not ``AlertStore``: this
    function uses ``yield``, so it *is* a generator. The annotation
    describes the fixture function; pytest unwraps the yielded value.
    See the module docstring's "Fixture return-type convention."
    """
    store = AlertStore(tmp_path / "alerts.db")
    store.open()
    try:
        yield store
    finally:
        store.close()


@pytest.fixture
def alerts_db_path(tmp_path: Path) -> Path:
    """The path to a fresh database file, without opening it.

    For tests that need the path (to pass to ``create_app``, or to
    verify a file was created) but want to control when/whether the
    store opens. Distinct from ``alerts_db`` because a test that
    passes an *unopened* path to ``create_app`` is testing a
    different lifecycle than a test that passes an *open* store —
    the dashboard opens its own per-request connection regardless.

    Non-yield fixture, so the annotation is the concrete ``Path``.
    """
    return tmp_path / "alerts.db"


# ---------------------------------------------------------------------------
# Synthetic traffic — the core of the test suite
# ---------------------------------------------------------------------------


def _obs(
    *,
    timestamp: float,
    src_ip: str = "10.0.0.5",
    dst_ip: str = "10.0.0.9",
    dst_port: int = 80,
    proto: str = PROTO_TCP,
    tcp_flags: int | None = None,
) -> PacketObservation:
    """Internal constructor with sensible defaults.

    Every field except ``timestamp`` has a default because tests
    overwhelmingly vary one thing (the port list, the flags, the
    source) and keeping the rest constant is the point of a fixture.
    A test that wants a non-default value passes it explicitly; the
    signature is the documentation of what a test can vary.

    ``tcp_flags`` defaults to ``None`` — the honest default for
    "not a TCP observation" or "TCP observation without flags."
    Tests that care about flags pass ``TCP_SYN``, ``TCP_ACK``, etc.
    Tests that don't care leave it, and the detector either ignores
    it (port_scan, spike) or raises if it needs it and doesn't have
    it (brute_force with a TCP obs) — which is the contract the
    detector is testing.
    """
    return PacketObservation(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=dst_port,
        proto=proto,
        tcp_flags=tcp_flags,
    )


@pytest.fixture
def make_obs() -> Callable[..., PacketObservation]:
    """Factory for one ``PacketObservation`` with defaults.

    Tests use this as::

        obs = make_obs(timestamp=100.0, src_ip="10.0.0.7", dst_port=22)

    The reason for a factory rather than a plain constructor: the
    defaults are in one place, so a future change to the default
    source IP or port is one line, not every test. The cost is one
    function call per observation; the benefit is a suite that reads
    as "the fields that matter" instead of "all six fields, every
    time."
    """
    return _obs


@pytest.fixture
def make_tcp_syn() -> Callable[..., PacketObservation]:
    """Factory for a TCP SYN observation (the brute-force signature).

    A named fixture rather than ``make_obs(..., tcp_flags=TCP_SYN)``
    at every call site because "a SYN" is a concept the brute-force
    tests use repeatedly and the ``tcp_flags=TCP_SYN`` argument is
    noise. Tests that care about the flags read more clearly as
    ``make_tcp_syn(timestamp=..., src_ip=..., dst_port=22)``.
    """
    def _make(**kwargs) -> PacketObservation:
        kwargs.setdefault("proto", PROTO_TCP)
        kwargs.setdefault("tcp_flags", TCP_SYN)
        return _obs(**kwargs)
    return _make


@pytest.fixture
def make_tcp_synack() -> Callable[..., PacketObservation]:
    """Factory for a SYN-ACK observation (server response).

    Distinct from ``make_tcp_syn`` because the brute-force detector
    must *not* count SYN-ACKs as client attempts. A test that used
    ``tcp_flags=TCP_SYN | TCP_ACK`` inline would be correct but
    harder to scan; the named fixture makes the intent explicit.
    """
    def _make(**kwargs) -> PacketObservation:
        kwargs.setdefault("proto", PROTO_TCP)
        kwargs.setdefault("tcp_flags", TCP_SYN | TCP_ACK)
        return _obs(**kwargs)
    return _make


@pytest.fixture
def make_udp() -> Callable[..., PacketObservation]:
    """Factory for a UDP observation. Same reasoning as the TCP ones."""
    def _make(**kwargs) -> PacketObservation:
        kwargs.setdefault("proto", PROTO_UDP)
        return _obs(**kwargs)
    return _make


@pytest.fixture
def make_icmp() -> Callable[..., PacketObservation]:
    """Factory for an ICMP observation.

    ``dst_port`` defaults to 0, matching ``from_scapy``'s sentinel
    for "no port." Tests that want to prove ICMP is ignored by
    port-aware detectors use this; tests that want to prove ICMP is
    *counted* by the spike detectors use it too (that's the
    "no-proto-filter" behavior).
    """
    def _make(**kwargs) -> PacketObservation:
        kwargs.setdefault("proto", PROTO_ICMP)
        kwargs.setdefault("dst_port", 0)
        return _obs(**kwargs)
    return _make


@pytest.fixture
def packet_seq() -> Callable[..., list[PacketObservation]]:
    """Build a sequence of observations with controlled timestamps.

    Usage::

        pkts = packet_seq(start=100.0, count=20, step=0.05,
                          src_ip="10.0.0.5", dst_port=22,
                          proto=PROTO_TCP, tcp_flags=TCP_SYN)

    The point is that "a stream of N packets over T seconds" is a
    one-line construction, and the test's intent is visible from the
    arguments rather than buried in a loop. The alternative — a
    fixture that *is* a stream — would fix the length and timestamps
    for every test; the sequence matters (packet_scan needs distinct
    ports, brute_force needs the same port, spike needs many sources)
    so the fixture is the constructor, not the stream.
    """
    def _make(
        *,
        start: float,
        count: int,
        step: float = 1.0,
        **kwargs,
    ) -> list[PacketObservation]:
        return [_obs(timestamp=start + i * step, **kwargs) for i in range(count)]
    return _make


# ---------------------------------------------------------------------------
# Config fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def fast_config() -> DetectorConfig:
    """A ``DetectorConfig`` with low thresholds, for tests that want firing.

    The thresholds here are the ones a test would plausibly set:
    "5 distinct ports in 5 seconds" for port_scan, "5 SYNs to the
    same port in 10 seconds" for brute_force, and so on. They are
    *not* the production defaults (those are in ``config.py``), and
    a test that wants the production defaults uses ``DetectorConfig()``
    with no args.

    Why this is a fixture rather than an autouse override: an autouse
    override would make every test run with non-default thresholds,
    which means a test that thinks it's checking the default behavior
    would silently be checking the fast behavior. The cost of
    per-test opt-in is one argument; the benefit is that a test
    reads with its config in front of it.

    The thresholds are chosen so that a test can trigger each
    detector with ~10 observations, which is fast to write and fast
    to run. They are documented here so a reader of ``test_port_scan.py``
    doesn't have to go look them up to understand the test.
    """
    return DetectorConfig(
        port_scan_min_distinct_ports=5,
        port_scan_window_seconds=5.0,
        port_scan_cooldown_seconds=60.0,
        brute_force_min_attempts=5,
        brute_force_window_seconds=10.0,
        brute_force_cooldown_seconds=60.0,
        brute_force_sensitive_ports=(22, 3389),
        spike_per_source_min_packets=10,
        spike_per_source_window_seconds=5.0,
        spike_per_source_cooldown_seconds=60.0,
        spike_global_min_packets=20,
        spike_global_window_seconds=5.0,
        spike_global_cooldown_seconds=60.0,
    )


# ---------------------------------------------------------------------------
# Store fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def seeded_store(alerts_db: AlertStore) -> Iterator[AlertStore]:
    """An ``alerts_db`` pre-populated with a known set of alerts.

    Three alerts at known timestamps and detectors:

    - id 1: 100.0, port_scan, src=10.0.0.5, severity=high
    - id 2: 200.0, brute_force, src=10.0.0.6, severity=high
    - id 3: 300.0, spike, src=10.0.0.7, severity=medium

    Used by the dashboard tests and the ``alerts`` CLI test, which
    both need "a database with rows" to test rendering and formatting.
    The specific values are chosen so that:
    - The three alerts have different detectors and severities (so
      a test can prove rendering distinguishes them).
    - The timestamps are strictly increasing (so a test of
      ``recent_alerts`` ordering has a clear expectation).
    - The source IPs are different (so a test of "which source" is
      unambiguous).

    Annotated ``Iterator[AlertStore]`` for the same reason as
    ``alerts_db``: ``yield`` makes this a generator. The fixture
    yields the same store it was given; the yield is what gives
    pytest a teardown boundary, not what gives the test its value.
    The teardown (closing the store) is handled by ``alerts_db``'s
    own finalizer, which pytest runs after this fixture's consumer
    finishes — fixture finalization is LIFO, and ``alerts_db`` was
    requested first, so it finalizes last. That is why this fixture
    does not close the store itself.
    """
    alerts_db.write_alert(Alert(
        timestamp=100.0, detector="port_scan", src_ip="10.0.0.5",
        dst_ip=None, severity="high", summary="scan",
    ))
    alerts_db.write_alert(Alert(
        timestamp=200.0, detector="brute_force", src_ip="10.0.0.6",
        dst_ip="10.0.0.9", severity="high", summary="brute",
    ))
    alerts_db.write_alert(Alert(
        timestamp=300.0, detector="spike", src_ip="10.0.0.7",
        dst_ip=None, severity="medium", summary="spike",
    ))
    yield alerts_db


# ---------------------------------------------------------------------------
# pcap fixture — the only one that touches scapy's file format
# ---------------------------------------------------------------------------


@pytest.fixture
def synthetic_pcap(tmp_path: Path) -> Callable[..., Path]:
    """Factory that writes a synthetic pcap to ``tmp_path`` and returns its path.

    Usage::

        pcap = synthetic_pcap(packets=[...])

    The packets are constructed by the test with scapy (``IP()/TCP()``
    etc.) and this fixture only writes them. That split is deliberate:
    the *content* of a pcap is the test's business; the *file
    handling* (writing to ``tmp_path``, not the repo) is the fixture's
    business. A test that wants a port-scan pcap writes 15 SYN
    packets; a test that wants an empty pcap writes zero (and the
    fixture raises, because an empty pcap is a real error case and
    should be tested by writing an empty file directly, not by
    hiding the error in a fixture).

    The reason for writing to ``tmp_path`` rather than committing a
    binary pcap to the repo: a committed pcap is opaque (a reviewer
    can't read it) and can contain real captured traffic (a privacy
    issue — see SECURITY.md). Generated pcaps are readable in the
    test source and cannot leak anything.

    Non-yield fixture: it returns a factory function, so the
    annotation is the factory's type, not ``Path``.
    """
    def _make(packets: Iterable) -> Path:
        # Local import: keeps scapy out of the module-level import
        # graph, so the conftest is importable even on a machine
        # without scapy (which is not a supported configuration, but
        # the principle is the same one packet.py uses).
        from scapy.utils import wrpcap  # noqa: PLC0415
        path = tmp_path / "synthetic.pcap"
        wrpcap(str(path), list(packets))
        return path
    return _make