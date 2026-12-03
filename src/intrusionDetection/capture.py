"""Capture driver — the only place that touches a live interface or pcap.

Everything below this module is pure: detectors take
``PacketObservation`` objects and emit ``Alert`` values, the store
writes alerts to SQLite, and neither imports scapy. This module is the
single boundary where scapy's blocking ``sniff()`` is called and where
the driver loop lives. Keeping that boundary narrow means:

- Detector tests never touch a network (the test suite runs on CI
  runners with no Npcap and no root — which is why the boundary exists).
- The scapy import cost is paid once, here, not on every detector
  import.
- The exact call to ``sniff()`` (arguments, callbacks, error handling)
  is in one place, so a future change to capture behavior — say,
  switching from ``prn`` to ``AsyncSniffer`` — is one file's problem.

Two entry points, not one:

- ``run_capture`` for a live interface (requires elevation on Windows
  with Npcap; requires CAP_NET_RAW on Linux). Its error modes are
  PermissionError (elevation), OSError (interface not found), and
  KeyboardInterrupt (user stop).
- ``run_pcap`` for an offline file. Its error modes are
  FileNotFoundError (bad path), ValueError (empty or no-IP pcap), and
  KeyboardInterrupt (user stop, which for pcap means "I've seen
  enough").

Merging them would force every caller to catch both PermissionError
and FileNotFoundError, and the two have nothing in common. Splitting
them is the honest shape: a live capture and a file replay are
different operations that happen to share a driver loop.

Stop semantics:

- ``stop_after_packets`` is a hard cap on packets *seen by scapy*, not
  packets passed to detectors. It bounds the run for a live capture
  and for a pcap. Testing and demo runs use it; an unbounded run uses
  ``None``.
- ``stop_after_seconds`` is wall-clock time, measured with
  ``time.monotonic()``. It is meaningful only for live capture. It is
  **ignored** by ``run_pcap``: a pcap replay is bounded by the file,
  and "run for 5 seconds" against a file is a meaning-free request
  (the replay finishes or the user Ctrl-Cs). This asymmetry is a
  deliberate choice — see the function docstrings for the reasoning.

Stop *reason* is recorded inside the callback, not inferred from the
exception path. The reason: scapy's ``sniff()`` swallows exceptions
raised from ``prn`` in some modes (verified: in ``offline=`` mode,
scapy's ``PcapReader`` catches the exception, closes the socket, and
returns as if the file ended). If we only set ``stop_reason`` in the
``except _StopCapture`` block, the offline path would report
``end_of_pcap`` even when the real reason was the packet cap. The
``_StopSignal`` dataclass is mutated by the callback *before* it
raises; after ``sniff()`` returns (normally or via exception), the
driver reads the signal's reason and uses it. This way both paths
produce the correct reason, and the "reason" field cannot lie about
why the loop ended.

Interrupts: Ctrl-C (``KeyboardInterrupt``) is a **normal stop**. The
alerts written so far are already committed to the store (each alert
write is its own transaction), so a Ctrl-C mid-capture leaves a
consistent database. ``run_capture`` catches the KeyboardInterrupt,
sets ``stop_reason="interrupted"``, and returns normally. The CLI then
prints stats and exits 0. A Ctrl-C during a store write is handled by
the store's transaction rollback; the partial write is discarded, which
is the right behavior for "user stopped mid-alert."

Known limitations (also in README):

- **Live capture on Windows needs elevation.** Npcap's capture API
  refuses non-elevated processes. The ``CaptureError`` raised in this
  case names the requirement. There is no non-elevated workaround
  (no User-Mode Driver we can install that has broader permissions
  than the user's own process).
- **No sampling.** Every packet goes through ``from_scapy`` and every
  detector. On a busy link the driver will fall behind (scapy's
  ``prn`` callback runs in the capture thread, and Python is slow
  enough that at high pps the socket buffer overflows and packets are
  dropped by the kernel, invisibly to us). For a project on
  a home link this is fine; for production use, the right answer is a
  C-based capture library (libpcap directly, or a compiled tool) and
  Python for detection only. Documented so nobody trusts this on a
  saturated 10 Gbps link.
- **The ``packets_by_proto`` count classifies what scapy delivered.**
  ``from_scapy`` returns ``None`` for non-IP and unparseable packets.
  The driver distinguishes ``non_ip`` (no IP layer) from ``other_ip``
  (IP layer but no recognized transport) by checking the scapy packet
  directly. This is a small duplication of ``from_scapy``'s logic,
  justified because the counts are diagnostic and belong where the
  packet is still in hand.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from .config import DetectorConfig
from .detectors import Detector, build_detectors
from .packet import PROTO_TCP, TCP_ACK, TCP_SYN, from_scapy
from .store import AlertStore, EventRow


class CaptureError(RuntimeError):
    """Capture failed in a way the user can act on.

    A distinct exception class so the CLI can catch ``CaptureError``
    specifically and render it as ``[error] ...`` with exit 2, without
    also swallowing unrelated ``RuntimeError``s (e.g. a store lifecycle
    bug, which should traceback). The alternative — reusing ``OSError``
    or ``RuntimeError`` directly — would force the CLI to inspect the
    exception's message to decide whether to render it or traceback,
    which is exactly the string-matching we do not want.
    """


@dataclass
class CaptureStats:
    """What a capture run saw and did, for the CLI to print and tests to assert.

    All counters are monotonic and additive; a ``CaptureStats`` is
    complete when ``run_capture``/``run_pcap`` returns. A future
    streaming variant (stats updated while the capture runs) would
    need to make this dataclass concurrent, which is why the return
    type is "give me the final stats" — it keeps the door closed on
    a concurrency bug we don't need.
    """

    packets_seen: int = 0
    """Packets delivered by scapy's ``prn`` callback."""

    packets_observed: int = 0
    """Packets that ``from_scapy`` turned into a ``PacketObservation``."""

    packets_skipped: int = 0
    """Packets ``from_scapy`` returned ``None`` for."""

    alerts_written: int = 0
    """Alerts that the driver wrote to the store."""

    events_written: int = 0
    """Observation rows written to the ``events`` table. Zero unless the
    run was started with event recording on (``--record-events``). This
    is the forensic-context count: how many observations were persisted
    so an analyst can later ask what traffic produced a given alert."""

    packets_by_proto: dict[str, int] = field(default_factory=dict)
    """Counts keyed by ``"tcp"``, ``"udp"``, ``"icmp"``, ``"other_ip"``,
    ``"non_ip"``. Always contains all five keys once a run completes —
    the driver initializes them to 0 so the CLI does not have to
    ``.get(key, 0)`` and a test asserting ``stats.packets_by_proto[
    "tcp"] == 0`` reads correctly. Keys are stable strings, not
    protocol constants, because this dict is for *display*; a future
    JSON dump of stats should not depend on a detector module's
    constants."""

    stop_reason: str = "unknown"
    """One of: ``"packet_limit"``, ``"duration"``, ``"interrupted"``,
    ``"end_of_pcap"``, ``"interface_error"``. Stable strings so tests
    can assert on them. ``"end_of_pcap"`` is only produced by
    ``run_pcap``; the others are shared. ``"interface_error"`` is
    produced when scapy raises during capture and we have already
    seen at least one packet — a "stopped but did work" case that is
    distinct from a hard startup error (which raises
    ``CaptureError`` before returning stats)."""


@dataclass
class _StopSignal:
    """Carries the stop reason from the callback out to the driver.

    Two fields, both mutable, for two reasons:

    - ``fired`` tells the driver whether the callback raised
      ``_StopCapture`` (or, more precisely, whether the stop condition
      was reached). The driver checks this *after* ``sniff()`` returns
      to decide whether the run ended on its own or was stopped.
    - ``reason`` is the reason string, set *before* the raise. See the
      module docstring for why this has to be recorded in the callback:
      scapy may swallow the exception, so the exception path alone is
      unreliable.
    """

    fired: bool = False
    reason: str = ""


class _StopCapture(Exception):  # noqa: N818 - control-flow signal, not an error condition
    """Internal signal to stop ``sniff()`` cleanly.

    Raised from the ``prn`` callback when a stop condition is met.
    Whether it propagates to our ``except`` block or is swallowed by
    scapy's reader depends on scapy's mode (live vs. offline) and is
    not under our control — see the module docstring. The
    ``_StopSignal`` is what makes the outcome deterministic regardless
    of which path scapy takes.
    """


_PROTO_KEYS: Final = ("tcp", "udp", "icmp", "other_ip", "non_ip")


def _new_stats() -> CaptureStats:
    """Construct a ``CaptureStats`` with all proto keys zeroed.

    A helper rather than ``CaptureStats(packets_by_proto={k: 0 for k in
    _PROTO_KEYS})`` at both call sites, because forgetting one call
    site is exactly the kind of omission a test would not catch until
    the CLI's JSON dump had a missing key.
    """
    return CaptureStats(packets_by_proto=dict.fromkeys(_PROTO_KEYS, 0))


def _classify_packet(pkt: Any) -> str:
    """Classify one scapy packet for the ``packets_by_proto`` counter.

    Returns one of ``"tcp"``, ``"udp"``, ``"icmp"``, ``"other_ip"``,
    ``"non_ip"``.

    Why this duplicates a bit of ``from_scapy``'s logic: ``from_scapy``
    returns ``None`` for *both* "no IP layer" and "IP layer, no
    recognized transport," and the driver wants to distinguish them
    for the diagnostic counts. Duplicating the haslayer checks here is
    cheaper than changing ``from_scapy``'s contract to return a reason,
    which would complicate every caller. The duplication is bounded
    (three haslayer calls, no field extraction) and the maintenance
    risk is: if a new protocol is added to ``from_scapy``, add it here
    too. Flagged in the module docstring.
    """
    # Local import: same rationale as packet.py — keep scapy out of the
    # import graph for callers that only need the driver's other bits.
    from scapy.layers.inet import ICMP, IP, TCP, UDP  # noqa: PLC0415

    if not pkt.haslayer(IP):
        return "non_ip"
    if pkt.haslayer(TCP):
        return "tcp"
    if pkt.haslayer(UDP):
        return "udp"
    if pkt.haslayer(ICMP):
        return "icmp"
    return "other_ip"


_EVENT_FLUSH_BATCH: Final = 500


def _event_kind(obs: Any) -> str:
    """Classify a ``PacketObservation`` into a short forensic ``event_kind``.

    The ``event_kind`` column is what lets an analyst scan the events
    table and see the *shape* of the traffic without re-deriving it
    from flags: ``"syn"`` (a connection attempt — the brute-force and
    scan signature), ``"synack"`` (a server accepting), ``"tcp"`` (any
    other TCP packet, e.g. data/ACK), ``"udp"``, or ``"icmp"``.

    Keeping this a small, closed vocabulary (rather than, say, the raw
    flags byte) is the same discipline as the rest of the store: the
    events table is for *review*, and a human reviewing it wants a word,
    not a bitmask. The raw flags are deliberately not stored — see the
    store module docstring on keeping the schema minimal.
    """
    if obs.proto == PROTO_TCP and obs.tcp_flags is not None:
        is_syn = bool(obs.tcp_flags & TCP_SYN)
        is_ack = bool(obs.tcp_flags & TCP_ACK)
        if is_syn and not is_ack:
            return "syn"
        if is_syn and is_ack:
            return "synack"
        return "tcp"
    return obs.proto


class _EventRecorder:
    """Buffers ``EventRow`` objects and flushes them to the store in batches.

    Why buffer rather than write per observation: the store module's
    docstring names per-packet SQLite writes as the cost that keeps the
    events table off by default. Batching amortizes that — one
    transaction per ``_EVENT_FLUSH_BATCH`` observations instead of one
    per observation — so event recording is affordable enough to be a
    flag the operator can turn on, not a rewrite.

    The buffer is flushed when it reaches the batch size and once more
    at the end of the run (``flush()`` in the driver's ``finally``), so
    a run that stops mid-batch (packet limit, Ctrl-C) still persists
    every observation it recorded. Each flush is its own transaction
    (``AlertStore.write_events``), so a crash loses at most the current
    partial batch, never a committed one.
    """

    def __init__(self, store: AlertStore, stats: CaptureStats) -> None:
        self._store = store
        self._stats = stats
        self._buffer: list[EventRow] = []

    def record(self, obs: Any) -> None:
        self._buffer.append(
            EventRow(
                timestamp=obs.timestamp,
                src_ip=obs.src_ip,
                dst_ip=obs.dst_ip,
                dst_port=obs.dst_port,
                proto=obs.proto,
                event_kind=_event_kind(obs),
            )
        )
        if len(self._buffer) >= _EVENT_FLUSH_BATCH:
            self.flush()

    def flush(self) -> None:
        if not self._buffer:
            return
        self._store.write_events(self._buffer)
        self._stats.events_written += len(self._buffer)
        self._buffer = []


def _drive_one(
    pkt: Any,
    detectors: list[Detector],
    store: AlertStore,
    stats: CaptureStats,
    recorder: _EventRecorder | None = None,
) -> None:
    """Process one scapy packet through the full pipeline.

    This is the ``prn`` callback passed to ``sniff()``. It is a named
    function rather than a lambda so that a future change to add
    per-packet logging has an obvious home, and so a test can call it
    directly with a synthetic scapy packet and a fake store without
    starting a real capture. The latter is the more important reason —
    a driver-loop test that needs a live interface is a test that
    cannot run in CI.

    The callback does **not** catch exceptions from detectors or the
    store. A detector that raises is a programming error (see the
    protocol's contract) and swallowing it here would hide bugs;
    a store write that raises is a genuine failure (disk full,
    database locked beyond busy_timeout) that the user must see.
    The exceptions propagate out of ``sniff()`` and are caught at the
    ``run_capture``/``run_pcap`` level, where they can be converted
    to a ``CaptureError`` (for the ones that are capture-related) or
    left to traceback (for the ones that are not).
    """
    stats.packets_seen += 1
    stats.packets_by_proto[_classify_packet(pkt)] += 1

    obs = from_scapy(pkt)
    if obs is None:
        stats.packets_skipped += 1
        return
    stats.packets_observed += 1

    # Record the observation for forensic context, if enabled. This
    # happens for *every* observation, not just ones that trip a
    # detector, because the analyst's question — "what traffic
    # surrounded this alert?" — needs the benign packets too.
    if recorder is not None:
        recorder.record(obs)

    for detector in detectors:
        alert = detector.observe(obs)
        if alert is not None:
            store.write_alert(alert)
            stats.alerts_written += 1


def _make_prn(
    detectors: list[Detector],
    store: AlertStore,
    stats: CaptureStats,
    stop_now: Callable[[], bool],
    stop_reason: Callable[[], str],
    signal: _StopSignal,
    recorder: _EventRecorder | None = None,
) -> Callable[[Any], None]:
    """Build the ``prn`` callback.

    The callback checks ``stop_now()`` *before* processing each packet.
    If true, it records the stop reason into ``signal`` and raises
    ``_StopCapture``. Recording the reason in ``signal`` — rather than
    relying on the exception to reach our ``except`` block — is what
    confirms the fix: scapy may swallow the
    exception, but it cannot swallow the mutation of ``signal``.

    scapy's built-in ``stop_filter`` was considered and rejected: it
    runs *after* ``prn`` and its return value means "stop if True,"
    which produces an off-by-one (`stop_filter` runs on the packet
    that already passed through `prn`). The pre-check here is exact.
    """
    def prn(pkt: Any) -> None:
        if stop_now():
            signal.fired = True
            signal.reason = stop_reason()
            raise _StopCapture()
        _drive_one(pkt, detectors, store, stats, recorder)

    return prn


def run_capture(
    iface: str | None,
    config: DetectorConfig,
    store: AlertStore,
    bpf_filter: str | None = None,
    stop_after_packets: int | None = None,
    stop_after_seconds: float | None = None,
    record_events: bool = False,
) -> CaptureStats:
    """Capture live traffic on ``iface`` and drive detectors.

    Parameters
    ----------
    iface:
        Interface name (e.g. ``"Ethernet"`` on Windows,
        ``"eth0"`` on Linux) or ``None`` for scapy's default. The
        CLI passes the user's ``--iface`` argument; ``None`` is a
        valid choice only when scapy can pick a default, which on
        Windows it usually can. The function does not validate the
        interface name — scapy raises ``OSError`` for a bad one,
        which we convert to ``CaptureError``.
    config:
        Detector thresholds. The caller constructs this; the driver
        does not read CLI args or defaults.
    store:
        An open ``AlertStore``. The caller owns the lifecycle —
        ``run_capture`` does not open or close the store, because a
        caller may want to write a "started capture" alert before
        calling ``run_capture`` and a "stopped" alert after, which
        would race with the driver closing the connection.
    bpf_filter:
        A libpcap filter expression (e.g. ``"tcp port 22"``) applied
        by scapy before the packet reaches the callback. ``None``
        means "capture everything" and let detectors filter. The
        tradeoff: an unfiltered capture sees more traffic and is more
        likely to drop packets at high rates. A filtered capture is
        faster but a filter that is wrong silently hides traffic
        the detectors might have cared about. ``None`` is the
        conservative default (see more, detect more).
    stop_after_packets:
        Stop after this many packets delivered to the callback.
        ``None`` means "run until interrupted." Used for demo runs
        and tests.
    stop_after_seconds:
        Stop after this many wall-clock seconds. ``None`` means "no
        time limit." Measured with ``time.monotonic()`` from the
        moment ``sniff()`` is called, not from the moment this
        function begins (there is some setup time before
        ``sniff()``, but the user's mental model is "the run
        duration is the capture duration," not "the run duration
        includes the time it took to build the callback").

    Returns
    -------
    ``CaptureStats`` with counters and ``stop_reason`` set to
    ``"packet_limit"``, ``"duration"``, ``"interrupted"``, or
    ``"interface_error"``.

    Raises
    ------
    CaptureError
        When the interface cannot be opened (Windows: usually
        missing elevation; Linux: missing CAP_NET_RAW), when the
        interface name is unknown, or when scapy raises during
        setup. The message names the likely fix.
    """
    # Local import: see module docstring.
    from scapy.all import sniff  # noqa: PLC0415

    detectors = build_detectors(config)
    stats = _new_stats()
    signal = _StopSignal()
    deadline = None if stop_after_seconds is None else time.monotonic() + stop_after_seconds

    def stop_now() -> bool:
        if stop_after_packets is not None and stats.packets_seen >= stop_after_packets:
            return True
        return deadline is not None and time.monotonic() >= deadline

    def stop_reason() -> str:
        # Priority: packet cap first (the user-set hard limit), then
        # duration. If both are true on the same packet, the packet
        # cap is the more informative reason.
        if stop_after_packets is not None and stats.packets_seen >= stop_after_packets:
            return "packet_limit"
        return "duration"

    recorder = _EventRecorder(store, stats) if record_events else None
    prn = _make_prn(detectors, store, stats, stop_now, stop_reason, signal, recorder)

    try:
        # ``sniff`` is blocking. The ``prn`` callback raises
        # ``_StopCapture`` to break out cleanly; the exception may
        # propagate to the except below, or may be swallowed by
        # scapy — either way, ``signal`` has the truth.
        sniff(iface=iface, filter=bpf_filter, prn=prn, store=False)
        # sniff() returned on its own. If the signal fired, the reason
        # came from the callback; otherwise the interface closed.
        stats.stop_reason = signal.reason if signal.fired else "interface_error"
        return stats
    except _StopCapture:
        # Only reached if scapy let the exception through (the offline
        # path usually does not, live usually does). Use the signal's
        # reason, which was set before the raise.
        stats.stop_reason = signal.reason or "interface_error"
        return stats
    except KeyboardInterrupt:
        stats.stop_reason = "interrupted"
        return stats
    except PermissionError as e:
        raise CaptureError(
            f"Permission denied opening interface {iface!r}. "
            f"On Windows: run this command from an Administrator "
            f"PowerShell (Npcap requires elevation for capture). "
            f"On Linux: grant CAP_NET_RAW (e.g. sudo, or "
            f"`setcap cap_net_raw+ep $(readlink -f .venv/bin/python)`). "
            f"Underlying error: {e}"
        ) from e
    except OSError as e:
        raise CaptureError(
            f"Could not open interface {iface!r}: {e}. "
            f"If the interface name looks wrong, check the available "
            f"names with `python -c \"from scapy.all import get_if_list; "
            f"print(get_if_list())\"`."
        ) from e
    finally:
        # Persist any buffered events regardless of how the run ended
        # (clean stop, packet limit, Ctrl-C). Each flush is its own
        # transaction, so this cannot corrupt a committed batch. On the
        # CaptureError paths the function has already raised, so this
        # finally runs before the exception propagates — the few
        # observations seen before a late interface error are still
        # saved, which is the forensically useful behavior.
        if recorder is not None:
            recorder.flush()


def run_pcap(
    path: str | Path,
    config: DetectorConfig,
    store: AlertStore,
    bpf_filter: str | None = None,
    stop_after_packets: int | None = None,
    record_events: bool = False,
) -> CaptureStats:
    """Replay a pcap file through the detectors.

    Parameters
    ----------
    path:
        Path to a pcap or pcapng file. Must exist, must be non-empty,
        must contain at least one IP packet — see "Raises" for the
        empty-input guards, which are carried forward from Project
        #2's lessons.
    config, store:
        Same as ``run_capture``.
    bpf_filter:
        Same as ``run_capture``; applied by scapy's ``offline=``
        mode. ``None`` means no filter.
    stop_after_packets:
        Stop after this many packets. ``None`` means "read the whole
        file." ``stop_after_seconds`` is **not** accepted — a pcap
        replay is bounded by the file, and "run for N seconds" is
        not a meaningful request against a file. A caller that wants
        a time-bounded sample should use ``stop_after_packets``
        instead, or press Ctrl-C.

    Returns
    -------
    ``CaptureStats`` with ``stop_reason`` set to ``"end_of_pcap"``,
    ``"packet_limit"``, or ``"interrupted"``.

    Raises
    ------
    FileNotFoundError
        ``path`` does not exist. Re-raised with a clearer message.
    ValueError
        ``path`` exists but is empty, or contains no IP packets. The
        message names the path and what was found.
    CaptureError
        The file exists but scapy cannot parse it (corrupt pcap,
        unsupported format).
    """
    from scapy.all import sniff  # noqa: PLC0415

    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"pcap file not found: {p}")
    if p.stat().st_size == 0:
        # The empty-input guard from Project #2: an empty file must
        # be a loud error, not a silent no-op that looks like "I ran
        # the tool and it found nothing."
        raise ValueError(
            f"pcap file is empty: {p} (size 0 bytes). "
            f"Did the capture that produced it fail?"
        )

    detectors = build_detectors(config)
    stats = _new_stats()
    signal = _StopSignal()
    # Count IP packets separately from total packets so the
    # "no IP packets" guard can be checked after the replay.
    ip_packets_seen = 0

    def stop_now() -> bool:
        return stop_after_packets is not None and stats.packets_seen >= stop_after_packets

    def stop_reason() -> str:
        return "packet_limit"

    def prn(pkt: Any) -> None:
        nonlocal ip_packets_seen
        if stop_now():
            signal.fired = True
            signal.reason = stop_reason()
            raise _StopCapture()
        # Classify before driving, so the ip_packets_seen counter
        # reflects what was in the file even if from_scapy drops it.
        kind = _classify_packet(pkt)
        if kind != "non_ip":
            ip_packets_seen += 1
        _drive_one(pkt, detectors, store, stats, recorder)

    recorder = _EventRecorder(store, stats) if record_events else None
    try:
        sniff(offline=str(p), filter=bpf_filter, prn=prn, store=False)
        stats.stop_reason = signal.reason if signal.fired else "end_of_pcap"
    except _StopCapture:
        stats.stop_reason = signal.reason or "end_of_pcap"
    except KeyboardInterrupt:
        stats.stop_reason = "interrupted"
    except (OSError, ValueError) as e:
        # scapy raises ValueError for some malformed pcaps and OSError
        # for others; both are "the file is not a valid pcap" from the
        # user's perspective. Convert to CaptureError so the CLI's
        # "bad file" message covers it.
        raise CaptureError(f"Could not read pcap {p}: {e}") from e
    finally:
        # Flush buffered events whether the replay finished, hit the
        # packet limit, or was interrupted. See run_capture's finally.
        if recorder is not None:
            recorder.flush()

    if stats.packets_seen > 0 and ip_packets_seen == 0:
        # The user pointed us at a real file, we read it, and there
        # were no IP packets. That is almost certainly not what they
        # intended (they probably want a capture of network traffic,
        # not a stream of ARP). Fail loudly.
        raise ValueError(
            f"pcap file {p} contains no IP packets "
            f"(read {stats.packets_seen} total). "
            f"The file may be a link-layer-only capture or "
            f"corrupt. Detectors operate on IP traffic; "
            f"this file produced no observations."
        )

    return stats
