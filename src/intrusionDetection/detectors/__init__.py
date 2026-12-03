"""Detector protocol and factory.

A *detector* is a stateful object that consumes ``PacketObservation``
objects one at a time and occasionally emits an ``Alert``. The capture
driver is the only thing that iterates over observations; each detector
only ever sees one observation per ``observe()`` call and has no idea
whether other detectors exist, what order they run in, or where alerts
go afterward. That isolation is the whole point: a detector can be
unit-tested by calling ``observe()`` with synthetic observations and
reading the return value, with no scapy, no SQLite, no network.

Two decisions worth stating up front, because they are load-bearing and
the wrong choice propagates into every detector module:

**No clock injection.** Detectors compute all time windows against
``obs.timestamp`` — the packet's own timestamp — and nothing else. The
alternative (inject a ``now: Callable[[], float]`` and use it for
"current time") was rejected because it creates two time sources:
``obs.timestamp`` (stamped by scapy at capture) and ``now()`` (wall
clock at processing). In live capture they are seconds apart, which
would make window math subtly wrong; in offline pcap replay they are
*very* far apart (a pcap of yesterday's traffic replayed today), which
would make every cooldown think "the last alert was 20 hours ago" and
suppress nothing. Using ``obs.timestamp`` for everything fixes both
cases and makes tests trivially deterministic: construct observations
with whatever timestamps you want, no fake clock object needed.

**Detectors emit, they do not persist.** ``observe()`` returns an
``Alert`` value object (defined in ``intrusionDetection.store``) or
``None``. It does **not** receive a store and does not write anything.
The capture driver is responsible for writing the alert. This keeps
detectors pure w.r.t. I/O, which keeps their tests pure w.r.t. SQLite,
and it means the same detector can be used by a future streaming output
path (webhook, stdout) without modification.

How the four detectors relate to each other: they are *independent*.
``build_detectors`` returns all four, and the driver calls each one on
every observation. A port scan that also trips the per-source spike
detector produces two alerts from two detectors — the driver writes
both. There is deliberately no cross-detector deduplication: if two
detectors both think something is wrong, that is two facts, and merging
them loses the information that two independent heuristics agreed.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from ..config import DetectorConfig
from ..packet import PacketObservation
from ..store import Alert

__all__ = ["Detector", "build_detectors"]


@runtime_checkable
class Detector(Protocol):
    """The interface every detector implements.

    ``runtime_checkable`` is included so ``isinstance(obj, Detector)``
    works in tests and in ``build_detectors``'s sanity checks. The cost
    is a small per-call overhead on ``isinstance`` and the fact that
    runtime checking only verifies *attribute presence*, not signatures
    — a stub with the right attribute names but wrong types would pass
    the check. That is acceptable because the type checker (mypy /
    pyright) is doing the real signature verification, and the runtime
    check is only a coarse "did someone hand me the wrong object"
    guard.

    ``name`` is a class-level string, not a property, because it is used
    as a stable identifier in the alerts table and the dashboard. A
    property would let a misbehaving detector return different names on
    different calls; a plain attribute is set once at construction and
    never changes. Detectors set it in ``__init__`` (e.g.
    ``self.name = "port_scan"``) rather than as a class attribute,
    because mypy is strict about mutable class attributes and the
    per-instance form is clearer.

    ``observe`` may raise ``ValueError`` for programming errors (e.g. a
    TCP observation with ``tcp_flags=None``, which ``from_scapy`` should
    never produce). It returns ``None`` for "nothing to report" — the
    normal, common case. It must not raise for *detection outcomes*: a
    packet that doesn't contribute to an alert is ``None``, not an
    exception. The distinction matters because the driver calls
    ``observe`` on every packet and a detector that raised on benign
    traffic would kill the capture loop.

    ``reset`` clears all accumulated state (counters, cooldowns,
    last-alert timestamps). It exists so tests can reuse one detector
    instance across cases and so a future "restart detection without
    restarting the process" feature has a hook. Detectors do not call
    it themselves; the driver does not call it automatically. It is
    an explicit operation.
    """

    name: str

    def observe(self, obs: PacketObservation) -> Alert | None:
        """Consume one observation, return an alert or ``None``."""
        ...

    def reset(self) -> None:
        """Clear all accumulated state."""
        ...


def build_detectors(config: DetectorConfig) -> list[Detector]:
    """Construct the four detectors, in a fixed order.

    Order is **port_scan, brute_force, spike, global_spike** and it is
    documented because the driver processes detectors in list order and
    a test that asserts "these alerts fired in this order" depends on
    it. Changing the order is not a bug, but it is a behavior change
    that should be deliberate.

    Why a factory and not four direct constructions in the driver: the
    driver should not know how many detectors there are or what their
    constructor signatures look like. Adding a fifth detector should be
    a one-line change *here*, not a change in ``capture.py`` and the
    tests. The cost is one indirection; the benefit is that the driver
    stays generic.

    The imports are local to the function so that importing this module
    does not import the four detector modules. That matters for a future
    plugin-style detector loading and for keeping import cost low when
    only the protocol is needed (e.g. type checking). It also avoids a
    circular import: detector modules import ``Detector`` from this
    package, so this module cannot import them at top level.
    """
    # Local imports: see docstring. The noqa comments are for ruff's
    # PLC0415 (import outside top level); they are deliberate, not
    # accidental, so silencing is correct.
    from .brute_force import BruteForceDetector  # noqa: PLC0415
    from .global_spike import GlobalSpikeDetector  # noqa: PLC0415
    from .port_scan import PortScanDetector  # noqa: PLC0415
    from .spike import PerSourceSpikeDetector  # noqa: PLC0415

    return [
        PortScanDetector(config),
        BruteForceDetector(config),
        PerSourceSpikeDetector(config),
        GlobalSpikeDetector(config),
    ]
