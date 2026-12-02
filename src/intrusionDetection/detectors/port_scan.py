"""Port scan detector.

A *port scan* is one source hitting many distinct destination ports in a
short window. The canonical example is ``nmap -p- 10.0.0.5``: 65,535
SYNs from one host to one target in a minute or two. The detector here
does not try to be clever about scan *types* (SYN scan, FIN scan, Xmas
scan, UDP scan); it counts distinct destination ports per source in a
sliding window and fires when the count crosses a threshold. That is
deliberately a blunt instrument: the sophistication in a real port-scan
detector is in reducing false positives against legitimate traffic
(e.g. a load balancer hitting many backend ports, a monitoring system
probing a service mesh), and getting that right needs a baseline of
"normal" for the network being monitored, which this tool does not
have. A blunt detector that says "this host hit 15 ports in 10 seconds,
look at it" is honest; a clever detector that claims to distinguish
scans from legitimate fan-out would be lying without the baseline.

Why this detector keys on distinct *ports* rather than distinct
*destination IPs*: a port scan's signature is one target, many ports.
A "host scan" (one source hitting many destination IPs on one port, e.g.
to find which hosts are alive) is a different pattern, and it is
detected — partially — by the per-source spike detector. Conflating
the two would produce a detector that fires on "this source is busy"
and calls it a scan, which is a lower-signal alert. If you want host
scanning detected as its own thing, that is a fifth detector, not a
tweak to this one.

Known limitations (also in README):

- **Slow scans are missed.** A scan at one port per minute never
  reaches 15 distinct ports in a 10-second window. A patient attacker
  evades this detector. Detecting slow scans needs a longer window and
  lower threshold, which trades against false positives on ordinary
  traffic; the tradeoff is not resolved here, it is named.
- **Completed connections are counted the same as attempts.** The
  detector does not inspect TCP flags, so a host that legitimately
  opens 15 outbound connections to different ports (a browser, a
  package manager) will look like a scan. A more precise detector
  would count only SYNs with no ACK (connection attempts, not
  established sessions) — same trick the brute-force detector uses.
  Not done here because the per-source-port-set state is already
  doing more work than the flag filter would save, and because
  excluding ACK packets would miss a scan that completes handshakes
  to fingerprint services. This is a tradeoff, not an oversight.
- **Alert suppression during cooldown.** After firing, the detector
  suppresses further port-scan alerts from the same source for
  ``port_scan_cooldown_seconds``. A second, distinct scan from the
  same source inside the cooldown is missed. The alternative —
  re-alerting on every packet past the threshold — produces an
  alert storm that buries every other alert, which is worse. A
  fingerprint-based detector (one alert per *scan*, not per *source*)
  would fix this and is the right eventual design; it is out of scope.
"""

from __future__ import annotations

from typing import Final

from ..config import DetectorConfig
from ..packet import PacketObservation
from ..store import Alert

# Detector name. A module-level constant rather than a string literal
# in two places, so a test or the dashboard can import it and not risk
# a typo mismatch with the name the alerts table stores. This is a
# small convenience, not a load-bearing constant — the value is stable
# and unlikely to change.
_NAME: Final = "port_scan"


class PortScanDetector:
    """Per-source distinct-destination-port counter, with cooldown.

    State is two dicts keyed by source IP:

    - ``_port_windows[src]``: a list of ``(timestamp, dst_port)`` for
      recent observations from ``src``. Entries older than the window
      are dropped on every ``observe`` call for that source. The list
      is bounded by the packet rate in the window, which the spike
      detector bounds separately; in pathological cases (a source
      sending 10^6 pps) the list grows to 10^6 * window entries, which
      is the memory cost of a passive monitor. Named here because it is
      a real resource bound and it is not caught by any other detector.
    - ``_last_alert[src]``: the timestamp of the last alert for
      ``src``, used to enforce cooldown.

    Why a list of tuples and not a ``collections.deque``: deque is the
    right structure for "append on right, pop on left," which is exactly
    what we do — but the eviction is not a fixed number of items, it is
    "everything older than the window," which we compute by timestamp.
    A list with a front-scan is O(n) per eviction but the constant is
    tiny and the list is small (bounded by window × packet rate). The
    deque would save the front-pop but complicate the window computation
    for no measurable win at realistic rates. Flagged because a reviewer
    will wonder why not deque; the answer is "not worth the complexity
    for the size these lists actually reach."

    Why not a set of ports: we need timestamps to evict, so we need
    (timestamp, port) pairs. Distinctness is computed by ``len(set(
    port for _, port in window))``. That is O(n) per observe, which is
    fine for the same reason the list is small.

    Thread safety: none. The driver calls ``observe`` from one thread.
    If a future driver becomes multi-threaded, each detector instance
    needs its own lock — but do not add it preemptively; locks that
    aren't needed are locks that hide bugs when the threading model
    changes.
    """

    def __init__(self, config: DetectorConfig) -> None:
        self.name: str = _NAME
        self._config = config
        self._port_windows: dict[str, list[tuple[float, int]]] = {}
        self._last_alert: dict[str, float] = {}

    def observe(self, obs: PacketObservation) -> Alert | None:
        """Track one observation; return an alert if a scan is detected.

        Returns ``None`` for the common case. Returns an ``Alert`` at
        most once per source per cooldown; subsequent observations
        from the same source during the cooldown return ``None`` even
        if the window still contains enough distinct ports.

        The algorithm, in order:

        1. Determine if this observation can possibly contribute to a
           port scan. It must be a packet with a real destination port
           and a "connection attempt" flavor. We use ``proto in {TCP,
           UDP}`` and ``dst_port != 0`` as the cheap filter; a packet
           that fails this is immediately ``None``. This is the hot
           path — most packets are irrelevant to this detector — and
           the filter keeps the dict lookups off the hot path.

        2. Append ``(obs.timestamp, obs.dst_port)`` to the source's
           window list, creating the list if absent.

        3. Evict entries older than ``window_seconds``. Eviction is
           done from the front of the list; because observations
           arrive in non-decreasing timestamp order (they are stamped
           at capture), the front is the oldest. **Caveat:** the
           non-decreasing property depends on the capture driver not
           reordering. Live capture and sequential pcap replay both
           preserve order; a parallel pcap replay would break it.
           We do not support parallel replay, so the invariant holds.
           If that changes, eviction must become a full scan, which
           is slower but correct.

        4. Count distinct ports in the window. If < threshold, return
           ``None``.

        5. If >= threshold, check cooldown. If the last alert for this
           source was within ``cooldown_seconds``, return ``None``.

        6. Otherwise, record the alert time, and return an ``Alert``
           with a summary and JSON detail. The detail includes the
           count, the window, and a sorted sample of the destination
           ports so a reviewer can see *what* was scanned.

        The order matters: cooldown is checked *after* the threshold,
        not before, because a source with too-few ports should not
        reset or touch the cooldown state. If cooldown were checked
        first, a source that fired once and then stayed quiet would
        have its cooldown refreshed by every subsequent irrelevant
        packet. That would mean a real second scan an hour later
        might still be in cooldown from a stale entry — a bug.
        """
        cfg = self._config

        # Step 1: filter to packets that carry a real port.
        if obs.proto not in ("tcp", "udp"):
            return None
        if obs.dst_port == 0:
            return None

        src = obs.src_ip
        now = obs.timestamp

        # Step 2: append.
        window = self._port_windows.setdefault(src, [])
        window.append((now, obs.dst_port))

        # Step 3: evict old entries from the front.
        cutoff = now - cfg.port_scan_window_seconds
        # The while loop is correct even if the list is not fully
        # sorted (defensive against a future driver that misbehaves):
        # it stops at the first entry that is *not* older than the
        # cutoff, which is the common case. If entries are out of
        # order, some old entries may survive past this eviction —
        # they will be evicted on a later call. This is a deliberate
        # tradeoff: full-sort eviction is O(n log n) per observe,
        # which is wasteful for an invariant we control.
        while window and window[0][0] < cutoff:
            window.pop(0)

        # Step 4: distinct port count.
        distinct_ports = len({port for _, port in window})
        if distinct_ports < cfg.port_scan_min_distinct_ports:
            return None

        # Step 5: cooldown.
        last = self._last_alert.get(src)
        if last is not None and (now - last) < cfg.port_scan_cooldown_seconds:
            return None

        # Step 6: emit.
        self._last_alert[src] = now
        sample_ports = sorted({port for _, port in window})[:10]
        return Alert(
            timestamp=now,
            detector=self.name,
            src_ip=src,
            dst_ip=None,  # a scan can hit multiple targets; leaving
                          # dst_ip NULL is honest about not knowing
                          # which one was "the" target. The detail
                          # field carries the port sample.
            severity="high",  # a port scan is high signal: it is
                              # almost never benign from an internal
                              # source that has not been authorized.
                              # Severity is a fixed choice, not a
                              # computed score — see the note in the
                              # module docstring about not having a
                              # scoring model.
            summary=(
                f"Port scan from {src}: "
                f"{distinct_ports} distinct ports in "
                f"{cfg.port_scan_window_seconds:g}s"
            ),
            detail_json=_detail_json(
                distinct_ports=distinct_ports,
                window_seconds=cfg.port_scan_window_seconds,
                sample_ports=sample_ports,
            ),
        )

    def reset(self) -> None:
        """Clear all accumulated state.

        Both dicts are replaced with fresh empty dicts rather than
        ``.clear()``-ed in place. Reason: an external reference to the
        old dict (e.g. a test that held onto ``detector._port_windows``
        for inspection) will see the old data, not the cleared state.
        That is the right behavior for a "reset" — the old data is
        gone from the detector's perspective, and any test that wants
        to assert on the cleared state should re-read the attribute.
        """
        self._port_windows = {}
        self._last_alert = {}


def _detail_json(*, distinct_ports: int, window_seconds: float, sample_ports: list[int]) -> str:
    """Build the ``detail_json`` string for an alert.

    A helper rather than inline JSON construction for two reasons:
    (1) it keeps the ``observe`` body readable, and (2) the exact
    schema of ``detail_json`` is detector-specific and tests will
    parse it, so having it in one function means a schema change is
    a one-place change.

    Uses ``json.dumps`` with default separators (", " and ": "). The
    alternative — compact separators — saves a few bytes per alert
    but makes the stored JSON harder to read when someone dumps the
    database by hand. For a portfolio project, readability wins.
    """
    import json  # local import: only used here, keeps top-of-file clean

    return json.dumps(
        {
            "distinct_ports": distinct_ports,
            "window_seconds": window_seconds,
            "sample_ports": sample_ports,
        }
    )