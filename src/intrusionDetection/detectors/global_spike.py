"""Global traffic-volume spike detector.

What this detects: **the total packet count across all sources in a
short window exceeding a threshold.** Unlike the per-source spike
detector, this does not key on any single host. It answers "is the
link as a whole unusually busy?", which is a different question from
"is any one host unusually busy?"

The two questions cover different attack shapes:

- A single-host flood (one attacker DoS'ing a target) trips both
  per-source and global — one source dominates the aggregate.
- A distributed flood (100 hosts at 500 pps each, total 50,000 pps)
  trips only global — no individual host is anomalous.
- A single busy-but-legitimate server (a build machine pulling
  packages) trips per-source but not global, if the rest of the
  link is quiet.

Naming this detector "global_spike" rather than "aggregate_spike"
is deliberate: "global" signals "across the whole observed link,"
which matches how the alert reads. It is not a claim of global
coverage beyond the interface being monitored — see the docstring
below on scope.

The ``src_ip`` sentinel: global spike has no single source, but the
``alerts`` table declares ``src_ip`` NOT NULL. Rather than relax the
schema (which would weaken the constraint for the three per-source
detectors), this detector writes the sentinel string ``"__global__"``.
The dashboard and the ``alerts`` CLI recognise the sentinel and
render it as "global." SQL grouping by ``src_ip`` still works — the
sentinel forms its own bucket rather than being silently dropped by
a ``WHERE src_ip IS NOT NULL`` filter. The honest cost: ``src_ip``
is not always a real IP in the alerts table, which is a semantic
loosening (not a type loosening) that a query author must know about.
Documented here and in the ``alerts`` schema comment in ``store.py``.

Known limitations (also in README):

- **Threshold is environment-dependent, more so than any other
  detector.** "2000 packets in 5 seconds" is 400 pps; trivial for a
  data-center link, saturating for a home DSL line. The default is a
  guess and is described as such. Operators must tune to their
  environment. There is no automatic baseline.
- **"Global" means "this interface."** If you run the capture on one
  interface, "global" refers to that interface's traffic. If you run
  it on two interfaces in two processes with two databases, each has
  its own "global" view. This is inherent to a single-interface
  passive monitor and is stated here so nobody expects the tool to
  aggregate across capture points.
- **Cooldown suppression.** Same as the other detectors: after
  firing, further alerts are suppressed for
  ``spike_global_cooldown_seconds``. A sustained flood produces one
  alert per cooldown period, not one per threshold-crossing. That's
  the intent — an alert storm during a flood is worse than a
  well-spaced series of "still flooding" alerts.
- **No packet-dropping.** Passive monitor. See SECURITY.md.
"""

from __future__ import annotations

import json
from typing import Final

from ..config import DetectorConfig
from ..packet import PacketObservation
from ..store import Alert

_NAME: Final = "global_spike"

# Sentinel written to alerts.src_ip for a global-scope alert. See the
# module docstring for why a sentinel and not NULL. The value is
# chosen to be obviously not an IP address, so it cannot collide with
# a real one and is visually distinct in a dump of the alerts table.
_GLOBAL_SRC: Final = "__global__"


class GlobalSpikeDetector:
    """Total packet-count in a rolling window, with cooldown.

    State is *not* per-source. Two fields:

    - ``_window``: a list of timestamps, one per observed packet,
      shared across all sources. Same shape as ``PerSourceSpikeDetector``'s
      per-source list, but there is only one list total.
    - ``_last_alert``: a single float, not a dict. There is no per-
      source cooldown because there is no per-source keying; the
      detector as a whole either is or is not in cooldown.

    This is the simplest of the four detectors because it has the
    least state. The reason it is still a separate module rather than
    a subclass of ``PerSourceSpikeDetector``: a subclass would need
    to override the key computation (`src_ip` → singleton), the
    cooldown dict (`dict` → scalar), and the alert message — at which
    point it shares almost no code with the parent. Four independent
    modules is clearer than one base class with one awkward subclass.
    Cost: ~80 lines of similar-but-not-identical code between the
    two spike detectors. The duplication is real and named here;
    pulling it into a base class is a refactor to do *if* a fifth
    spike-like detector appears, not before.

    Memory bound: the window grows to packet rate × window_seconds.
    Same bound as the per-source detector, but here it is *every*
    packet on the link, not just one source. On a 1 Gbps link at
    minimum-size packets, that is ~1.5 M packets per second; a 5s
    window is ~7.5M float entries, ~60MB. This detector is the
    memory hotspot at high rates. At that scale, a production tool
    would use a counting bloom filter or a sampled counter rather
    than a full list — but for a project on a home lab
    link (thousands of pps, hundreds of thousands of entries in a
    5s window, a few MB), the list is fine and vastly simpler.
    Documented so nobody runs this on a saturated 10 Gbps link and
    is surprised at memory use. If you want a bounded version, it
    is a real change (fixed-window counter instead of rolling list)
    and a real semantic change; not done here.
    """

    def __init__(self, config: DetectorConfig) -> None:
        self.name: str = _NAME
        self._config = config
        self._window: list[float] = []
        self._last_alert: float | None = None

    def observe(self, obs: PacketObservation) -> Alert | None:
        """Track one observation; return an alert if the global rate is high.

        Algorithm:

        1. Append ``obs.timestamp`` to the global window.
        2. Evict entries older than the window.
        3. If remaining count >= threshold, check cooldown.
        4. If not in cooldown, record and emit.

        Note: unlike the per-source spike detector, the cooldown here
        is a scalar. When it fires, ``_last_alert`` is set to
        ``obs.timestamp``. The next time the threshold is crossed,
        if ``now - _last_alert < cooldown_seconds``, the detector
        stays silent. No per-source branch.

        ``src_ip`` in the alert is the sentinel ``"__global__"``.
        See the module docstring for why.
        """
        cfg = self._config
        now = obs.timestamp

        self._window.append(now)
        cutoff = now - cfg.spike_global_window_seconds
        while self._window and self._window[0] < cutoff:
            self._window.pop(0)

        count = len(self._window)
        if count < cfg.spike_global_min_packets:
            return None

        if (
            self._last_alert is not None
            and (now - self._last_alert) < cfg.spike_global_cooldown_seconds
        ):
            return None

        self._last_alert = now
        rate = count / cfg.spike_global_window_seconds
        return Alert(
            timestamp=now,
            detector=self.name,
            src_ip=_GLOBAL_SRC,
            dst_ip=None,
            severity="medium",  # same reasoning as per-source spike:
                                # aggregate traffic is often benign
                                # (a busy moment on the link) and
                                # "medium" is the honest label.
            summary=(
                f"Global traffic spike: "
                f"{count} packets in "
                f"{cfg.spike_global_window_seconds:g}s "
                f"(~{rate:.0f} pps across all sources)"
            ),
            detail_json=_detail_json(
                count=count,
                window_seconds=cfg.spike_global_window_seconds,
                rate_pps=round(rate, 2),
            ),
        )

    def reset(self) -> None:
        """Clear all accumulated state."""
        self._window = []
        self._last_alert = None


def _detail_json(*, count: int, window_seconds: float, rate_pps: float) -> str:
    """Build the ``detail_json`` string for a global spike alert.

    Schema: ``{count, window_seconds, rate_pps}``. Same shape as
    per-source spike's detail. That is fine — the ``detector`` field
    on the alert is what distinguishes them, and the dashboard has a
    per-detector renderer that knows ``global_spike`` uses this
    schema. Sharing the schema shape between two detectors is not a
    coupling problem; they just happen to report the same kind of
    evidence.
    """
    return json.dumps(
        {
            "count": count,
            "window_seconds": window_seconds,
            "rate_pps": rate_pps,
        }
    )
