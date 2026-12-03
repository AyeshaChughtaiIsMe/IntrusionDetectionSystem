"""Per-source packet-rate spike detector.

What this detects: **one source sending an unusually high number of
packets in a short window, regardless of destination port or protocol.**
The canonical example is a single host flooding a target (a DoS attack),
or a misbehaving process in a retry storm. It does not care what the
packets are, only that one source's packet rate is very high.

This is a **rate detector**, not an anomaly detector. A real anomaly
detector would maintain a rolling baseline for each source and alert
when the current rate deviates by some number of standard deviations
from that baseline. That's a different tool: it requires a baseline
period, produces alerts that are hard to explain ("this source is 2.3
σ above its mean"), and drifts as the network changes. A fixed threshold
is easier to explain, easier to test, and honest about being a
heuristic. The README says so, and the module docstring says so, because
calling this "anomaly detection" would be misleading.

Why this detector exists alongside the global spike detector: they
catch different things. Per-source fires when *one* host is anomalous;
global fires when the *aggregate* is anomalous. A single 50,000 pps
flood will trip both (one host dominating the aggregate). A distributed
flood across 100 hosts at 500 pps each will trip only global, because
no single source is anomalous. A burst of legitimate traffic from one
busy server will trip per-source but not global, if the rest of the
link is quiet. The two together cover more ground than either alone,
and the alerts are distinguishable (`detector` field) so a reviewer
sees *why* each fired.

Known limitations (also in README):

- **Fixed threshold, environment-dependent.** "200 packets in 5
  seconds" is 40 pps, which is trivial for a server and a lot for a
  home router. The default is a guess. Operators must tune. There is
  no self-tuning.
- **Cooldown suppression.** After firing, the same source is
  suppressed for ``spike_per_source_cooldown_seconds``. A second
  distinct burst during cooldown is missed.
- **Bursty-but-benign traffic fires.** A backup job, a large file
  transfer over many small packets, or a legitimate retry storm will
  trip this. The alert is correct ("this source's rate is high") but
  the interpretation ("...because it's an attack") is the reviewer's
  job, not the detector's. This is the detector being honest about
  being a heuristic.
- **No packet-dropping.** The detector counts; it does not throttle.
  This is a passive monitor; see SECURITY.md.
"""

from __future__ import annotations

import json
from typing import Final

from ..config import DetectorConfig
from ..packet import PacketObservation
from ..store import Alert

_NAME: Final = "spike"


class PerSourceSpikeDetector:
    """Per-source packet-count in a rolling window, with cooldown.

    State:

    - ``_windows[src]``: a list of recent observation timestamps from
      ``src``. Unlike ``port_scan`` and ``brute_force``, we do not
      need to remember *what* each packet was — only that it arrived.
      The list is therefore a list of floats, not tuples.
    - ``_last_alert[src]``: last alert time, for cooldown.

    Note the difference from ``port_scan``: that detector kept
    ``(timestamp, port)`` because the decision was about *which* ports
    were hit; here the decision is purely "how many," so a plain
    timestamp list is enough. The state shape mirrors the decision
    shape; conflating them (using a tuple list here) would be harmless
    but would carry dead information the detector never uses.

    Memory bound: the list is bounded by packet rate × window. For a
    source that *is* flooding, that's the whole point — the list grows
    to the flood rate, and the detector is the thing that notices.
    A sustained 10,000 pps flood for the 5s window is 50,000 float
    entries, ~400KB. Acceptable. A 10-minute flood is 6 million entries,
    ~48MB — at that point the cooldown has suppressed all alerts and
    the memory is just accumulating. **Not bounded by cooldown.**
    Flagged: a future version could cap the list (once it exceeds
    ``threshold × some_factor``, further appends are no-ops until
    eviction, because the decision has already been made). Not done
    here — it changes the semantics of "packets in window" in a way
    that tests would need to pin carefully. Documented as a limitation.

    Thread safety: none, same as other detectors.
    """

    def __init__(self, config: DetectorConfig) -> None:
        self.name: str = _NAME
        self._config = config
        self._windows: dict[str, list[float]] = {}
        self._last_alert: dict[str, float] = {}

    def observe(self, obs: PacketObservation) -> Alert | None:
        """Track one observation; return an alert if a spike is detected.

        Algorithm:

        1. Append ``obs.timestamp`` to the source's window list.
        2. Evict entries older than the window.
        3. If remaining count >= threshold, check cooldown.
        4. If not in cooldown, record and emit.

        Unlike the previous two detectors, there is **no filter step
        before the append**. This detector counts *every* packet from
        *every* source, because that is the detection rule. A filter
        (e.g. "only count TCP") would change what "spike" means and
        would miss UDP-based floods, which are common (DNS
        amplification, memcached amplification). The cost is that
        every packet does a dict lookup and a list append, which is
        more work than a filtered detector would do on benign
        traffic. The benefit is that the detector's rule is exactly
        the rule stated in the docstring — no silent caveats.

        Order note: cooldown is checked *after* threshold, same
        reasoning as the previous two detectors (a quiet source must
        not have its cooldown refreshed by later non-firing traffic).
        """
        cfg = self._config
        src = obs.src_ip
        now = obs.timestamp

        window = self._windows.setdefault(src, [])
        window.append(now)

        cutoff = now - cfg.spike_per_source_window_seconds
        while window and window[0] < cutoff:
            window.pop(0)

        count = len(window)
        if count < cfg.spike_per_source_min_packets:
            return None

        last = self._last_alert.get(src)
        if last is not None and (now - last) < cfg.spike_per_source_cooldown_seconds:
            return None

        self._last_alert[src] = now
        # Rate is count/window, computed for the summary and detail.
        # We report the rate rather than only the raw count because
        # "40 pps for 5 seconds" is more interpretable than "200
        # packets in 5 seconds" — the window is a parameter a reader
        # may not have in mind. Both forms appear: raw count in the
        # summary (matches threshold), rate in the summary parenthetical.
        rate = count / cfg.spike_per_source_window_seconds
        return Alert(
            timestamp=now,
            detector=self.name,
            src_ip=src,
            dst_ip=None,  # a spike may target many destinations; NULL
                          # is honest. detail_json carries the count
                          # and the window, which is the evidence.
            severity="medium",  # lower than port_scan/brute_force:
                                # a spike is often benign (backup,
                                # file transfer). "medium" signals
                                # "worth looking at" without screaming
                                # "attack." Deliberate difference from
                                # the other detectors.
            summary=(
                f"Per-source spike from {src}: "
                f"{count} packets in "
                f"{cfg.spike_per_source_window_seconds:g}s "
                f"(~{rate:.0f} pps)"
            ),
            detail_json=_detail_json(
                count=count,
                window_seconds=cfg.spike_per_source_window_seconds,
                rate_pps=round(rate, 2),
            ),
        )

    def reset(self) -> None:
        """Clear all accumulated state."""
        self._windows = {}
        self._last_alert = {}


def _detail_json(*, count: int, window_seconds: float, rate_pps: float) -> str:
    """Build the ``detail_json`` string for a spike alert.

    Schema: ``{count, window_seconds, rate_pps}``. Different from the
    other detectors' schemas — intentional, per-detector evidence.
    """
    return json.dumps(
        {
            "count": count,
            "window_seconds": window_seconds,
            "rate_pps": rate_pps,
        }
    )
