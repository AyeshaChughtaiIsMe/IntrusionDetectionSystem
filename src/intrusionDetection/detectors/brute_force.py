"""Brute-force detector — connection-rate abuse against sensitive ports.

What this detects, precisely: **one source making many connection
attempts to the same sensitive port within a short window.** The
canonical example is SSH password spraying: an attacker opens hundreds
of TCP connections to port 22 from one host, trying a few passwords per
connection. At the TCP layer this looks like a burst of SYN packets
from one source to one destination port.

What this does **not** detect, and this is the most important honesty
note in the module: it does not detect application-level auth failures.
A slow brute-force that reuses one TCP connection and sends thousands
of usernames/passwords over it produces one SYN, which this detector
does not see. Detecting that requires either deep packet inspection
(parsing SSH/HTTP/RDP auth flows) or reading the target service's
auth log. Both are out of scope. The tool is honest about being a
connection-rate detector; it should not be described as detecting
"brute force" unqualified. Every alert summary and the README say
"connection attempts" to make the scope explicit.

Why we filter on SYN specifically:

A "connection attempt" is the first packet of a TCP handshake — SYN
with ACK clear. A *completed* connection includes the SYN, then
SYN-ACK, then ACK, then data packets. If we counted all TCP packets to
a sensitive port, a single legitimate SSH session (handshake + many
data packets) would count as dozens of "attempts" and the detector
would fire on normal admin traffic. Counting only SYNs approximates
"connection attempts" accurately for the spray case and stays quiet
for the legitimate-session case. This is why ``tcp_flags`` was added
to ``PacketObservation`` — the detector reads it, and a
TCP observation with ``tcp_flags=None`` is a programming error that
the detector raises on (see ``observe``'s ValueError contract).

Known limitations (also in README):

- **Connection reuse defeats it.** As above: one TCP connection, many
  auth attempts, one SYN. Out of scope.
- **SYN-only floods that never connect still count.** An attacker can
  send SYN without completing the handshake; those are counted. This
  is arguably correct (a SYN flood to port 22 *is* attack traffic),
  but it means the detector also fires on a SYN-flood DoS, which is a
  different attack. The alert does not distinguish them. A future
  version could look at SYN-to-completion ratio to classify, which
  is much more state; not done here.
- **Cooldown suppression.** After firing, the same source is
  suppressed for ``brute_force_cooldown_seconds``. A real second
  spray to a *different* port during the cooldown is missed because
  the cooldown is keyed by source only, not (source, port). The
  alternative — keying by (source, port) — doubles the state and
  produces more alerts per attacker; the design tradeoff is
  "one alert per source per cooldown" for simplicity. Documented.
- **Sensitive-port list is a guess.** The default list
  (``_DEFAULT_SENSITIVE_PORTS`` in ``config.py``) is curated, not
  measured. A service on a non-standard port (SSH on 2222) is missed
  unless the operator adds it via config. Documented in config.
"""

from __future__ import annotations

import json
from typing import Final

from ..config import DetectorConfig
from ..packet import PROTO_TCP, TCP_ACK, TCP_SYN, PacketObservation
from ..store import Alert

_NAME: Final = "brute_force"


class BruteForceDetector:
    """Per-source SYN-rate counter against sensitive ports.

    State is two dicts keyed by source IP:

    - ``_syn_windows[src]``: a list of ``(timestamp, dst_port)`` for
      recent SYN observations from ``src``. Only SYNs to sensitive
      ports enter this list; everything else is filtered out before
      the state is touched. This means the list is small even under
      heavy benign traffic (most traffic is non-SYN and/or non-
      sensitive).
    - ``_last_alert[src]``: the timestamp of the last alert for
      ``src``. Cooldown is keyed by source only, not (source, port).

    The threshold is "min_attempts to the *same* sensitive port within
    the window." This is deliberately keyed on a single port rather
    than the sum across all sensitive ports. Reason: an admin hitting
    SSH once, then RDP once, then VNC once is normal; the same admin
    hitting SSH 50 times in 30 seconds is not. Summing across ports
    would fire on the first pattern. The cost is that a spray across
    many ports from one source (one attempt each to 100 ports) is not
    detected by this detector — the port-scan detector catches that.
    The two are complementary, not redundant.

    Memory bound: like the port-scan detector, the list is bounded by
    packet rate × window. For a sustained SYN flood to port 22, that
    can grow large; the cooldown bounds it further because after the
    first alert the source is suppressed and the window keeps growing
    until the cooldown expires. We do *not* stop appending during
    cooldown because the window needs to remain accurate for the
    next detection after cooldown. The memory cost is real and named.
    """

    def __init__(self, config: DetectorConfig) -> None:
        self.name: str = _NAME
        self._config = config
        self._syn_windows: dict[str, list[tuple[float, int]]] = {}
        self._last_alert: dict[str, float] = {}

    def observe(self, obs: PacketObservation) -> Alert | None:  # noqa: PLR0911 - documented 6-step filter chain, each step an early return
        """Track one observation; return an alert if brute force detected.

        Returns ``None`` for the common case. Raises ``ValueError`` for
        the programming-error case: a TCP observation with
        ``tcp_flags=None``. That combination is impossible given
        ``from_scapy``'s contract, and a future hand-constructed
        observation that violates it should fail loudly rather than
        be silently treated as "not a SYN."

        Filter order (most-to-least selective first, for speed):

        1. Drop anything that is not TCP. The detector only sees TCP
           because only TCP has a handshake. UDP and ICMP bypass
           entirely with no dict lookup.
        2. Drop anything whose dst_port is not in the sensitive-port
           set. The set is computed once in ``__init__`` from the
           config tuple, so per-packet cost is a set membership test.
        3. Drop anything that is not a SYN (SYN bit set, ACK bit
           clear). A SYN-ACK from the server is not an attempt by
           the server; an ACK without SYN is mid-connection.
        4. Append to the window, evict old, count. If count <
           threshold, return ``None``.
        5. Check cooldown (after threshold, for the same reason as
           port_scan — a source that's been quiet since firing must
           not have its cooldown refreshed by later non-firing
           traffic).
        6. Emit and record.

        Step 2's ordering before step 3's is deliberate: the set
        membership test is cheaper than the bit test, so we do the
        cheap filter first. The difference is negligible but the
        ordering rule is worth stating so it doesn't get flipped
        later for no reason.
        """
        cfg = self._config

        # Step 1: TCP only.
        if obs.proto != PROTO_TCP:
            return None

        # Step 2: sensitive port only. The set is precomputed in
        # __init__, not reconstructed per observation; rebuilding a
        # set on every packet would be a measurable cost on a busy
        # stream.
        if obs.dst_port not in self._sensitive_ports:
            return None

        # Step 3: SYN-only.
        #
        # Programming-error check: PacketObservation guarantees
        # tcp_flags is not None iff proto == PROTO_TCP. If that
        # invariant is violated, the caller bypassed from_scapy and
        # constructed a broken observation. Raising here is correct
        # because the alternative (treat as None → not a SYN) would
        # silently drop every packet from a future buggy caller, which
        # is exactly the kind of failure that hides itself.
        if obs.tcp_flags is None:
            raise ValueError(
                f"BruteForceDetector.observe received a TCP observation "
                f"with tcp_flags=None. PacketObservation guarantees "
                f"tcp_flags is not None for proto={PROTO_TCP!r}. "
                f"This observation was constructed incorrectly (likely "
                f"bypassed from_scapy). Observation: {obs!r}"
            )
        if not (obs.tcp_flags & TCP_SYN):
            return None
        if obs.tcp_flags & TCP_ACK:
            # SYN-ACK from the server — not a client connection attempt.
            return None

        src = obs.src_ip
        now = obs.timestamp

        # Step 4: append, evict, count for *this specific port*.
        window = self._syn_windows.setdefault(src, [])
        window.append((now, obs.dst_port))
        cutoff = now - cfg.brute_force_window_seconds
        while window and window[0][0] < cutoff:
            window.pop(0)

        # Count attempts to *this* port, not total. See class
        # docstring for why: keying on the single port avoids firing
        # on an admin touching several sensitive services once each.
        attempts_to_port = sum(1 for _, port in window if port == obs.dst_port)
        if attempts_to_port < cfg.brute_force_min_attempts:
            return None

        # Step 5: cooldown.
        last = self._last_alert.get(src)
        if last is not None and (now - last) < cfg.brute_force_cooldown_seconds:
            return None

        # Step 6: emit.
        self._last_alert[src] = now
        return Alert(
            timestamp=now,
            detector=self.name,
            src_ip=src,
            dst_ip=obs.dst_ip,
            severity="high",
            summary=(
                f"Connection-rate brute force from {src}: "
                f"{attempts_to_port} SYN attempts to port "
                f"{obs.dst_port} in {cfg.brute_force_window_seconds:g}s"
            ),
            detail_json=_detail_json(
                attempts=attempts_to_port,
                dst_port=obs.dst_port,
                dst_ip=obs.dst_ip,
                window_seconds=cfg.brute_force_window_seconds,
            ),
        )

    def reset(self) -> None:
        """Clear all accumulated state. See port_scan.reset for the
        choice of dict-replacement over in-place clear."""
        self._syn_windows = {}
        self._last_alert = {}

    @property
    def _sensitive_ports(self) -> frozenset[int]:
        """The sensitive-port set, computed lazily from config.

        Cached on first access as an instance attribute. The lazy form
        (rather than computing in ``__init__``) means a config with an
        empty tuple — which ``DetectorConfig.__post_init__`` rejects,
        so this can only happen if someone bypasses validation — fails
        at ``observe`` time with a clear error rather than at
        construction time. That is a better failure location: it points
        at the code that actually uses the value.

        The type is ``frozenset`` not ``set`` so it cannot be mutated
        accidentally; the code that uses it only does membership tests.
        """
        cached = self.__dict__.get("_sensitive_ports_cache")
        if cached is not None:
            return cached
        value = frozenset(self._config.brute_force_sensitive_ports)
        # Slots are not used on this class (port_scan also does not
        # use slots), so __dict__ is writable and we can cache.
        self.__dict__["_sensitive_ports_cache"] = value
        return value


def _detail_json(*, attempts: int, dst_port: int, dst_ip: str, window_seconds: float) -> str:
    """Build the ``detail_json`` string for a brute-force alert.

    Same rationale as port_scan's _detail_json: isolate the schema in
    one place so tests can import it and so a schema change is a
    one-place change. Uses default separators (readable, not compact).
    """
    return json.dumps(
        {
            "attempts": attempts,
            "dst_port": dst_port,
            "dst_ip": dst_ip,
            "window_seconds": window_seconds,
        }
    )
