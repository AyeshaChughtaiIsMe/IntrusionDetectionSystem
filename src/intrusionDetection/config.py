"""Detector configuration — thresholds, windows, cooldowns, all in one place.

Everything a detector needs to decide "is this an alert?" lives here, in a
single frozen dataclass. The reason is not tidiness; it is testability and
reproducibility. A detector that reads a module-level constant cannot be
run with different thresholds in a test without monkeypatching, and a
capture whose behavior depends on mutable globals is not reproducible.

The tradeoff: thresholds are fixed for the lifetime of a run. If you want
to change the port-scan threshold, you stop the capture, change the config,
and restart. That is fine for a monitoring tool with a short window (the
windows are seconds to minutes, so restart loses at most one window of
detection state) and it eliminates a class of "detector A saw threshold X
while detector B saw threshold Y" bugs. If hot-reload ever becomes a
requirement, the right change is a config-reload path that swaps the whole
dataclass atomically, not in-place mutation of individual fields.

Every field has a default that is *plausible* rather than *tuned*. The
defaults are chosen to fire on obviously-hostile traffic and stay quiet on
benign traffic; they are not the result of a measurement campaign. This is
stated again in README's limitations section. Claiming "tuned thresholds"
without the data to back it up would be exactly the kind of unverified
claim the project is trying not to make.
"""

from __future__ import annotations

from dataclasses import dataclass, fields
from typing import Any, Final

# Default sensitive ports for the brute-force detector. These are the
# ports where "many connection attempts from one source" is a credible
# signal of credential guessing or connection-rate abuse. It is
# deliberately a small, curated set, not "every known port" — a bigger
# set would generate more alerts on benign traffic (e.g. web browsing
# to 443) without adding detection value, because the detector keys on
# *rate to one port*, and web traffic rarely hammers one IP on 443 at
# credential-guessing rates.
#
# SSH(22), Telnet(23), RDP(3389), FTP(21), SMTP(25), IMAP(143),
# POP3(110), VNC(5900), MySQL(3306), PostgreSQL(5432), Redis(6379),
# MongoDB(27017).
_DEFAULT_SENSITIVE_PORTS: Final = (21, 22, 23, 25, 110, 143, 3306, 3389, 5432, 5900, 6379, 27017)

# The highest valid TCP/UDP port. A port is valid when ``0 < port <=
# _MAX_PORT``. Named rather than written inline so the range check in
# ``__post_init__`` reads as a rule, not a magic number.
_MAX_PORT: Final = 65535


@dataclass(frozen=True, slots=True)
class DetectorConfig:
    """All tunables for the four detectors, in one immutable object.

    Fields are grouped by detector so a reader can see at a glance what
    each detector needs. Grouping by detector (rather than by data type,
    e.g. "all windows together") is deliberate: the question a reader
    actually asks is "what does the port-scan detector need?", and
    grouping answers that without a hunt.

    ``frozen=True`` for the same reason as ``PacketObservation``:
    detectors hold a reference to a config instance, and mutation
    mid-run would make behavior depend on iteration order. If a config
    value ever needs to change, construct a new ``DetectorConfig`` and
    rebuild the detectors (``build_detectors`` in
    ``intrusionDetection.detectors``).

    ``slots=True`` for the same reason as the observation dataclass:
    these are long-lived objects (one per run per detector), so the
    memory win is negligible, but slots also prevents accidental
    attribute creation (``cfg.typo = 5`` raises instead of silently
    adding an unused field), which is a cheap correctness win.
    """

    # --- Port scan detector ---------------------------------------------
    # Alert when one source hits >= this many *distinct* destination
    # ports within the window. 15 is chosen because a normal client
    # rarely opens 15 distinct destination ports in 10 seconds; a SYN
    # scan hits dozens to hundreds. The window is short so that a
    # slow, patient scan (one port per minute) does not alert — that
    # is a known limitation (see README): slow scans are a different
    # detection problem and need a longer-window, lower-threshold
    # detector, which this project does not implement.
    port_scan_min_distinct_ports: int = 15
    port_scan_window_seconds: float = 10.0
    # After an alert, suppress further port-scan alerts from the same
    # source for this many seconds. Without this, a single 1000-port
    # scan would alert on every packet past the threshold — an alert
    # storm that buries every other alert. Tradeoff: a second scan
    # from the same source inside the cooldown is missed. Documented
    # as a limitation; the fix is a per-source scan-fingerprint
    # detector, which is out of scope for this project.
    port_scan_cooldown_seconds: float = 60.0

    # --- Brute-force detector (connection-rate to sensitive ports) ------
    # Alert when one source makes >= this many connection attempts to
    # the same sensitive port within the window. "Connection attempt"
    # here means exactly one thing: an observed TCP SYN with the ACK
    # flag clear — the first packet of a handshake. The detector reads
    # ``tcp_flags`` and counts SYN-only packets; a SYN-ACK from the
    # server, a mid-connection ACK, and every data packet are all
    # excluded. Counting SYN-only (rather than every TCP packet to the
    # port) is what keeps a single legitimate SSH session — handshake
    # plus many data packets — from registering as dozens of
    # "attempts." See the brute-force detector module docstring for the
    # full rationale and the known limitations (connection reuse
    # defeats it; a SYN flood also trips it).
    brute_force_min_attempts: int = 10
    brute_force_window_seconds: float = 30.0
    brute_force_cooldown_seconds: float = 120.0
    brute_force_sensitive_ports: tuple[int, ...] = _DEFAULT_SENSITIVE_PORTS

    # --- Per-source spike detector --------------------------------------
    # Alert when one source sends >= this many packets (of any proto)
    # in the window. This is a per-source *rate* detector, not a
    # statistical anomaly detector. A real anomaly detector would
    # maintain a rolling baseline and alert on deviation; that is
    # significantly more complex and produces alerts that are hard to
    # explain ("this source is 2.3 standard deviations above its
    # baseline"). A fixed threshold is easier to explain, easier to
    # test, and honest about being a heuristic. Documented limitation.
    spike_per_source_min_packets: int = 200
    spike_per_source_window_seconds: float = 5.0
    spike_per_source_cooldown_seconds: float = 60.0

    # --- Global volume spike detector -----------------------------------
    # Alert when the *total* packet count across all sources in the
    # window is >= this. This detector does not key on a source; it is
    # a "something is flooding the link" detector. 2000 packets in 5
    # seconds is ~400 pps sustained, which is high for a home/small
    # office link and normal for a busy server. The threshold is
    # therefore environment-dependent; that is stated in the README
    # and the detector's docstring.
    spike_global_min_packets: int = 2000
    spike_global_window_seconds: float = 5.0
    spike_global_cooldown_seconds: float = 60.0

    def __post_init__(self) -> None:
        """Validate fields at construction time.

        Rationale: a config with ``port_scan_window_seconds=0`` or a
        negative threshold would produce detectors that either fire on
        every packet or never fire, and the failure would look like a
        detector bug rather than a config bug. Validating here means
        the error surfaces at the call site that constructed the bad
        config, with a message naming the field. This is the same
        "fail loudly at the boundary" discipline as the CLI shape
        validators.

        We do *not* validate that thresholds are "sensible" for real
        traffic — any positive integer is allowed. Choosing thresholds
        is the operator's job, and a test that wants a threshold of 2
        should be able to set it without fighting the config.
        """
        for f in fields(self):
            value = getattr(self, f.name)
            is_positive_scalar_field = f.name.endswith(
                ("_seconds", "_ports", "_packets", "_attempts")
            ) and not f.name.endswith("_sensitive_ports")
            if (
                is_positive_scalar_field
                and isinstance(value, (int, float))
                and value <= 0
            ):
                raise ValueError(
                    f"DetectorConfig.{f.name} must be > 0, got {value!r}"
                )
        if not self.brute_force_sensitive_ports:
            raise ValueError("DetectorConfig.brute_force_sensitive_ports must not be empty")
        for port in self.brute_force_sensitive_ports:
            if not (0 < port <= _MAX_PORT):
                raise ValueError(
                    f"DetectorConfig.brute_force_sensitive_ports contains "
                    f"out-of-range port {port!r} (must be 1..{_MAX_PORT})"
                )

    @classmethod
    def from_overrides(cls, **overrides: Any) -> DetectorConfig:
        """Build a config with defaults, then apply ``overrides``.

        This is the CLI's entry point: argparse collects only the flags
        the user actually passed, and hands them here. Unknown keys raise
        ``TypeError`` from the dataclass constructor (via ``cls(**merged)``)
        rather than being silently ignored — a typo'd CLI flag should
        fail loudly, not produce a config that quietly ignores it.

        We do not accept ``None`` as "use default" because argparse's
        default for an unspecified ``--threshold`` flag is ``None``, and
        distinguishing "explicitly set to None" from "not set" adds
        complexity for no benefit. The CLI passes only flags that were
        provided; that is the contract.
        """
        merged = {k: v for k, v in overrides.items() if v is not None}
        return cls(**merged)
