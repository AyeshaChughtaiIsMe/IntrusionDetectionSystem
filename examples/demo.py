#!/usr/bin/env python3
"""End-to-end demo: generate realistic traffic, detect, then triage it.

Run it with no arguments::

    python examples/demo.py

It needs no network, no elevation, and no committed capture files. It
synthesizes a short "slice of a day" of traffic into a temporary pcap —
ordinary web browsing mixed with two attacks — replays it through the
real detection pipeline with event recording on, and then walks the
analyst workflow: list the alerts, then pivot from the noisiest
attacker to the exact traffic that produced its alert.

Everything here uses the same public API the CLI uses
(``run_pcap`` + ``AlertStore``); the demo is a thin narrator over it,
not a reimplementation. The pcap is generated rather than shipped for
the reason given in the test suite: a generated pcap is readable in the
source and cannot leak real captured traffic (see SECURITY.md).

The traffic it builds:

- **Benign browsing** — a handful of hosts opening HTTPS connections
  over the window. Should produce *no* alerts; an IDS that pages on
  this is an IDS that gets turned off.
- **SSH credential spray** — one external source hammering port 22 on
  an internal host. Should fire the connection-rate brute-force
  detector once (then cooldown).
- **Port scan** — one external source sweeping many ports on a server.
  Should fire the port-scan detector once.

If the detectors or thresholds change, the printed alert counts change
with them — the demo reads whatever the pipeline actually produced, it
does not hard-code the answer.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from intrusionDetection.capture import run_pcap
from intrusionDetection.config import DetectorConfig
from intrusionDetection.store import AlertStore, format_ts


def _build_demo_pcap(path: Path) -> None:
    """Write the mixed benign + attack traffic described in the module docstring."""
    from scapy.layers.inet import IP, TCP

    pkts = []

    # --- Benign browsing: 6 hosts, a few HTTPS handshakes each ---------
    for host in range(6):
        src = f"10.0.0.{20 + host}"
        t = 1000.0 + host * 4.0
        for flag in ("S", "SA", "A"):  # a full handshake, not an attempt storm
            p = IP(src=src, dst="93.184.216.34") / TCP(dport=443, flags=flag)
            p.time = t
            pkts.append(p)
            t += 0.03

    # --- SSH credential spray: 15 SYNs to port 22 from one source ------
    for i in range(15):
        p = IP(src="203.0.113.66", dst="10.0.0.9") / TCP(dport=22, flags="S")
        p.time = 1100.0 + i * 0.1
        pkts.append(p)

    # --- Port scan: 30 distinct ports from one source ------------------
    for i in range(30):
        p = IP(src="198.51.100.7", dst="10.0.0.9") / TCP(dport=1000 + i, flags="S")
        p.time = 1200.0 + i * 0.02
        pkts.append(p)

    from scapy.utils import wrpcap
    wrpcap(str(path), pkts)


def _rule(title: str) -> None:
    print(f"\n{'=' * 70}\n{title}\n{'=' * 70}")


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = Path(tmp)
        pcap = tmpdir / "demo.pcap"
        db = tmpdir / "demo.db"

        _rule("1. Generating a slice of traffic (benign + SSH spray + port scan)")
        _build_demo_pcap(pcap)
        print(f"   wrote synthetic capture: {pcap.name}")

        _rule("2. Replaying it through the detectors (with --record-events)")
        with AlertStore(db) as store:
            stats = run_pcap(pcap, DetectorConfig(), store, record_events=True)
            alerts = store.recent_alerts(limit=100)

            print(f"   packets observed : {stats.packets_observed}")
            print(f"   alerts written   : {stats.alerts_written}")
            print(f"   events recorded  : {stats.events_written}")

            _rule("3. The alerts an analyst would see")
            if not alerts:
                print("   (no alerts)")
            for i, a in enumerate(alerts, start=1):
                print(f"   {i}. [{a.severity:<6}] {a.detector:<12} {a.src_ip:<15} {a.summary}")

            # Pick the brute-force alert and pivot to the traffic behind it.
            brute = next((a for a in alerts if a.detector == "brute_force"), None)
            if brute is not None:
                attacker = brute.src_ip
                detail = json.loads(brute.detail_json)
                _rule(f"4. Forensic pivot: what did {attacker} actually send?")
                print(
                    f"   alert context: {detail['attempts']} attempts to "
                    f"port {detail['dst_port']}"
                )
                events = store.recent_events(limit=5, src_ip=attacker)
                print(f"   first {len(events)} recorded observations from {attacker}:")
                for e in events:
                    print(
                        f"     {format_ts(e.timestamp)}  {e.proto:<4} "
                        f"{e.event_kind:<6} -> {e.dst_ip}:{e.dst_port}"
                    )

        _rule("Done")
        print("   This is the same pipeline the CLI drives. To do it yourself:")
        print("     intrusion-detection replay --pcap <file> --db alerts.db --record-events")
        print("     intrusion-detection alerts --db alerts.db")
        print("     intrusion-detection events --db alerts.db --src-ip <attacker-ip>")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
