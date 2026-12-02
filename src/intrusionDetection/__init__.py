"""intrusionDetection — passive network intrusion detection.

A portfolio project demonstrating detection logic for port scans,
connection-rate brute force, and traffic spikes, over live capture or
pcap replay, with SQLite alert storage and a read-only Flask dashboard.

Scope is deliberately narrow: this package observes packet *metadata*
only (source/destination IP, destination port, protocol, timestamp).
It does not capture payloads, does not perform deep packet inspection,
and does not modify, block, or inject traffic. See SECURITY.md at the
repository root for the full authorized-use and data-handling policy.

Public API surface is intentionally small at this stage. Internal
modules (`packet`, `store`, `config`, `capture`, `dashboard`,
`detectors`) are imported explicitly where needed rather than
re-exported here, so that the dependency graph stays readable and
importing the top-level package stays cheap.
"""

from __future__ import annotations

__version__ = "0.1.0"

__all__ = ["__version__"]