"""Command-line interface for intrusionDetection.

The CLI is a thin shell over the three real modules: it parses args,
shape-validates them early, constructs a ``DetectorConfig`` from
flags, opens a store, and hands off to ``capture.run_capture``,
``capture.run_pcap``, or ``dashboard.create_app``. It does not
implement any detection logic itself; if you find yourself writing
an ``if`` here that isn't argument validation or output formatting,
the logic belongs in the module below the CLI, not here.

Exit code convention (deliberate, and one deliberate exception):

- 0 = success (ran, produced output / ran and stopped cleanly)
- 1 = ran but the result is negative for the caller's purpose
- 2 = usage error, bad input, or a runtime error the user can fix

The exception: the ``alerts`` subcommand always exits 0 on a
successful database read, **even when there are no alerts**. Rationale:
"no alerts" is the common, healthy case; making it exit 1 would make
every script that dumps alerts treat "nothing happened" as an error.
A caller who needs to distinguish "no alerts" from "some alerts"
inspects the output (empty vs. non-empty). This is a real tradeoff —
the alerting use case that would want "no alerts = exit 1" (e.g. a
cron job that pages when nothing came in) is not the use case this
tool is built for. Documented here so the convention is intentional,
not an oversight.

A second mechanism detail that matters for callers and for tests:
**argparse's own errors (missing subcommand, unknown flag, missing
required argument) raise ``SystemExit(2)``; they do not return 2 from
``main()``.** The ``main() -> int`` contract applies to *subcommand
dispatch* — ``args.func(args)`` returns an int, and that int is the
exit code. A parse error never reaches dispatch; argparse exits the
process with ``SystemExit(2)`` first. This is argparse's stdlib
contract, not something this module chose. It is documented here
because a future reader (or a future "fix" that wrapped
``parse_args`` in a try/except to convert ``SystemExit`` to a
returned int) would be changing a stdlib convention, and the reason
not to is that anyone who knows argparse expects ``SystemExit`` from
a parse error. The tests pin both halves of the contract:
``test_help_exits_0`` and ``test_no_args_exits_2`` in
``tests/test_cli.py`` assert on ``SystemExit.code``; the other
subcommand tests assert on ``main()``'s returned int.

All errors go to stderr with an ``[error]`` prefix. All results go to
stdout. This split means ``python -m intrusionDetection replay ...
> alerts.txt`` captures the results and not the errors, which is what
anyone piping output expects. The one exception is the scapy socket
warning on the interrupted-pcap path, which is scapy's own logger and
goes to stderr; it is benign and documented in TESTING.md.

Why argparse and not click/typer: zero dependencies beyond stdlib.
The CLI surface is small enough that argparse's verbosity is
tolerable, and the project's dependency budget is better spent on
scapy and Flask (which do real work) than on a CLI framework. If
the CLI grows past ~10 subcommands this decision should be revisited.
"""

from __future__ import annotations

import argparse
import dataclasses
import sys
from collections.abc import Sequence
from typing import Any, Final

from .capture import CaptureError, CaptureStats, run_capture, run_pcap
from .config import DetectorConfig
from .store import AlertStore, format_ts

_DEFAULT_DB: Final = "alerts.db"
_EXIT_OK: Final = 0
_EXIT_NEGATIVE: Final = 1
_EXIT_USAGE: Final = 2


# ---------------------------------------------------------------------------
# Detector threshold flags
# ---------------------------------------------------------------------------

# Every DetectorConfig field is exposed as a CLI flag. The mapping is
# derived from the dataclass, not hand-written, so adding a field to
# DetectorConfig automatically adds a flag here. The cost is that the
# help text is generated from the field names, which means a field
# named ``spike_global_min_packets`` produces ``--spike-global-min-packets``
# with no human-friendly description. A hand-written help string per
# flag would read better but would be a second source of truth to
# maintain alongside the dataclass. For a project, the
# derived form is the honest tradeoff: the flags are self-describing
# if you know the config, and the config is documented.

_TUPLE_FIELDS: Final = frozenset({"brute_force_sensitive_ports"})


def _flag_for(field_name: str) -> str:
    """``spike_global_min_packets`` -> ``--spike-global-min-packets``."""
    return "--" + field_name.replace("_", "-")


def _add_config_flags(parser: argparse.ArgumentParser) -> None:
    """Add one flag per DetectorConfig field to ``parser``.

    The flags default to ``None``, and ``None`` means "use the
    DetectorConfig default." This is why ``DetectorConfig.from_overrides``
    filters ``None`` — the CLI passes only the fields the user
    actually set. The alternative (a separate sentinel) adds
    complexity for no benefit since no DetectorConfig field's
    meaningful value is ``None``.

    Tuple fields use ``type=_parse_int_tuple``; the rest use
    ``type=int`` or ``type=float`` based on the field's annotation.
    Deriving the type from the annotation rather than a hand-kept
    mapping is the same "no second source of truth" reasoning as the
    flag names.
    """
    for f in dataclasses.fields(DetectorConfig):
        flag = _flag_for(f.name)
        if f.name in _TUPLE_FIELDS:
            parser.add_argument(
                flag,
                type=_parse_int_tuple,
                default=None,
                metavar="P1,P2,...",
                help=f"(default: {getattr(DetectorConfig(), f.name)})",
            )
            continue
        # Pick the argparse type from the dataclass field's annotation.
        # ``float`` for _seconds fields, ``int`` otherwise. The
        # annotation is a string because we use
        # ``from __future__ import annotations``, so we compare by
        # name rather than by type object.
        if f.name.endswith("_seconds"):
            arg_type: Any = float
        else:
            arg_type = int
        parser.add_argument(
            flag,
            type=arg_type,
            default=None,
            metavar=f.name.upper(),
            help=f"(default: {getattr(DetectorConfig(), f.name)})",
        )


def _parse_int_tuple(value: str) -> tuple[int, ...]:
    """``"22,3389"`` -> ``(22, 3389)``.

    Raises ``argparse.ArgumentTypeError`` on bad input so argparse
    renders a usage error (exit 2) rather than a traceback. The
    validation here is syntactic (is it comma-separated integers);
    range validation (1..65535) is deferred to
    ``DetectorConfig.__post_init__``, which is the single place that
    enforces it.
    """
    try:
        parts = [int(p.strip()) for p in value.split(",") if p.strip()]
    except ValueError as e:
        raise argparse.ArgumentTypeError(
            f"expected comma-separated integers, got {value!r}: {e}"
        ) from e
    if not parts:
        raise argparse.ArgumentTypeError(f"expected at least one integer in {value!r}")
    return tuple(parts)


def _config_from_args(args: argparse.Namespace) -> DetectorConfig:
    """Build a DetectorConfig from parsed args, applying only overrides.

    The overrides are collected by scanning ``args`` for keys that
    match a DetectorConfig field name and whose value is not None.
    This is the inverse of ``_add_config_flags`` and uses the same
    "derive from the dataclass" principle, so a new field needs no
    code here.

    The flags use hyphens on the command line but argparse stores
    them with underscores (argparse normalizes ``--foo-bar`` to
    ``args.foo_bar``), which is exactly the field name. No
    conversion needed.
    """
    overrides: dict[str, Any] = {}
    for f in dataclasses.fields(DetectorConfig):
        value = getattr(args, f.name, None)
        if value is not None:
            overrides[f.name] = value
    return DetectorConfig.from_overrides(**overrides)


# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------


def _print_stats(stats: CaptureStats) -> None:
    """Print ``CaptureStats`` as human-readable multi-line output.

    Format is deliberately verbose — one line per field — because the
    human-readable mode is for a person reading a terminal, not for a
    script. The ``--json`` flag (not implemented in this version) is the
    machine-readable path. Keeping the human format simple and
    complete is more useful than a compact one-line summary that
    hides the ``packets_by_proto`` breakdown.

    The proto breakdown is sorted by key so the output is stable
    across runs (dict iteration order is insertion order, and
    insertion order is an implementation detail of ``_new_stats``).
    """
    print(f"stop_reason: {stats.stop_reason}")
    print(f"packets seen: {stats.packets_seen}")
    print(f"packets observed: {stats.packets_observed}")
    print(f"packets skipped: {stats.packets_skipped}")
    print(f"alerts written: {stats.alerts_written}")
    # events_written is zero unless the run was started with
    # --record-events. Printing it unconditionally is honest: a reader
    # who sees "events recorded: 0" knows forensic capture was off,
    # rather than wondering whether the feature ran and found nothing.
    print(f"events recorded: {stats.events_written}")
    print("packets by proto:")
    for key in sorted(stats.packets_by_proto):
        print(f"  {key}: {stats.packets_by_proto[key]}")


def _print_alert_row(row_num: int, alert: Any) -> None:
    """Print one alert as a fixed-width line.

    Columns: timestamp, detector, severity, src_ip, summary. The
    summary is last because it's the variable-width part. A
    ``detail_json`` preview is truncated to keep the line readable;
    the full JSON is available via the dashboard or direct SQL.

    Using ``!s`` format (default str) not ``!r`` because this is for
    humans; the raw repr is for debugging.
    """
    ts = format_ts(alert.timestamp)
    print(
        f"{row_num:>3}  {ts}  {alert.detector:<12}  "
        f"{alert.severity:<6}  {alert.src_ip:<15}  {alert.summary}"
    )


def _print_event_row(row_num: int, event: Any) -> None:
    """Print one observation row as a fixed-width line.

    Columns: timestamp, proto, kind, src_ip, dst_ip:dst_port. This is
    the forensic view — the raw packet metadata that produced the
    alerts — so it shows the connection tuple an analyst pivots on,
    not a human summary. Mirrors ``_print_alert_row``'s formatting so
    the two tables read consistently in the same terminal.
    """
    ts = format_ts(event.timestamp)
    dst = f"{event.dst_ip}:{event.dst_port}"
    print(
        f"{row_num:>4}  {ts}  {event.proto:<4}  {event.event_kind:<6}  "
        f"{event.src_ip:<15}  {dst}"
    )


# ---------------------------------------------------------------------------
# Subcommand implementations
# ---------------------------------------------------------------------------


def _cmd_capture(args: argparse.Namespace) -> int:
    """``capture`` — live capture. See module docstring for exit codes."""
    config = _config_from_args(args)
    try:
        with AlertStore(args.db) as store:
            stats = run_capture(
                iface=args.iface,
                config=config,
                store=store,
                bpf_filter=args.filter,
                stop_after_packets=args.stop_after_packets,
                stop_after_seconds=args.stop_after_seconds,
                record_events=args.record_events,
            )
    except CaptureError as e:
        print(f"[error] {e}", file=sys.stderr)
        return _EXIT_USAGE
    except ValueError as e:
        # Config validation errors surface here; they are usage errors.
        print(f"[error] {e}", file=sys.stderr)
        return _EXIT_USAGE
    _print_stats(stats)
    # A capture that ended due to interface_error is "ran but negative"
    # — the capture stopped for a reason that wasn't a user request.
    # Everything else (packet_limit, duration, interrupted) is a
    # clean stop.
    return _EXIT_NEGATIVE if stats.stop_reason == "interface_error" else _EXIT_OK


def _cmd_replay(args: argparse.Namespace) -> int:
    """``replay`` — pcap replay. See module docstring for exit codes."""
    config = _config_from_args(args)
    try:
        with AlertStore(args.db) as store:
            stats = run_pcap(
                path=args.pcap,
                config=config,
                store=store,
                bpf_filter=args.filter,
                stop_after_packets=args.stop_after_packets,
                record_events=args.record_events,
            )
    except FileNotFoundError as e:
        print(f"[error] {e}", file=sys.stderr)
        return _EXIT_USAGE
    except (CaptureError, ValueError) as e:
        print(f"[error] {e}", file=sys.stderr)
        return _EXIT_USAGE
    _print_stats(stats)
    # A pcap replay with zero observations is "ran but negative" —
    # the file was read but produced nothing for the detectors. This
    # is the empty-input guard carried into the exit code, so a
    # script can tell "file had no usable traffic" from "file read
    # fine, no alerts" (both exit 1 but different messages; the
    # message is the discriminator).
    return _EXIT_NEGATIVE if stats.packets_observed == 0 else _EXIT_OK


def _cmd_alerts(args: argparse.Namespace) -> int:
    """``alerts`` — dump recent alerts. Always exits 0 on success."""
    try:
        with AlertStore(args.db) as store:
            rows = store.recent_alerts(limit=args.limit)
    except FileNotFoundError as e:
        # AlertStore.open() does not raise FileNotFoundError; SQLite
        # creates the file. But if the *path* is invalid (e.g. a
        # directory), sqlite3 raises OperationalError, which we want
        # to surface as usage rather than traceback.
        print(f"[error] {e}", file=sys.stderr)
        return _EXIT_USAGE
    except (ValueError, RuntimeError) as e:
        print(f"[error] {e}", file=sys.stderr)
        return _EXIT_USAGE
    except Exception as e:  # noqa: BLE001 - deliberate: a bad DB path becomes a clean error, not a traceback
        # sqlite3.OperationalError is a subclass of Exception; catching
        # broadly here is deliberate because the dashboard/store
        # surface is small and a traceback from "wrong DB path" is
        # worse UX than a one-line error. The catch is scoped to the
        # alerts subcommand; other subcommands still let genuine bugs
        # traceback.
        print(f"[error] could not read database {args.db!r}: {e}", file=sys.stderr)
        return _EXIT_USAGE

    if not rows:
        # No alerts is a normal empty result. Exit 0 per the module
        # docstring's deliberate exception to the convention.
        print(f"No alerts in {args.db}.")
        return _EXIT_OK

    # Print header, then rows. Header makes the fixed-width columns
    # interpretable without opening the README.
    print(f"{'#':>3}  {'timestamp':<19}  {'detector':<12}  {'sev':<6}  {'src_ip':<15}  summary")
    print("-" * 100)
    for i, alert in enumerate(rows, start=1):
        _print_alert_row(i, alert)
    print(f"\n{len(rows)} alert(s).")
    return _EXIT_OK


def _cmd_events(args: argparse.Namespace) -> int:
    """``events`` — dump recorded observations. Always exits 0 on success.

    This is the forensic-pivot command. Given an alert's source IP
    (from the ``alerts`` subcommand or the dashboard), an analyst runs
    ``events --src-ip <ip>`` to see the raw packet metadata that
    source produced — the "what traffic led to this alert?" question
    the ``events`` table exists to answer. With no ``--src-ip`` it
    dumps the most recent observations across all sources.

    Exits 0 even when empty, for the same reason as ``alerts``: an
    empty events table (recording was off, or nothing matched the
    filter) is a normal result, not an error. The common reason for
    "no events" is that the capture/replay ran without
    ``--record-events``; the empty-result message says so, because a
    user who expected rows and got none most often forgot the flag.
    """
    try:
        with AlertStore(args.db) as store:
            rows = store.recent_events(limit=args.limit, src_ip=args.src_ip)
    except (ValueError, RuntimeError) as e:
        print(f"[error] {e}", file=sys.stderr)
        return _EXIT_USAGE
    except Exception as e:  # noqa: BLE001 - deliberate: a bad DB path becomes a clean error, not a traceback
        # Same broad catch as _cmd_alerts: a bad DB path should be a
        # one-line error, not a traceback. Scoped to this subcommand.
        print(f"[error] could not read database {args.db!r}: {e}", file=sys.stderr)
        return _EXIT_USAGE

    if not rows:
        scope = f" for src_ip {args.src_ip}" if args.src_ip else ""
        print(
            f"No events{scope} in {args.db}. "
            f"(Was the capture/replay run with --record-events?)"
        )
        return _EXIT_OK

    print(f"{'#':>4}  {'timestamp':<19}  {'prot':<4}  {'kind':<6}  {'src_ip':<15}  dst")
    print("-" * 80)
    for i, event in enumerate(rows, start=1):
        _print_event_row(i, event)
    print(f"\n{len(rows)} event(s).")
    return _EXIT_OK


def _cmd_dashboard(args: argparse.Namespace) -> int:
    """``dashboard`` — start the Flask app. Blocks until Ctrl-C."""
    # Local import: dashboard imports Flask, which is a runtime dep
    # but not needed by capture/replay/alerts. Importing it only
    # here keeps the other subcommands' startup light and means a
    # machine without Flask can still use capture/replay/alerts.
    from .dashboard import create_app  # noqa: PLC0415

    try:
        app = create_app(args.db)
        app.run(host=args.host, port=args.port, debug=False)
    except KeyboardInterrupt:
        # Flask's dev server handles Ctrl-C internally and returns;
        # this is defensive in case a future Flask version propagates.
        return _EXIT_OK
    except Exception as e:  # noqa: BLE001 - deliberate: a bad DB path becomes a clean error, not a traceback
        print(f"[error] could not start dashboard: {e}", file=sys.stderr)
        return _EXIT_USAGE
    return _EXIT_OK


def _cmd_init(args: argparse.Namespace) -> int:
    """``init`` — create an empty database with the schema."""
    try:
        with AlertStore(args.db):
            # Entering the context creates the schema via open().
            # We don't write anything; the point is to produce the
            # file with tables so a subsequent dashboard invocation
            # works.
            pass
    except Exception as e:  # noqa: BLE001 - deliberate: a bad DB path becomes a clean error, not a traceback
        print(f"[error] could not create database {args.db!r}: {e}", file=sys.stderr)
        return _EXIT_USAGE
    print(f"Initialized database at {args.db}")
    return _EXIT_OK


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    """Build the argparse tree.

    ``required=True`` on the subparser so that running the module
    with no args exits 2 (usage error). The alternative — print help
    and exit 0 — is friendlier but tells the caller "nothing to do"
    with a success code, which is wrong: with no args, the tool did
    nothing, and that is not success. A user who wants help types
    ``--help``; a script that forgot to pass a subcommand gets a
    non-zero code.

    Note that ``required=True`` on the subparser means argparse
    raises ``SystemExit(2)`` on a missing subcommand — it does not
    return. See the module docstring's "second mechanism detail" for
    why this is documented and not "fixed."
    """
    parser = argparse.ArgumentParser(
        prog="intrusion-detection",
        description=(
            "Passive network intrusion detection. Observe traffic on "
            "an interface or replay a pcap, alert on port scans, "
            "connection-rate brute force, and traffic spikes, store "
            "alerts in SQLite, and view them via a Flask dashboard. "
            "See SECURITY.md for authorized-use policy."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    # -- capture --
    p_capture = sub.add_parser(
        "capture",
        help="capture live traffic on an interface",
        description=(
            "Requires elevation on Windows (Npcap) and CAP_NET_RAW "
            "on Linux. Ctrl-C stops cleanly and prints stats."
        ),
    )
    p_capture.add_argument("--iface", default=None, help="interface name (default: scapy's choice)")
    p_capture.add_argument(
        "--db", default=_DEFAULT_DB,
        help=f"SQLite database path (default: {_DEFAULT_DB})",
    )
    p_capture.add_argument(
        "--filter", default=None,
        help="BPF filter (libpcap syntax, e.g. 'tcp port 22')",
    )
    p_capture.add_argument(
        "--stop-after-packets", type=int, default=None,
        help="stop after N packets",
    )
    p_capture.add_argument(
        "--stop-after-seconds", type=float, default=None,
        help="stop after N seconds",
    )
    p_capture.add_argument(
        "--record-events",
        action="store_true",
        help=(
            "persist every observation to the events table for forensic "
            "context (off by default; adds a per-packet write cost)"
        ),
    )
    _add_config_flags(p_capture)
    p_capture.set_defaults(func=_cmd_capture)

    # -- replay --
    p_replay = sub.add_parser(
        "replay",
        help="replay a pcap file through the detectors",
        description="Does not require elevation. Reads a pcap, applies detectors, writes alerts.",
    )
    p_replay.add_argument("--pcap", required=True, help="path to a .pcap or .pcapng file")
    p_replay.add_argument(
        "--db", default=_DEFAULT_DB,
        help=f"SQLite database path (default: {_DEFAULT_DB})",
    )
    p_replay.add_argument("--filter", default=None, help="BPF filter (libpcap syntax)")
    p_replay.add_argument(
        "--stop-after-packets", type=int, default=None,
        help="stop after N packets",
    )
    p_replay.add_argument(
        "--record-events",
        action="store_true",
        help=(
            "persist every observation to the events table for forensic "
            "context (off by default; enables the `events` subcommand "
            "and the dashboard's event view)"
        ),
    )
    _add_config_flags(p_replay)
    p_replay.set_defaults(func=_cmd_replay)

    # -- alerts --
    p_alerts = sub.add_parser(
        "alerts",
        help="print recent alerts from the database",
        description="Always exits 0 on a successful read, even if there are no alerts.",
    )
    p_alerts.add_argument(
        "--db", default=_DEFAULT_DB,
        help=f"SQLite database path (default: {_DEFAULT_DB})",
    )
    p_alerts.add_argument("--limit", type=int, default=50, help="max rows to print (default: 50)")
    p_alerts.set_defaults(func=_cmd_alerts)

    # -- events --
    p_events = sub.add_parser(
        "events",
        help="print recorded observations (forensic context for alerts)",
        description=(
            "Dumps rows from the events table, most recent first. Rows "
            "exist only for captures/replays run with --record-events. "
            "Filter by --src-ip to see the traffic a given source "
            "produced. Always exits 0 on a successful read."
        ),
    )
    p_events.add_argument(
        "--db", default=_DEFAULT_DB,
        help=f"SQLite database path (default: {_DEFAULT_DB})",
    )
    p_events.add_argument("--limit", type=int, default=50, help="max rows to print (default: 50)")
    p_events.add_argument("--src-ip", default=None, help="only show events from this source IP")
    p_events.set_defaults(func=_cmd_events)

    # -- dashboard --
    p_dash = sub.add_parser(
        "dashboard",
        help="start the read-only Flask dashboard",
        description="Reads the alerts database and serves HTML + JSON. Ctrl-C to stop.",
    )
    p_dash.add_argument(
        "--db", default=_DEFAULT_DB,
        help=f"SQLite database path (default: {_DEFAULT_DB})",
    )
    p_dash.add_argument("--host", default="127.0.0.1", help="bind host (default: 127.0.0.1)")
    p_dash.add_argument("--port", type=int, default=5000, help="bind port (default: 5000)")
    p_dash.set_defaults(func=_cmd_dashboard)

    # -- init --
    p_init = sub.add_parser(
        "init",
        help="create an empty alerts database and exit",
        description=(
            "Creates the schema so the dashboard can be started "
            "before any capture has run."
        ),
    )
    p_init.add_argument(
        "--db", default=_DEFAULT_DB,
        help=f"SQLite database path (default: {_DEFAULT_DB})",
    )
    p_init.set_defaults(func=_cmd_init)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point. Returns the exit code; ``sys.exit(main())`` at the bottom.

    ``argv=None`` means "use sys.argv[1:]." Tests call ``main(["replay",
    ...])`` to invoke the CLI without spawning a subprocess. This is
    the standard argparse contract; the indirection is what makes the
    CLI testable.

    Parse errors from argparse (missing subcommand, unknown flag) do
    **not** go through this function's return path — argparse raises
    ``SystemExit(2)``. See the module docstring. The ``except
    KeyboardInterrupt`` below handles a Ctrl-C that escapes a
    subcommand's own handling; it is separate from the argparse case.
    """
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        # A Ctrl-C that escapes a subcommand's own handling is still
        # a clean stop, not an error. This is the outer guard; the
        # capture subcommands catch KeyboardInterrupt internally and
        # return 0, so this branch is for future subcommands.
        print("\n[interrupted]", file=sys.stderr)
        return _EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
