"""SQLite alert and event storage.

Two tables, one job each:

- ``alerts``: one row per detector firing. This is the product. The
  dashboard reads it, the ``alerts`` CLI subcommand dumps it, and it is
  what a human reviews after the fact.

- ``events``: a *tailored, minimal* row per observation that fed a
  detector decision. Deliberately not "every packet" and deliberately
  not "the raw packet." Columns are constrained to
  ``(timestamp, src_ip, dst_ip, dst_port, proto, event_kind)`` —
  no payload, no flags, no hostnames. The reason this table exists at
  all is to answer "what traffic produced this alert?" after the fact,
  which is the question a reviewer asks when they see an alert and
  want to know if it's a false positive. The reason it is minimal is
  the same reason SECURITY.md commits to metadata-only: storing more
  than the detectors need is a privacy liability and an invitation to
  scope creep. Adding a column here is a security-relevant change and
  should be justified in SECURITY.md, not just in a commit message.

What this module deliberately does *not* do:

- It does not persist detector rolling-window state. Detector state
  (per-source counters, cooldown timers) lives in memory and is lost
  on restart. This is a real limitation: a tool restarted every minute
  would never accumulate enough state to fire a threshold. The reason
  is that the windows are seconds-to-minutes, so a restart loses at
  most one window of detection, and persisting hot-path state to
  SQLite on every packet would dominate the runtime cost of the tool.
  If you need restart-survivability, the right fix is a separate
  process with a longer-lived state store (Redis, or a WAL-mode SQLite
  table written on a timer, not per-packet), which is out of scope.

- It does not implement retention or expiry. ``alerts`` and ``events``
  grow without bound until the database is deleted or pruned by the
  operator. Documented in SECURITY.md.

- It does not implement schema migrations. The schema is created with
  ``CREATE TABLE IF NOT EXISTS``. If a future version adds a column or
  a constraint, a database created by an older version will **not**
  pick up the change — ``IF NOT EXISTS`` skips the entire ``CREATE``
  when the table already exists. The honest workaround until a real
  migration mechanism exists is: delete the old ``.db`` file and let
  ``open()`` recreate it. This is a real limitation and it is stated
  here rather than glossed over. When the first schema change ships,
  add a ``schema_version`` table and a migration path in the same
  commit as the change.

Concurrency model: the intended deployment is two processes — a
``capture``/``replay`` process writing alerts, and a ``dashboard``
process reading them. SQLite's default rollback journal would block
the reader while the writer holds a transaction. We enable WAL mode
(``PRAGMA journal_mode=WAL``) and a busy timeout so the dashboard can
read a snapshot while the capture process writes. The tradeoff: WAL
adds ``-wal`` and ``-shm`` files next to the database (ignored in
``.gitignore``), and it is only safe on filesystems with working
shared-memory semantics — not on some network filesystems. That is
an acceptable tradeoff for a local-only tool, and it is documented
so nobody runs it against a database on an SMB share and is surprised.

Type enforcement (three layers, each doing what the one below cannot):

1. **Value-object constructors** (``Alert.__post_init__`` and
   ``EventRow.__post_init__``) check the *Python* type of every field
   and raise ``TypeError`` on a wrong-typed value. This is the earliest
   and strictest layer. It rejects ``dst_port="22"`` (a coercible
   string), ``dst_port=True`` (a ``bool`` masquerading as ``int``),
   and ``detail_json={"count": 5}`` (a dict the caller forgot to
   ``json.dumps``). None of these would be rejected by SQLite, which
   coerces or stores them.

2. **``STRICT`` tables** reject values that SQLite *cannot* coerce to
   the column's declared type — e.g. ``"not a port"`` into an INTEGER
   column. What they do **not** do is reject *coercible* values:
   ``"22"`` is coerced to INTEGER 22 and accepted, because SQLite's
   type affinity runs before the ``STRICT`` check. This is documented
   SQLite behavior, verified by a probe against the STRICT tables: a row with
   ``dst_port="22"`` was written successfully to a ``STRICT`` table.
   That is why layer 1 exists.

3. **``typeof(col) = '...'`` CHECK constraints** fire on the *stored*
   type. They are the last line of defense against a path that bypasses
   the value objects (e.g. direct SQL). In normal use they never fire,
   because layer 1 has already rejected the bad value; their value is
   in the "someone ran INSERT directly" scenario, and in making the
   schema self-documenting.

The cost of layer 1 is a few ``isinstance`` checks per construction
and a small per-construction overhead. For value objects created once
per alert (and a few per event), that is negligible. The benefit is
that a type error fails where the value is created, with a message
naming the field, rather than as a ``sqlite3.IntegrityError`` later
with a message naming a column.

The ``transaction()`` method is public (not ``_transaction``) because
it is a legitimate primitive: a future batch-write that is not one of
the two ``write_*`` methods (e.g. "write alerts and their supporting
events atomically") would use it directly, and the tests exercise it
directly to pin the rollback guarantee independent of the value-object
layer. Keeping it private would force either a private-API test
coupling or a monkeypatch in the test; both are worse than one more
public method with a clear docstring.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

# Column choices, justified:
#
#   id              — INTEGER PRIMARY KEY AUTOINCREMENT. Autoincrement
#                     is not strictly needed (rowid alone would work) but
#                     explicit AUTOINCREMENT guarantees monotonic ids
#                     across deletes, which the dashboard uses for
#                     "new alerts since id N" polling. Cost: a small
#                     sqlite_sequence table. Worth it.
#
#   timestamp       — REAL (Unix epoch seconds, float). Matches
#                     PacketObservation.timestamp. Storing ISO strings
#                     would be human-friendly but every comparison
#                     ("last 5 minutes") would parse. REAL keeps
#                     range queries cheap. Formatting to display
#                     happens in the dashboard and the CLI.
#
#   detector        — TEXT. Detector name (e.g. "port_scan"). Not a
#                     CHECK constraint list: adding a detector should
#                     not require a schema migration. The tradeoff is
#                     that a typo'd detector name in a test would be
#                     silently accepted; the test that names the
#                     detector is the guard against that.
#
#   src_ip, dst_ip  — TEXT. Same rationale as the observation
#                     dataclass (dict keys, equality). Exception:
#                     the global spike detector writes the sentinel
#                     "__global__" to src_ip, because that detector
#                     has no single source but the column is NOT
#                     NULL. Queries that group by src_ip must treat
#                     "__global__" as its own bucket; queries that
#                     assume src_ip is a real IP must exclude it.
#                     See detectors/global_spike.py for the full
#                     rationale on why a sentinel and not NULL.
#
#   severity        — TEXT ("low"|"medium"|"high"). A three-level scale
#                     rather than a numeric score: a numeric score
#                     implies a precision we don't have (there is no
#                     scoring model behind it), and it invites
#                     "threshold tuning" that isn't actually happening.
#                     Three buckets are honest about being heuristic.
#
#   summary         — TEXT. One human-readable line. Rendered in the
#                     dashboard table and the CLI dump. Kept short
#                     deliberately: the dashboard has limited space,
#                     and a long summary means the table has to
#                     truncate it anyway.
#
#   detail_json     — TEXT. Detector-specific evidence (counts, window,
#                     sample destination ports). JSON rather than
#                     columns because the shape is detector-specific
#                     and we do not want a table with 30 nullable
#                     columns. Tradeoff: not directly queryable in SQL
#                     without json_extract; for a project the
#                     dashboard does the parsing in Python, which is
#                     fine. If a future feature needs SQL-level
#                     querying of detail, sqlite's JSON1 extension is
#                     available in the bundled build.
#
# The events table deliberately has NO id column: events are written in
# batches and are never fetched by id, only by (time range) or
# (src_ip, time range). Omitting the id saves an index and a column.
# We also do not foreign-key alerts→events: an alert references a
# time window, not a specific event, and a foreign key would force the
# alert writer to know event rowids, coupling the two insert paths
# for no benefit.

_ALERTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp    REAL    NOT NULL CHECK (typeof(timestamp) = 'real'),
    detector     TEXT    NOT NULL CHECK (typeof(detector) = 'text'),
    src_ip       TEXT    NOT NULL CHECK (typeof(src_ip) = 'text'),
    dst_ip       TEXT             CHECK (dst_ip IS NULL OR typeof(dst_ip) = 'text'),
    severity     TEXT    NOT NULL CHECK (severity IN ('low', 'medium', 'high')),
    summary      TEXT    NOT NULL CHECK (typeof(summary) = 'text'),
    detail_json  TEXT    NOT NULL DEFAULT '{}' CHECK (typeof(detail_json) = 'text')
) STRICT;
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_detector  ON alerts (detector);
CREATE INDEX IF NOT EXISTS idx_alerts_src_ip    ON alerts (src_ip);
"""

_EVENTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    timestamp    REAL    NOT NULL CHECK (typeof(timestamp) = 'real'),
    src_ip       TEXT    NOT NULL CHECK (typeof(src_ip) = 'text'),
    dst_ip       TEXT    NOT NULL CHECK (typeof(dst_ip) = 'text'),
    dst_port     INTEGER NOT NULL CHECK (typeof(dst_port) = 'integer'),
    proto        TEXT    NOT NULL CHECK (typeof(proto) = 'text'),
    event_kind   TEXT    NOT NULL CHECK (typeof(event_kind) = 'text')
) STRICT;
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_src_ip    ON events (src_ip);
"""


# ---------------------------------------------------------------------------
# Type-checking helpers (used by __post_init__)
# ---------------------------------------------------------------------------

_ALLOWED_SEVERITIES: frozenset[str] = frozenset({"low", "medium", "high"})


def _require_str(field: str, value: object) -> None:
    """Raise ``TypeError`` unless ``value`` is a ``str``.

    ``bool`` is a subclass of ``int``, not ``str``, so no special
    handling is needed here — a bool is not a str.
    """
    if not isinstance(value, str):
        raise TypeError(
            f"{field} must be str, got {type(value).__name__}: {value!r}"
        )


def _require_optional_str(field: str, value: object) -> None:
    """Raise ``TypeError`` unless ``value`` is a ``str`` or ``None``.

    Used for fields where ``None`` is a documented "not applicable"
    (``Alert.dst_ip``). A non-None, non-str value is rejected with a
    message naming the field.
    """
    if value is not None and not isinstance(value, str):
        raise TypeError(
            f"{field} must be str or None, got {type(value).__name__}: {value!r}"
        )


def _require_int(field: str, value: object) -> None:
    """Raise ``TypeError`` unless ``value`` is an ``int`` and not a ``bool``.

    The ``bool`` exclusion is deliberate: ``isinstance(True, int)`` is
    ``True`` in Python, so ``dst_port=True`` would slip through a naive
    ``isinstance(value, int)`` check and be stored as ``1``. A port of
    ``True`` is not a port; it is a bug in the caller. Rejecting it
    here is the earliest place to catch that bug.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(
            f"{field} must be int (not bool), got {type(value).__name__}: {value!r}"
        )


def _require_real(field: str, value: object) -> None:
    """Raise ``TypeError`` unless ``value`` is an ``int`` or ``float``, not ``bool``.

    Accepting ``int`` for a timestamp is deliberate: the column is
    REAL and SQLite coerces ``1`` to ``1.0``, so ``timestamp=1`` is
    a meaningful value ("epoch second 1"). Rejecting ``int`` would be
    stricter than the schema and would surprise a caller who wrote
    ``timestamp=1700000000`` (an int literal, not a float).
    ``bool`` is rejected for the same reason as in ``_require_int``:
    ``timestamp=True`` is not "epoch second 1", it is a bug.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(
            f"{field} must be int or float (not bool), got {type(value).__name__}: {value!r}"
        )


# ---------------------------------------------------------------------------
# Value objects
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Alert:
    """A detector's output, ready to be written to the store.

    Kept as a plain dataclass here rather than in a separate ``alerts.py``
    module because (a) it is the only consumer of the ``AlertStore``
    write path, and (b) putting it next to the schema keeps the
    schema/mapping in one file. If a second consumer appears (e.g. a
    streaming output, a webhook), *then* split it out — the move is
    mechanical because there is exactly one definition.

    ``__post_init__`` validates field *types* (not values — the
    ``severity`` membership check is also here because a wrong value
    at construction is a bug in the caller, and catching it at the
    constructor names the field). Type validation is the earliest
    layer of the three described in the module docstring; see there
    for why SQLite's ``STRICT`` is not enough on its own.
    """

    timestamp: float
    detector: str
    src_ip: str
    dst_ip: str | None
    severity: str  # "low" | "medium" | "high"
    summary: str
    detail_json: str = "{}"

    def __post_init__(self) -> None:
        _require_real("Alert.timestamp", self.timestamp)
        _require_str("Alert.detector", self.detector)
        _require_str("Alert.src_ip", self.src_ip)
        _require_optional_str("Alert.dst_ip", self.dst_ip)
        _require_str("Alert.severity", self.severity)
        if self.severity not in _ALLOWED_SEVERITIES:
            raise ValueError(
                f"Alert.severity must be one of {sorted(_ALLOWED_SEVERITIES)}, "
                f"got {self.severity!r}"
            )
        _require_str("Alert.summary", self.summary)
        _require_str("Alert.detail_json", self.detail_json)


@dataclass(frozen=True, slots=True)
class EventRow:
    """One row for the ``events`` table.

    Defined after ``AlertStore`` rather than before for narrative
    reasons (the store is the important thing; events are supporting
    cast). Re-exported via ``__all__`` so import order does not matter
    to callers.

    ``__post_init__`` validates types and rejects ``bool`` for the
    integer field — see ``Alert``'s docstring and the module docstring's
    "Type enforcement" section for why the value-object layer exists
    on top of ``STRICT`` tables.
    """

    timestamp: float
    src_ip: str
    dst_ip: str
    dst_port: int
    proto: str
    event_kind: str

    def __post_init__(self) -> None:
        _require_real("EventRow.timestamp", self.timestamp)
        _require_str("EventRow.src_ip", self.src_ip)
        _require_str("EventRow.dst_ip", self.dst_ip)
        _require_int("EventRow.dst_port", self.dst_port)
        _require_str("EventRow.proto", self.proto)
        _require_str("EventRow.event_kind", self.event_kind)


# ---------------------------------------------------------------------------
# Store
# ---------------------------------------------------------------------------


class AlertStore:
    """Thin wrapper around a SQLite connection.

    Why a class and not module-level functions taking a ``Connection``:
    the connection lifecycle (WAL pragma, busy timeout, close) is state
    that must be set exactly once per connection and is easy to forget
    at a call site. A class makes ``with AlertStore(path) as store:``
    the obvious idiom and puts the pragmas in ``__enter__`` so they
    cannot be skipped. Cost: a little more ceremony than bare
    functions. Worth it given how easy it is to forget the pragmas.

    The class is **not** thread-safe. The intended deployment is one
    process per store (capture process, dashboard process). WAL mode
    makes *multi-process* concurrent access safe; *multi-thread*
    access within one process is not. If you need threaded writers,
    wrap each writer in its own ``AlertStore`` — separate connections
    are fine, sharing one is not.
    """

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        self._conn: sqlite3.Connection | None = None

    def __enter__(self) -> AlertStore:
        self.open()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    # -- lifecycle --------------------------------------------------------

    def open(self) -> None:
        """Open the database, create schema, set pragmas.

        Idempotent: calling ``open()`` twice is a no-op after the first
        success. That makes ``with AlertStore(...) as s: s.open()``
        harmless and lets tests construct-then-enter without special-
        casing. The alternative (raise on double-open) catches misuse
        but is more annoying than useful for a tool whose main entry
        points are the CLI (one open per process).
        """
        if self._conn is not None:
            return
        # ``check_same_thread=False`` would be needed for threaded use;
        # we do not set it, so a bug that shares a connection across
        # threads raises loudly instead of racing silently.
        self._conn = sqlite3.connect(self._path)
        # WAL mode: readers do not block on the writer and vice versa.
        # See module docstring for the tradeoff (filesystem constraints).
        self._conn.execute("PRAGMA journal_mode=WAL")
        # 5 seconds: long enough for the dashboard's read to wait out
        # a capture-process write burst, short enough that a wedged
        # writer fails the reader with an OperationalError rather than
        # hanging forever.
        self._conn.execute("PRAGMA busy_timeout=5000")
        # Foreign keys off: no foreign keys in the schema. Left as
        # SQLite's default (off) but named here so a reader doesn't
        # wonder.
        self._conn.execute("PRAGMA foreign_keys=OFF")
        self._conn.executescript(_ALERTS_SCHEMA)
        self._conn.executescript(_EVENTS_SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        """Close the connection. Idempotent."""
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    # -- internal ---------------------------------------------------------

    @property
    def conn(self) -> sqlite3.Connection:
        """Return the open connection, raising if not opened.

        We do not auto-open here: a caller that forgot ``open()`` has a
        lifecycle bug, and silently opening a connection hides it. The
        error message says exactly what to do.
        """
        if self._conn is None:
            raise RuntimeError(
                "AlertStore is not open; use `with AlertStore(...)` or call open() first"
            )
        return self._conn

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Commit-on-success, rollback-on-exception transaction.

        Used internally by every write path so that a partial batch
        (e.g. 3 of 5 events inserted, then a constraint error) does
        not leave the database in a state that looks like the
        detector produced 3 events when it actually produced 5. Also
        public API: a future caller that wants to write alerts and
        their supporting events atomically, outside the two
        ``write_*`` methods, should use this rather than managing
        ``BEGIN``/``COMMIT``/``ROLLBACK`` by hand.

        The cost of making it public is one more name on the API
        surface. The benefit is that the transactional guarantee is
        a first-class, testable operation instead of a private
        implementation detail the tests have to reach into.

        The context manager does not start a transaction explicitly;
        SQLite's default isolation auto-begins on the first statement
        in a connection. That means a caller who uses this context
        manager *inside* another transaction will get nested
        semantics that depend on SQLite's savepoint behavior — this
        method is not designed for nesting, and a caller who needs
        nesting should use ``SAVEPOINT`` directly. Documented here
        so a future caller doesn't assume more than the method
        provides.
        """
        conn = self.conn
        try:
            yield conn
        except Exception:
            conn.rollback()
            raise
        else:
            conn.commit()

    # -- writes -----------------------------------------------------------

    def write_alert(self, alert: Alert) -> int:
        """Insert one alert, return its new rowid.

        Returning the id is useful for the CLI's ``--quiet`` mode (print
        the id, exit 0) and for tests that want to look the row up.

        Type validation is not performed here because ``Alert``'s
        ``__post_init__`` already rejected wrong-typed fields at
        construction — a valid ``Alert`` object is the precondition,
        and re-checking would be the "two places to enforce" trap.
        """
        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO alerts
                    (timestamp, detector, src_ip, dst_ip, severity, summary, detail_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.timestamp,
                    alert.detector,
                    alert.src_ip,
                    alert.dst_ip,
                    alert.severity,
                    alert.summary,
                    alert.detail_json,
                ),
            )
            rowid = cur.lastrowid
            assert rowid is not None  # INSERT always produces one
            return rowid

    def write_events(self, events: Sequence[EventRow]) -> None:
        """Insert a batch of events in one transaction.

        Batched because detectors produce bursts: a port scan produces
        dozens of events in a second. One ``executemany`` per batch is
        an order of magnitude faster than per-row commits and — more
        importantly — atomic, so the dashboard never sees a partial
        batch.

        Same precondition as ``write_alert``: every ``EventRow`` was
        validated at construction, so no per-row type check here.
        """
        if not events:
            return
        with self.transaction() as conn:
            conn.executemany(
                """
                INSERT INTO events
                    (timestamp, src_ip, dst_ip, dst_port, proto, event_kind)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (e.timestamp, e.src_ip, e.dst_ip, e.dst_port, e.proto, e.event_kind)
                    for e in events
                ],
            )

    # -- reads ------------------------------------------------------------

    def recent_alerts(self, limit: int = 100) -> list[Alert]:
        """Return the most recent ``limit`` alerts, newest first.

        Reads use the ``idx_alerts_timestamp`` index; on a fresh database
        with a handful of alerts this is irrelevant, but the index costs
        one line in the schema and prevents a "why did the dashboard
        hang after a week of running" moment later.
        """
        if limit <= 0:
            raise ValueError(f"limit must be > 0, got {limit!r}")
        rows = self.conn.execute(
            """
            SELECT timestamp, detector, src_ip, dst_ip, severity, summary, detail_json
            FROM alerts
            ORDER BY timestamp DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [
            Alert(
                timestamp=r[0],
                detector=r[1],
                src_ip=r[2],
                dst_ip=r[3],
                severity=r[4],
                summary=r[5],
                detail_json=r[6],
            )
            for r in rows
        ]

    def count_alerts(self) -> int:
        """Total alert count. Used by the dashboard header and the CLI."""
        (n,) = self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()
        return int(n)

    def recent_events(self, limit: int = 100, src_ip: str | None = None) -> list[EventRow]:
        """Return the most recent ``limit`` events, newest first.

        ``src_ip`` optionally filters to one source — the analyst's
        "show me what this host did" pivot after seeing an alert. The
        filter uses the ``idx_events_src_ip`` index; without it the
        query is a timestamp-ordered scan, which the
        ``idx_events_timestamp`` index serves.

        Returns ``EventRow`` value objects, reconstructed from the
        stored columns, for the same reason ``recent_alerts`` returns
        ``Alert`` objects: the read model and the write model are the
        same types, so a caller never has to know the column order.
        """
        if limit <= 0:
            raise ValueError(f"limit must be > 0, got {limit!r}")
        if src_ip is None:
            rows = self.conn.execute(
                """
                SELECT timestamp, src_ip, dst_ip, dst_port, proto, event_kind
                FROM events
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                """
                SELECT timestamp, src_ip, dst_ip, dst_port, proto, event_kind
                FROM events
                WHERE src_ip = ?
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (src_ip, limit),
            ).fetchall()
        return [
            EventRow(
                timestamp=r[0],
                src_ip=r[1],
                dst_ip=r[2],
                dst_port=r[3],
                proto=r[4],
                event_kind=r[5],
            )
            for r in rows
        ]

    def count_events(self) -> int:
        """Total event count. 0 unless a capture ran with event recording on."""
        (n,) = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()
        return int(n)


__all__ = ["Alert", "AlertStore", "EventRow"]


def format_ts(ts: float) -> str:
    """Format a POSIX float as an ISO-8601 UTC string.

    Lives in ``store.py`` rather than a ``util.py`` because it is only
    used by the store's callers (dashboard, CLI) to render timestamps
    that came out of the store. If a second independent consumer
    appears, move it — the move is mechanical. Doing it now would be
    a one-function module, which is worse than a short section in an
    existing one.
    """
    return datetime.fromtimestamp(ts, tz=UTC).isoformat(timespec="seconds")
