"""Tests for ``intrusionDetection.store``.

``store.py`` has the most surface of any module in the project, and
the tests reflect that: it opens/closes a SQLite connection, creates
a schema, writes two kinds of rows in transactions, reads them back,
and enforces type constraints. Each of those is a separate behavior
and each gets its own test.

Type enforcement is tested at three layers, matching the three layers
in ``store.py``: the value-object ``__post_init__`` methods, the
``STRICT`` tables, and the ``typeof`` CHECK constraints. Each layer
has its own tests because each layer catches a different category of
wrong input — see the ``store.py`` module docstring.

The transactional guarantee is tested at the *transaction* layer
(``AlertStore.transaction()``), not through ``write_events``, because
the value-object layer now rejects every bad input that ``write_events``
could have failed on. A test that wanted to exercise rollback via
``write_events`` would have to construct an invalid ``EventRow`` —
which is impossible by design. Direct ``sqlite3`` inserts inside a
``transaction()`` context are the way to reach the store-level failure
without pre-empting it at the value-object layer.

The file is organized in the same order as the module: lifecycle,
writes, reads, schema constraints, transactions, WAL/pragmas,
``STRICT`` tables, value objects, and ``format_ts``.
"""

from __future__ import annotations

import sqlite3

import pytest

from intrusionDetection.store import (
    Alert,
    AlertStore,
    EventRow,
    format_ts,
)

# ---------------------------------------------------------------------------
# Lifecycle
# ---------------------------------------------------------------------------


def test_store_creates_schema_on_open(tmp_path):
    """``open()`` creates both tables and their indexes."""
    store = AlertStore(tmp_path / "alerts.db")
    store.open()
    try:
        tables = {
            row[0]
            for row in store.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        assert "alerts" in tables
        assert "events" in tables
        indexes = {
            row[0]
            for row in store.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index'"
            )
        }
        assert "idx_alerts_timestamp" in indexes
        assert "idx_alerts_detector" in indexes
        assert "idx_alerts_src_ip" in indexes
        assert "idx_events_timestamp" in indexes
        assert "idx_events_src_ip" in indexes
    finally:
        store.close()


def test_store_open_is_idempotent(tmp_path):
    """Calling ``open()`` twice is a no-op after the first success."""
    store = AlertStore(tmp_path / "alerts.db")
    store.open()
    try:
        conn1 = store.conn
        store.open()
        conn2 = store.conn
        assert conn1 is conn2
    finally:
        store.close()


def test_store_close_is_idempotent(tmp_path):
    """Calling ``close()`` twice does not raise."""
    store = AlertStore(tmp_path / "alerts.db")
    store.open()
    store.close()
    store.close()


def test_store_conn_raises_when_not_open(tmp_path):
    """Accessing ``.conn`` before ``open()`` raises ``RuntimeError``."""
    store = AlertStore(tmp_path / "alerts.db")
    with pytest.raises(RuntimeError) as excinfo:
        _ = store.conn
    assert "not open" in str(excinfo.value).lower()


def test_store_context_manager_closes_on_exit(tmp_path):
    """``with AlertStore(...)`` closes the connection on exit.

    Captures the raw ``sqlite3.Connection`` *before* the ``with``
    block exits, so after the block the closed connection can be
    probed directly (sqlite3 raises ``ProgrammingError`` on a closed
    connection).
    """
    with AlertStore(tmp_path / "alerts.db") as store:
        conn = store.conn
    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")


def test_store_context_manager_closes_on_exception(tmp_path):
    """``with AlertStore(...)`` closes the store even if the body raises.

    Probed on the ``AlertStore`` object, not the raw connection: after
    close, ``.conn`` raises the "not open" guard (the store has
    already discarded its connection reference), which is the correct
    post-close state.
    """
    store_ref = None
    with pytest.raises(RuntimeError), AlertStore(tmp_path / "alerts.db") as store:
        store_ref = store
        raise RuntimeError("boom")
    with pytest.raises(RuntimeError, match="not open"):
        _ = store_ref.conn
    assert store_ref._conn is None


# ---------------------------------------------------------------------------
# Writes
# ---------------------------------------------------------------------------


def test_write_alert_returns_rowid_and_persists(alerts_db):
    """``write_alert`` returns the new rowid and the row is readable."""
    rowid = alerts_db.write_alert(Alert(
        timestamp=1.5,
        detector="port_scan",
        src_ip="10.0.0.5",
        dst_ip=None,
        severity="high",
        summary="test",
    ))
    assert rowid == 1
    assert alerts_db.count_alerts() == 1


def test_write_alert_rowids_are_monotonic(alerts_db):
    """Successive writes return increasing rowids."""
    ids = [
        alerts_db.write_alert(Alert(
            timestamp=float(i),
            detector="t",
            src_ip="10.0.0.1",
            dst_ip=None,
            severity="low",
            summary="x",
        ))
        for i in range(5)
    ]
    assert ids == sorted(ids)
    assert len(set(ids)) == len(ids)


def test_write_alert_rejects_invalid_severity(alerts_db):
    """The ``severity`` value is rejected at the constructor, not the store.

    Pins the value-object layer: an invalid severity raises
    ``ValueError`` at ``Alert(...)`` construction, before the store is
    involved. The store never sees it.
    """
    with pytest.raises(ValueError) as excinfo:
        Alert(
            timestamp=1.0,
            detector="t",
            src_ip="10.0.0.1",
            dst_ip=None,
            severity="critical",
            summary="x",
        )
    assert "severity" in str(excinfo.value).lower()


def test_write_events_empty_batch_is_noop(alerts_db):
    """``write_events([])`` does nothing and does not raise."""
    alerts_db.write_events([])
    (n,) = alerts_db.conn.execute("SELECT COUNT(*) FROM events").fetchone()
    assert n == 0


def test_write_events_batch_persists_all(alerts_db):
    """A batch of events all land in one transaction."""
    events = [
        EventRow(timestamp=float(i), src_ip="10.0.0.1", dst_ip="10.0.0.2",
                 dst_port=22, proto="tcp", event_kind="syn")
        for i in range(3)
    ]
    alerts_db.write_events(events)
    (n,) = alerts_db.conn.execute("SELECT COUNT(*) FROM events").fetchone()
    assert n == 3


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------


def test_recent_alerts_returns_newest_first(seeded_store):
    """Alerts come back in descending timestamp order."""
    alerts = seeded_store.recent_alerts(limit=10)
    assert [a.timestamp for a in alerts] == [300.0, 200.0, 100.0]


def test_recent_alerts_respects_limit(seeded_store):
    """``limit`` caps the number of rows."""
    alerts = seeded_store.recent_alerts(limit=2)
    assert len(alerts) == 2
    assert alerts[0].timestamp == 300.0


def test_recent_alerts_rejects_nonpositive_limit(seeded_store):
    """A non-positive limit raises ``ValueError``."""
    with pytest.raises(ValueError) as excinfo:
        seeded_store.recent_alerts(limit=0)
    assert "limit" in str(excinfo.value).lower()
    with pytest.raises(ValueError):
        seeded_store.recent_alerts(limit=-1)


def test_recent_alerts_on_empty_store_returns_empty(alerts_db):
    """An empty database returns an empty list, not None."""
    assert alerts_db.recent_alerts() == []


def test_recent_alerts_round_trips_all_fields(alerts_db):
    """Every ``Alert`` field survives write + read back."""
    original = Alert(
        timestamp=1.5,
        detector="port_scan",
        src_ip="10.0.0.5",
        dst_ip="10.0.0.9",
        severity="high",
        summary="round trip",
        detail_json='{"count": 5}',
    )
    alerts_db.write_alert(original)
    read_back = alerts_db.recent_alerts(limit=1)[0]
    assert read_back == original


def test_recent_alerts_round_trips_null_dst_ip(alerts_db):
    """A NULL ``dst_ip`` reads back as ``None``, not empty string."""
    original = Alert(
        timestamp=1.0, detector="t", src_ip="10.0.0.1",
        dst_ip=None, severity="low", summary="x",
    )
    alerts_db.write_alert(original)
    assert alerts_db.recent_alerts(limit=1)[0].dst_ip is None


def test_count_alerts_on_empty_store(alerts_db):
    """``count_alerts`` returns 0 on a fresh database."""
    assert alerts_db.count_alerts() == 0


def test_count_alerts_after_writes(seeded_store):
    """``count_alerts`` reflects the actual number of rows."""
    assert seeded_store.count_alerts() == 3


# ---------------------------------------------------------------------------
# Event reads (recent_events / count_events)
# ---------------------------------------------------------------------------


def _seed_events(store):
    """Write a known set of events: two sources, three rows, known times.

    - t=100, 10.0.0.5 -> :22  syn
    - t=200, 10.0.0.5 -> :22  syn
    - t=300, 10.0.0.6 -> :80  tcp

    Chosen so ordering (newest first), the ``src_ip`` filter (5 has two
    rows, 6 has one), and ``count_events`` each have an unambiguous
    expected result.
    """
    store.write_events([
        EventRow(timestamp=100.0, src_ip="10.0.0.5", dst_ip="10.0.0.9",
                 dst_port=22, proto="tcp", event_kind="syn"),
        EventRow(timestamp=200.0, src_ip="10.0.0.5", dst_ip="10.0.0.9",
                 dst_port=22, proto="tcp", event_kind="syn"),
        EventRow(timestamp=300.0, src_ip="10.0.0.6", dst_ip="10.0.0.9",
                 dst_port=80, proto="tcp", event_kind="tcp"),
    ])


def test_recent_events_returns_newest_first(alerts_db):
    """Events come back in descending timestamp order."""
    _seed_events(alerts_db)
    events = alerts_db.recent_events(limit=10)
    assert [e.timestamp for e in events] == [300.0, 200.0, 100.0]


def test_recent_events_respects_limit(alerts_db):
    """``limit`` caps the number of rows, newest kept."""
    _seed_events(alerts_db)
    events = alerts_db.recent_events(limit=2)
    assert len(events) == 2
    assert events[0].timestamp == 300.0


def test_recent_events_src_ip_filter(alerts_db):
    """``src_ip`` filters to one source — the forensic pivot."""
    _seed_events(alerts_db)
    events = alerts_db.recent_events(limit=10, src_ip="10.0.0.5")
    assert len(events) == 2
    assert {e.src_ip for e in events} == {"10.0.0.5"}
    assert {e.dst_port for e in events} == {22}


def test_recent_events_src_ip_filter_no_match(alerts_db):
    """A source with no events returns an empty list, not an error."""
    _seed_events(alerts_db)
    assert alerts_db.recent_events(limit=10, src_ip="203.0.113.1") == []


def test_recent_events_rejects_nonpositive_limit(alerts_db):
    """A non-positive limit raises ``ValueError`` (same contract as alerts)."""
    _seed_events(alerts_db)
    with pytest.raises(ValueError) as excinfo:
        alerts_db.recent_events(limit=0)
    assert "limit" in str(excinfo.value).lower()
    with pytest.raises(ValueError):
        alerts_db.recent_events(limit=-5)


def test_recent_events_on_empty_store_returns_empty(alerts_db):
    """An empty database returns an empty list, not None."""
    assert alerts_db.recent_events() == []


def test_recent_events_round_trips_all_fields(alerts_db):
    """Every ``EventRow`` field survives write + read back."""
    original = EventRow(
        timestamp=42.5, src_ip="10.0.0.5", dst_ip="10.0.0.9",
        dst_port=3389, proto="tcp", event_kind="synack",
    )
    alerts_db.write_events([original])
    assert alerts_db.recent_events(limit=1)[0] == original


def test_count_events_on_empty_store(alerts_db):
    """``count_events`` returns 0 on a fresh database."""
    assert alerts_db.count_events() == 0


def test_count_events_after_writes(alerts_db):
    """``count_events`` reflects the actual number of rows."""
    _seed_events(alerts_db)
    assert alerts_db.count_events() == 3


# ---------------------------------------------------------------------------
# Transactions (the public ``AlertStore.transaction()`` context manager)
# ---------------------------------------------------------------------------


def test_transaction_commits_on_success(alerts_db):
    """A successful transaction body commits its inserts."""
    with alerts_db.transaction() as conn:
        conn.execute(
            "INSERT INTO events (timestamp, src_ip, dst_ip, dst_port, proto, event_kind) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (1.0, "a", "b", 22, "tcp", "syn"),
        )
    (n,) = alerts_db.conn.execute("SELECT COUNT(*) FROM events").fetchone()
    assert n == 1


def test_transaction_rolls_back_on_exception(alerts_db):
    """A transaction body that raises leaves no rows.

    Uses a direct ``sqlite3`` insert to trigger a *schema* violation
    (``STRICT`` rejects the non-coercible ``dst_port``), which the
    value-object layer would have rejected first. Bypassing the value
    objects is the point: the test pins the transactional guarantee
    at the transaction layer, not the value-object layer.
    """
    with pytest.raises(sqlite3.IntegrityError), alerts_db.transaction() as conn:
        conn.execute(
            "INSERT INTO events (timestamp, src_ip, dst_ip, dst_port, proto, event_kind) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (1.0, "a", "b", 22, "tcp", "syn"),
        )
        conn.execute(
            "INSERT INTO events (timestamp, src_ip, dst_ip, dst_port, proto, event_kind) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (2.0, "c", "d", "not a port", "tcp", "syn"),
        )
    (n,) = alerts_db.conn.execute("SELECT COUNT(*) FROM events").fetchone()
    assert n == 0


def test_transaction_recovers_after_rollback(alerts_db):
    """After a rolled-back transaction, the store is still usable."""
    with pytest.raises(sqlite3.IntegrityError), alerts_db.transaction() as conn:
        conn.execute(
            "INSERT INTO events (timestamp, src_ip, dst_ip, dst_port, proto, event_kind) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (1.0, "a", "b", "not a port", "tcp", "syn"),
        )
    # The store must still accept a valid write afterwards.
    alerts_db.write_events([
        EventRow(timestamp=1.0, src_ip="a", dst_ip="b",
                 dst_port=22, proto="tcp", event_kind="syn"),
    ])
    (n,) = alerts_db.conn.execute("SELECT COUNT(*) FROM events").fetchone()
    assert n == 1


# ---------------------------------------------------------------------------
# Pragmas
# ---------------------------------------------------------------------------


def test_wal_mode_is_enabled(alerts_db):
    """``open()`` sets ``PRAGMA journal_mode=WAL``."""
    (mode,) = alerts_db.conn.execute("PRAGMA journal_mode").fetchone()
    assert mode.lower() == "wal"


def test_busy_timeout_is_set(alerts_db):
    """``open()`` sets a non-zero ``busy_timeout``."""
    (timeout,) = alerts_db.conn.execute("PRAGMA busy_timeout").fetchone()
    assert timeout > 0


# ---------------------------------------------------------------------------
# Schema layer: STRICT tables + typeof CHECKs
#
# These tests probe the schema *directly* (via ``store.conn.execute``),
# bypassing the value-object layer. The point is to prove the schema
# would catch a wrong-typed value even if a future path bypassed
# ``Alert``/``EventRow`` — e.g. a direct SQL insert from a maintenance
# script. They do not use the ``Alert``/``EventRow`` constructors,
# because those reject wrong types earlier and the test would never
# reach the schema.
# ---------------------------------------------------------------------------


def test_alerts_table_is_strict(alerts_db):
    """The ``alerts`` table is a ``STRICT`` table."""
    row = alerts_db.conn.execute(
        "SELECT strict FROM pragma_table_list WHERE name='alerts'"
    ).fetchone()
    assert row is not None
    assert row[0] == 1


def test_events_table_is_strict(alerts_db):
    """The ``events`` table is a ``STRICT`` table."""
    row = alerts_db.conn.execute(
        "SELECT strict FROM pragma_table_list WHERE name='events'"
    ).fetchone()
    assert row is not None
    assert row[0] == 1


def test_schema_rejects_non_coercible_string_dst_port(alerts_db):
    """A *non-coercible* string ``dst_port`` is rejected by ``STRICT``.

    Direct SQL insert (bypassing ``EventRow``) of ``"not a port"``:
    SQLite cannot coerce it to INTEGER, so ``STRICT`` rejects it with
    ``IntegrityError``. This pins the *schema-level* guarantee.

    ``"22"`` is *not* tested here because ``STRICT`` coerces it; the
    coercion-acceptance case is covered by
    ``test_value_object_rejects_coercible_string_dst_port`` at the
    value-object layer, which is where it is actually rejected.
    """
    with pytest.raises(sqlite3.IntegrityError):
        alerts_db.conn.execute(
            "INSERT INTO events (timestamp, src_ip, dst_ip, dst_port, proto, event_kind) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (1.0, "a", "b", "not a port", "tcp", "syn"),
        )
    alerts_db.conn.rollback()


def test_schema_accepts_coercible_string_dst_port(alerts_db):
    """``STRICT`` coerces ``"22"`` into INTEGER 22 and accepts it.

    This test *documents a limitation* of SQLite ``STRICT``: coercible
    values are accepted. It is not a test that the code is correct —
    it is a test that the schema behaves as SQLite documents, so that
    a future change to SQLite's behavior (or a belief that ``STRICT``
    rejects all wrong types) is caught.

    The value-object layer is the one that rejects ``"22"`` — see
    ``test_value_object_event_rejects_coercible_string_dst_port``.
    """
    alerts_db.conn.execute(
        "INSERT INTO events (timestamp, src_ip, dst_ip, dst_port, proto, event_kind) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (1.0, "a", "b", "22", "tcp", "syn"),
    )
    (stored_port,) = alerts_db.conn.execute("SELECT dst_port FROM events").fetchone()
    assert stored_port == 22
    alerts_db.conn.rollback()


def test_schema_rejects_bad_severity(alerts_db):
    """The ``severity`` CHECK fires on direct SQL with a bad value."""
    with pytest.raises(sqlite3.IntegrityError):
        alerts_db.conn.execute(
            "INSERT INTO alerts "
            "(timestamp, detector, src_ip, dst_ip, severity, summary, detail_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (1.0, "t", "10.0.0.1", None, "critical", "x", "{}"),
        )
    alerts_db.conn.rollback()


# ---------------------------------------------------------------------------
# Value-object layer: type validation
# ---------------------------------------------------------------------------


def test_value_object_alert_rejects_string_timestamp():
    """``Alert(timestamp="...")`` raises ``TypeError`` at construction."""
    with pytest.raises(TypeError) as excinfo:
        Alert(timestamp="not a float", detector="t", src_ip="x",
              dst_ip=None, severity="low", summary="s")  # type: ignore[arg-type]
    assert "timestamp" in str(excinfo.value).lower()


def test_value_object_alert_rejects_bool_timestamp():
    """``Alert(timestamp=True)`` is rejected — ``bool`` is not a valid real."""
    with pytest.raises(TypeError) as excinfo:
        Alert(timestamp=True, detector="t", src_ip="x",
              dst_ip=None, severity="low", summary="s")  # type: ignore[arg-type]
    assert "bool" in str(excinfo.value).lower() or "timestamp" in str(excinfo.value).lower()


def test_value_object_alert_rejects_int_detector():
    """``Alert(detector=5)`` raises ``TypeError``."""
    with pytest.raises(TypeError):
        Alert(timestamp=1.0, detector=5, src_ip="x",  # type: ignore[arg-type]
              dst_ip=None, severity="low", summary="s")


def test_value_object_alert_accepts_none_dst_ip():
    """``Alert(dst_ip=None)`` is valid — the field is ``str | None``."""
    a = Alert(timestamp=1.0, detector="t", src_ip="x",
              dst_ip=None, severity="low", summary="s")
    assert a.dst_ip is None


def test_value_object_alert_rejects_dict_detail_json():
    """``Alert(detail_json={...})`` raises ``TypeError``, naming the field."""
    with pytest.raises(TypeError) as excinfo:
        Alert(timestamp=1.0, detector="t", src_ip="x", dst_ip=None,
              severity="low", summary="s",
              detail_json={"count": 5})  # type: ignore[arg-type]
    assert "detail_json" in str(excinfo.value).lower()


def test_value_object_alert_rejects_bad_severity_value():
    """``Alert(severity="critical")`` raises ``ValueError`` at construction."""
    with pytest.raises(ValueError) as excinfo:
        Alert(timestamp=1.0, detector="t", src_ip="x", dst_ip=None,
              severity="critical", summary="s")
    assert "severity" in str(excinfo.value).lower()


def test_value_object_event_rejects_coercible_string_dst_port():
    """``EventRow(dst_port="22")`` is rejected at construction.

    This is the case that ``STRICT`` alone accepts (see
    ``test_schema_accepts_coercible_string_dst_port``). The value-object
    layer is where it is actually rejected. The two tests are a pair:
    one proves the schema accepts the coercion, the other proves the
    value object rejects it. Together they pin the reason both layers
    exist.
    """
    with pytest.raises(TypeError) as excinfo:
        EventRow(timestamp=1.0, src_ip="a", dst_ip="b",
                 dst_port="22", proto="tcp",  # type: ignore[arg-type]
                 event_kind="syn")
    assert "dst_port" in str(excinfo.value).lower()


def test_value_object_event_rejects_bool_dst_port():
    """``EventRow(dst_port=True)`` is rejected — ``bool`` is not a port."""
    with pytest.raises(TypeError) as excinfo:
        EventRow(timestamp=1.0, src_ip="a", dst_ip="b",
                 dst_port=True, proto="tcp",  # type: ignore[arg-type]
                 event_kind="syn")
    assert "dst_port" in str(excinfo.value).lower()


def test_value_object_event_accepts_int_timestamp():
    """``EventRow(timestamp=1)`` (int, not float) is valid — epochs are int-able."""
    e = EventRow(timestamp=1, src_ip="a", dst_ip="b",
                 dst_port=22, proto="tcp", event_kind="syn")
    assert e.timestamp == 1


def test_value_object_event_rejects_none_dst_ip():
    """``EventRow(dst_ip=None)`` raises — that field is required."""
    with pytest.raises(TypeError):
        EventRow(timestamp=1.0, src_ip="a", dst_ip=None,  # type: ignore[arg-type]
                 dst_port=22, proto="tcp", event_kind="syn")


# ---------------------------------------------------------------------------
# Value objects — dataclass mechanics
# ---------------------------------------------------------------------------


def test_alert_is_frozen():
    """``Alert`` is a frozen dataclass."""
    a = Alert(timestamp=1.0, detector="t", src_ip="x", dst_ip=None,
              severity="low", summary="s")
    with pytest.raises(Exception) as excinfo:
        a.summary = "other"  # type: ignore[misc]
    assert "FrozenInstanceError" in type(excinfo.value).__name__


def test_alert_detail_json_has_default():
    """``Alert.detail_json`` defaults to ``"{}"``."""
    a = Alert(timestamp=1.0, detector="t", src_ip="x", dst_ip=None,
              severity="low", summary="s")
    assert a.detail_json == "{}"


def test_event_row_is_frozen():
    """``EventRow`` is a frozen dataclass."""
    e = EventRow(timestamp=1.0, src_ip="a", dst_ip="b",
                 dst_port=22, proto="tcp", event_kind="syn")
    with pytest.raises(Exception) as excinfo:
        e.src_ip = "c"  # type: ignore[misc]
    assert "FrozenInstanceError" in type(excinfo.value).__name__


# ---------------------------------------------------------------------------
# format_ts
# ---------------------------------------------------------------------------


def test_format_ts_returns_iso_utc():
    """``format_ts`` returns an ISO-8601 UTC string."""
    result = format_ts(1700000000.0)
    assert "2023-11-14" in result
    assert "+00:00" in result


def test_format_ts_is_deterministic():
    """The same input produces the same output."""
    assert format_ts(1700000000.0) == format_ts(1700000000.0)
