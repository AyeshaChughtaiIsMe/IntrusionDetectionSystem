"""Tests for ``intrusionDetection.dashboard``.

The dashboard is a Flask app; every test uses Flask's ``test_client``
rather than starting a server. That is what makes these tests fast
(no network, no port binding) and reliable (no "port already in use"
flakes on CI). The test client is Flask's own testing surface and is
what the Flask docs recommend; using it is not a compromise, it is
the intended way to test a Flask app.

The dashboard is the second consumer of ``AlertStore`` (the first is
the capture driver), and its tests assume the store works — the store
tests in ``test_store.py`` cover that. What is tested here is what the
dashboard does *with* a working store: HTML rendering, JSON shaping,
parameter validation, and the two routes' behavior on empty vs.
populated data.

What is not tested here and why:

- **``app.run()``** — that is a one-line call inside
  ``_cmd_dashboard``; testing it would need a subprocess and a real
  port. The CLI test suite mocks ``run_capture`` similarly for
  ``capture``; here, the untested line is ``app.run(host, port)``,
  and that's acceptable because Flask's dev server is Flask's
  contract, not ours.
- **Thread safety of the per-request ``AlertStore``** — the tests
  exercise one request at a time. Concurrency is documented in the
  dashboard module's docstring as "one connection per request"; the
  Flask test client doesn't simulate concurrent requests. A real
  concurrency test would be flaky and would be testing Flask's
  request model, not our code.
- **Template rendering in a real browser** — the HTML is asserted
  as a string, not as rendered pixels. That is the right level: a
  test that asserted on the layout would be brittle, and the
  security-relevant assertions (is user data escaped? is the
  template auto-escaping on?) are what matter for a read-only
  dashboard.
"""

from __future__ import annotations

import json

from intrusionDetection.dashboard import create_app
from intrusionDetection.store import Alert, AlertStore, EventRow

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _get_text(app, path):
    """GET ``path`` and return the body as text.

    A module-level helper rather than a fixture because it needs no
    setup and is a one-line expression. Defined at the top of the
    file so a reader sees it before its first use.
    """
    return app.test_client().get(path).get_data(as_text=True)


# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------


def test_create_app_registers_documented_routes(alerts_db_path):
    """The app has the three documented routes (plus Flask's static route)."""
    app = create_app(alerts_db_path)
    rules = sorted(str(r) for r in app.url_map.iter_rules())
    assert "/" in rules
    assert "/api/alerts" in rules
    assert "/api/events" in rules


def test_create_app_does_not_require_an_open_store(alerts_db_path):
    """``create_app`` accepts a path, not a store — the store is opened per request.

    This is the per-request connection model documented in the
    dashboard module. The test proves it by constructing an app on a
    path that has no database yet. The first request creates it.
    """
    assert not alerts_db_path.exists()
    app = create_app(alerts_db_path)
    client = app.test_client()
    r = client.get("/api/alerts")
    assert r.status_code == 200


# ---------------------------------------------------------------------------
# HTML view (/)
# ---------------------------------------------------------------------------


def test_index_empty_database(alerts_db_path):
    """The HTML view of an empty database is 200 with the empty-state message."""
    with AlertStore(alerts_db_path):
        pass
    app = create_app(alerts_db_path)
    body = _get_text(app, "/")
    assert "No alerts yet" in body
    assert "0 alert(s) total" in body


def test_index_populated_database(alerts_db_path):
    """The HTML view of a database with one alert shows that alert.

    Uses only ``alerts_db_path`` (the path) and writes one alert to
    it. Earlier draft used the ``seeded_store`` fixture as well, which
    writes three alerts to the same underlying file — so the test
    ended up with four alerts and asserted on "1 alert(s) total."
    That was a test bug: the fixture parameter was unnecessary and
    the assertion was wrong because of it. This version writes
    exactly one alert, on purpose, so the "1 alert(s) total" assertion
    is the truth.
    """
    with AlertStore(alerts_db_path) as s:
        s.write_alert(Alert(
            timestamp=1700000000.0, detector="port_scan",
            src_ip="10.0.0.5", dst_ip="10.0.0.9",
            severity="high", summary="test scan",
        ))
    app = create_app(alerts_db_path)
    body = _get_text(app, "/")
    assert "port_scan" in body
    assert "10.0.0.5" in body
    assert "test scan" in body
    assert "1 alert(s) total" in body


def test_index_renders_null_dst_ip_as_dash(alerts_db_path):
    """A NULL ``dst_ip`` renders as an em-dash, not "None"."""
    with AlertStore(alerts_db_path) as s:
        s.write_alert(Alert(
            timestamp=1.0, detector="t", src_ip="10.0.0.1",
            dst_ip=None, severity="low", summary="x",
        ))
    app = create_app(alerts_db_path)
    body = _get_text(app, "/")
    assert "None" not in body
    assert "—" in body or "&mdash;" in body


def test_index_severity_class(alerts_db_path):
    """The severity is rendered as a CSS class ``sev-<severity>``."""
    with AlertStore(alerts_db_path) as s:
        s.write_alert(Alert(
            timestamp=1.0, detector="t", src_ip="10.0.0.1",
            dst_ip=None, severity="high", summary="x",
        ))
    app = create_app(alerts_db_path)
    body = _get_text(app, "/")
    assert "sev-high" in body


def test_index_escapes_user_controlled_summary(alerts_db_path):
    """The summary is HTML-escaped by Jinja's auto-escaping.

    A summary containing ``<script>`` must not be rendered as raw
    HTML. Jinja's auto-escaping handles this by default in
    ``.html`` templates; here the template is an inline string
    rendered via ``render_template_string``, which auto-escapes by
    default.

    This is a security-relevant test: the summaries are
    detector-generated (not user input), but if a future feature
    took a summary from a config or a pcap-derived field, an
    unescaped ``<script>`` would be an XSS. The test pins the
    escaping so that feature would fail loudly if it regressed.
    """
    with AlertStore(alerts_db_path) as s:
        s.write_alert(Alert(
            timestamp=1.0, detector="t", src_ip="10.0.0.1",
            dst_ip=None, severity="low", summary="<script>alert(1)</script>",
        ))
    app = create_app(alerts_db_path)
    body = _get_text(app, "/")
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;" in body or "&#34;" in body


# ---------------------------------------------------------------------------
# JSON API (/api/alerts)
# ---------------------------------------------------------------------------


def test_api_empty_database(alerts_db_path):
    """The API returns count=0 and an empty alerts list for an empty DB."""
    with AlertStore(alerts_db_path):
        pass
    app = create_app(alerts_db_path)
    r = app.test_client().get("/api/alerts")
    assert r.status_code == 200
    data = r.get_json()
    assert data["count"] == 0
    assert data["total"] == 0
    assert data["limit"] == 50
    assert data["alerts"] == []


def test_api_populated_database(alerts_db_path):
    """The API returns the alerts with all fields, newest first."""
    with AlertStore(alerts_db_path) as s:
        s.write_alert(Alert(
            timestamp=1.0, detector="low_time", src_ip="10.0.0.1",
            dst_ip=None, severity="low", summary="older",
        ))
        s.write_alert(Alert(
            timestamp=2.0, detector="high_time", src_ip="10.0.0.2",
            dst_ip="10.0.0.9", severity="high", summary="newer",
        ))
    app = create_app(alerts_db_path)
    data = app.test_client().get("/api/alerts").get_json()
    assert data["count"] == 2
    assert data["alerts"][0]["summary"] == "newer"
    assert data["alerts"][1]["summary"] == "older"


def test_api_detail_is_parsed_object(alerts_db_path):
    """``detail`` in the JSON is a parsed object, not a string.

    This is the double-parse footgun the API avoids: the store keeps
    ``detail_json`` as a string, but the API returns it parsed so a
    client does ``data["detail"]["distinct_ports"]``, not
    ``json.loads(data["detail"])["distinct_ports"]``.
    """
    with AlertStore(alerts_db_path) as s:
        s.write_alert(Alert(
            timestamp=1.0, detector="t", src_ip="10.0.0.1",
            dst_ip=None, severity="low", summary="x",
            detail_json=json.dumps({"distinct_ports": 5, "window_seconds": 10.0}),
        ))
    app = create_app(alerts_db_path)
    data = app.test_client().get("/api/alerts").get_json()
    detail = data["alerts"][0]["detail"]
    assert isinstance(detail, dict)
    assert detail["distinct_ports"] == 5


def test_api_timestamp_iso_field(alerts_db_path):
    """The API includes both ``timestamp`` (float) and ``timestamp_iso`` (string)."""
    with AlertStore(alerts_db_path) as s:
        s.write_alert(Alert(
            timestamp=1700000000.0, detector="t", src_ip="10.0.0.1",
            dst_ip=None, severity="low", summary="x",
        ))
    app = create_app(alerts_db_path)
    data = app.test_client().get("/api/alerts").get_json()
    a = data["alerts"][0]
    assert a["timestamp"] == 1700000000.0
    assert "2023-11-14" in a["timestamp_iso"]


def test_api_bad_limit_returns_400(alerts_db_path):
    """A non-integer ``limit`` is a client error (400)."""
    with AlertStore(alerts_db_path):
        pass
    app = create_app(alerts_db_path)
    r = app.test_client().get("/api/alerts?limit=abc")
    assert r.status_code == 400
    data = r.get_json()
    assert "error" in data


def test_api_zero_limit_returns_400(alerts_db_path):
    """A non-positive ``limit`` is a client error (400)."""
    with AlertStore(alerts_db_path):
        pass
    app = create_app(alerts_db_path)
    r = app.test_client().get("/api/alerts?limit=0")
    assert r.status_code == 400


def test_api_over_max_limit_clamps_to_1000(alerts_db_path):
    """``?limit=99999`` is clamped to 1000 in the response."""
    with AlertStore(alerts_db_path):
        pass
    app = create_app(alerts_db_path)
    r = app.test_client().get("/api/alerts?limit=99999")
    assert r.status_code == 200
    assert r.get_json()["limit"] == 1000


def test_api_respects_limit(alerts_db_path):
    """``?limit=N`` caps the number of returned alerts."""
    with AlertStore(alerts_db_path) as s:
        for i in range(5):
            s.write_alert(Alert(
                timestamp=float(i), detector="t", src_ip="10.0.0.1",
                dst_ip=None, severity="low", summary=f"alert-{i}",
            ))
    app = create_app(alerts_db_path)
    data = app.test_client().get("/api/alerts?limit=2").get_json()
    assert data["count"] == 2
    assert data["total"] == 5  # total is unaffected by limit


# ---------------------------------------------------------------------------
# Events API (/api/events) — the forensic pivot
# ---------------------------------------------------------------------------


def _write_events(path, rows):
    """Write ``EventRow`` tuples ``(t, src, dst, port, proto, kind)`` to ``path``."""
    with AlertStore(path) as s:
        s.write_events([
            EventRow(timestamp=t, src_ip=src, dst_ip=dst,
                     dst_port=port, proto=proto, event_kind=kind)
            for (t, src, dst, port, proto, kind) in rows
        ])


def test_api_events_empty_database(alerts_db_path):
    """With no recorded events the endpoint returns an empty, well-formed body."""
    with AlertStore(alerts_db_path):
        pass
    r = create_app(alerts_db_path).test_client().get("/api/events")
    assert r.status_code == 200
    data = r.get_json()
    assert data["count"] == 0
    assert data["total"] == 0
    assert data["src_ip"] is None
    assert data["events"] == []


def test_api_events_populated_newest_first(alerts_db_path):
    """Events are returned newest-first with the documented fields."""
    _write_events(alerts_db_path, [
        (100.0, "10.0.0.5", "10.0.0.9", 22, "tcp", "syn"),
        (200.0, "10.0.0.6", "10.0.0.9", 80, "tcp", "tcp"),
    ])
    data = create_app(alerts_db_path).test_client().get("/api/events").get_json()
    assert data["count"] == 2
    first = data["events"][0]
    assert first["timestamp"] == 200.0
    assert first["src_ip"] == "10.0.0.6"
    assert first["dst_port"] == 80
    assert first["proto"] == "tcp"
    assert first["event_kind"] == "tcp"
    assert "2" in first["timestamp_iso"]  # ISO string present


def test_api_events_src_ip_filter(alerts_db_path):
    """``?src_ip=`` filters to one source — the drill-down from an alert."""
    _write_events(alerts_db_path, [
        (100.0, "10.0.0.5", "10.0.0.9", 22, "tcp", "syn"),
        (150.0, "10.0.0.5", "10.0.0.9", 22, "tcp", "syn"),
        (200.0, "10.0.0.6", "10.0.0.9", 80, "tcp", "tcp"),
    ])
    client = create_app(alerts_db_path).test_client()
    data = client.get("/api/events?src_ip=10.0.0.5").get_json()
    assert data["src_ip"] == "10.0.0.5"
    assert data["count"] == 2
    assert {e["src_ip"] for e in data["events"]} == {"10.0.0.5"}
    # total is the whole table, not the filtered subset.
    assert data["total"] == 3


def test_api_events_blank_src_ip_is_no_filter(alerts_db_path):
    """A present-but-empty ``?src_ip=`` is treated as no filter, not match-empty."""
    _write_events(alerts_db_path, [
        (100.0, "10.0.0.5", "10.0.0.9", 22, "tcp", "syn"),
    ])
    data = create_app(alerts_db_path).test_client().get("/api/events?src_ip=").get_json()
    assert data["src_ip"] is None
    assert data["count"] == 1


def test_api_events_bad_limit_returns_400(alerts_db_path):
    """A non-integer ``limit`` is a client error (400), same as /api/alerts."""
    with AlertStore(alerts_db_path):
        pass
    r = create_app(alerts_db_path).test_client().get("/api/events?limit=abc")
    assert r.status_code == 400
    assert "error" in r.get_json()


def test_api_events_zero_limit_returns_400(alerts_db_path):
    """A non-positive ``limit`` is a client error (400)."""
    with AlertStore(alerts_db_path):
        pass
    r = create_app(alerts_db_path).test_client().get("/api/events?limit=0")
    assert r.status_code == 400


def test_api_events_over_max_limit_clamps_to_1000(alerts_db_path):
    """``?limit=99999`` is clamped to 1000, the same OOM ceiling as alerts."""
    with AlertStore(alerts_db_path):
        pass
    r = create_app(alerts_db_path).test_client().get("/api/events?limit=99999")
    assert r.status_code == 200
    assert r.get_json()["limit"] == 1000


# ---------------------------------------------------------------------------
# Security: read-only and no auth (documented limitations)
# ---------------------------------------------------------------------------


def test_dashboard_only_registers_get_routes(alerts_db_path):
    """Every registered route is GET-only (plus HEAD from Flask).

    The dashboard is documented as read-only. This test enumerates
    the URL map and asserts that no route accepts POST/PUT/DELETE.
    A future feature that added a write endpoint would fail this test
    and force the read-only claim to be revised — which is the
    conscious-decision signal.
    """
    app = create_app(alerts_db_path)
    for rule in app.url_map.iter_rules():
        assert rule.methods.issubset({"GET", "HEAD", "OPTIONS"}), (
            f"route {rule} allows {rule.methods - {'GET', 'HEAD', 'OPTIONS'}}; "
            f"dashboard is documented as read-only"
        )



# ---------------------------------------------------------------------------
# Error path: unopenable database renders a clean error, not a 500
#
# This section exists because the manual test tier found a real bug:
# a typo'd --db path returned a 500 with a traceback from Flask, while
# the CLI's `alerts` subcommand returned a clean [error] and exit 2 for
# the same case. The fix is the `_open_store_or_error` helper in
# dashboard.py. These tests pin the fix.
# ---------------------------------------------------------------------------


def test_index_unopenable_db_returns_503_html(tmp_path):
    """A ``/`` request on a bad DB path returns 503 with an HTML error page.

    The path's parent directory does not exist; SQLite cannot create
    the file. Without the fix, this would be a 500 with a traceback.
    """
    bad_db = tmp_path / "no" / "such" / "dir" / "alerts.db"
    app = create_app(bad_db)
    r = app.test_client().get("/")
    assert r.status_code == 503
    body = r.get_data(as_text=True)
    assert "Dashboard unavailable" in body
    assert "no/such/dir" not in body


def test_api_unopenable_db_returns_503_json(tmp_path):
    """A ``/api/alerts`` request on a bad DB path returns 503 with a JSON error."""
    bad_db = tmp_path / "no" / "such" / "dir" / "alerts.db"
    app = create_app(bad_db)
    r = app.test_client().get("/api/alerts")
    assert r.status_code == 503
    data = r.get_json()
    assert "error" in data
    assert "could not be opened" in data["error"].lower()


def test_api_bad_limit_still_400_before_db_open(tmp_path):
    """A bad ``?limit`` is still a 400, even if the DB is also bad.

    The parameter validation happens before the database open, so a
    bad limit is reported as the client error it is, not as a 503.
    This pins the ordering: it would be easy to accidentally swap
    them and report "database unavailable" for a malformed query
    string.
    """
    bad_db = tmp_path / "no" / "such" / "dir" / "alerts.db"
    app = create_app(bad_db)
    r = app.test_client().get("/api/alerts?limit=abc")
    assert r.status_code == 400
