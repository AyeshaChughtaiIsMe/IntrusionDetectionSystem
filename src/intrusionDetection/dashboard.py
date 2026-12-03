"""Read-only Flask dashboard and JSON API over the alerts database.

This module is the second consumer of ``AlertStore`` (the first is the
capture driver). It reads and never writes. That constraint is
deliberate and not just a convention: a dashboard that could write
alerts would be a second writer to the SQLite database, and two
writers in different processes is exactly the scenario the WAL mode
in ``store.py`` is *not* designed for (WAL supports one writer and
many readers; two writers serialize on a lock and one will hit the
``busy_timeout``). Keeping the dashboard read-only means the
concurrency model is "one writer, N readers," which is what WAL
handles well.

The app factory pattern (``create_app(db_path) -> Flask``) rather
than a module-level ``app = Flask(__name__)`` is what makes this
testable: a test calls ``create_app(tmp_db)`` and uses Flask's
``app.test_client()`` against a fresh database without touching the
filesystem or starting a server. A module-level app would be a single
shared object whose state leaks between tests.

Three routes, not more:

- ``GET /`` — an HTML table of the most recent alerts. This is the
  human view.
- ``GET /api/alerts`` — the same alert data as JSON, with a
  ``?limit=`` parameter. This is the machine view, and it is what a
  future integration (a Slack bot, a Grafana panel) would poll.
- ``GET /api/events`` — the recorded observations as JSON, with
  ``?limit=`` and ``?src_ip=`` parameters. This is the forensic
  pivot: given an alert's source IP, it returns the raw packet
  metadata that source produced. It is JSON-only (no HTML view)
  because the event table is a drill-down an analyst reaches
  programmatically from an alert, not a page a human browses — and
  it is empty unless the capture/replay was run with
  ``--record-events``.

Adding more routes (per-detector pages, a stats page, a live-refresh
WebSocket) is tempting and out of scope. These routes are enough to
demonstrate the data flow and the read model; a bigger dashboard is
a different project.

**Error handling.** Both routes open a short-lived ``AlertStore`` per
request (see the per-request connection model, below). That open can
fail — a typo'd ``--db`` path whose parent directory does not exist,
a path on a filesystem that is not writable, a database file that has
been deleted while the server is running. When it fails, the request
must render a clean error, not a 500 with a traceback in the server
log. This was a real bug found by the manual test tier (the dashboard
returned 500 for a bad path, while the ``alerts`` CLI subcommand
returned a clean ``[error]`` and exit 2 for the same case). The fix
is the ``_open_store_or_error`` helper below: it catches the specific
``sqlite3.Error`` that a failed open raises, converts it to a 503
response with a message, and lets *other* exceptions (a genuine bug)
propagate to Flask's default 500 handling. The distinction matters:
a bad path is a user error, not a bug, and the response should say
so.

Why 503 and not 500: 500 says "the server broke." 503 says "the
server is up but cannot currently serve this request" — which is
closer to the truth for "the database file is missing or
unreadable." A client (or a reviewer) reading the status code learns
something accurate. The HTML response uses the same 503.

Why no authentication: the dashboard binds to 127.0.0.1 by default,
and the intended deployment is a local tool with a local database.
Adding auth (even a shared secret) would give a false sense that the
dashboard is safe to expose, which it is not — it has no TLS, no
rate limiting, no CSRF protection, no security headers. The honest
position is "this is a localhost tool; do not expose it," which
SECURITY.md states and the default ``--host 127.0.0.1`` enforces.
Exposing it is the operator's decision and the operator's
responsibility.

Known limitations (also in README):

- **No pagination.** ``/api/alerts?limit=N`` is a cap, not a page
  cursor. For a database with millions of alerts, the dashboard
  always shows the most recent N; there is no "page 2." Adding a
  cursor is straightforward (``?before_id=``) and out of scope.
- **No detail view.** The HTML table shows the summary line; the
  full ``detail_json`` is not rendered. The JSON API returns it, so
  a user who cares can ``curl /api/alerts`` and parse. A
  per-alert detail page is a natural next feature and is not here.
- **No live updates.** The page is static HTML on each load. There
  is no polling, no WebSocket, no auto-refresh. Reload the browser
  to see new alerts. A meta-refresh tag would be a one-line change
  and would make a demo look much better; I chose not to add it
  because a dashboard that refreshes itself while a capture is
  running hides the "the page is a snapshot" behavior, and the
  snapshot behavior is what you want when you're looking at an
  alert's context. If you'd rather have auto-refresh for the demo
  appeal, say so — it's one tag.
- **No styling.** The HTML is a plain table with a small inline
  stylesheet. No CSS framework, no JavaScript. This is a project,
  not a product; the HTML demonstrates the data, not the
  frontend skill.
- **The error page is minimal.** When the store cannot be opened,
  the HTML response is a one-line message, not a full error page
  with the database path echoed back. Echoing the path would be
  convenient for debugging, but it would also reveal a filesystem
  path to anyone who can reach the dashboard, which for a localhost
  tool is "the person already at the keyboard" and for a
  accidentally-exposed tool is "whoever found the port." The path
  is printed by the CLI when it fails, which is where the person
  who typed it will see it. The dashboard's error message is
  intentionally generic.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, render_template_string, request

from .store import Alert, AlertStore, EventRow, format_ts

# The HTML template is a module-level constant so the route function
# body stays about data, not markup. Using Flask's render_template_string
# rather than a templates/ directory is a deliberate choice: a single
# inline template keeps the package installable without package-data
# for templates, and the template is small enough (one table, no
# macros) that a separate file would be more ceremony than it's worth.
# If the template grows past ~60 lines, move it to a file and add it
# to package-data.
_INDEX_TEMPLATE = """\
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>intrusionDetection — alerts</title>
  <style>
    body { font-family: monospace; margin: 1.5em; color: #222; }
    h1 { font-size: 1.2em; }
    table { border-collapse: collapse; width: 100%; }
    th, td { border-bottom: 1px solid #ddd; padding: 0.35em 0.6em;
             text-align: left; vertical-align: top; }
    th { background: #f4f4f4; }
    .sev-high { color: #b00020; font-weight: bold; }
    .sev-medium { color: #a15c00; }
    .sev-low { color: #555; }
    .muted { color: #888; }
    .summary { max-width: 50em; }
    .error { color: #b00020; border: 1px solid #b00020; padding: 1em; }
  </style>
</head>
<body>
  <h1>intrusionDetection — alerts</h1>
  <p class="muted">
    {{ count }} alert(s) total. Showing {{ alerts|length }} most recent.
    &middot; <a href="/api/alerts?limit={{ alerts|length }}">JSON</a>
  </p>
  {% if alerts %}
  <table>
    <thead>
      <tr>
        <th>#</th>
        <th>timestamp (UTC)</th>
        <th>detector</th>
        <th>severity</th>
        <th>src_ip</th>
        <th>dst_ip</th>
        <th>summary</th>
      </tr>
    </thead>
    <tbody>
    {% for alert in alerts %}
      <tr>
        <td>{{ loop.index }}</td>
        <td>{{ alert.ts }}</td>
        <td>{{ alert.detector }}</td>
        <td class="sev-{{ alert.severity }}">{{ alert.severity }}</td>
        <td>{{ alert.src_ip }}</td>
        <td>{{ alert.dst_ip if alert.dst_ip is not none else "—" }}</td>
        <td class="summary">{{ alert.summary }}</td>
      </tr>
    {% endfor %}
    </tbody>
  </table>
  {% else %}
  <p>No alerts yet. Run a capture or replay a pcap to populate the database.</p>
  {% endif %}
</body>
</html>
"""

_ERROR_TEMPLATE = """\
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>intrusionDetection — error</title>
  <style>
    body { font-family: monospace; margin: 1.5em; color: #222; }
    h1 { font-size: 1.2em; color: #b00020; }
    .error { border: 1px solid #b00020; padding: 1em; }
  </style>
</head>
<body>
  <h1>Dashboard unavailable</h1>
  <div class="error">
    <p>{{ message }}</p>
    <p class="muted">Check the database path passed to
      <code>intrusionDetection dashboard --db</code>. The path's parent
      directory must exist and be writable.</p>
  </div>
</body>
</html>
"""


def _alert_to_dict(alert: Alert) -> dict[str, Any]:
    """Serialize an ``Alert`` for the JSON API.

    ``detail_json`` is a JSON *string* in the dataclass (that's what
    the store keeps); the API returns it as a parsed object because a
    JSON API returning a JSON string is a footgun — the client would
    have to double-parse. This conversion is the one place that
    distinction lives; the store and the CLI both keep the string
    form.

    If ``detail_json`` is not valid JSON (a bug in a detector's
    ``_detail_json`` helper), we return it as ``{"raw": <string>}``
    rather than raising. Rationale: the dashboard should not 500
    because one detector wrote bad detail; the alert is still
    meaningful from its ``summary`` field alone. The bad detail is
    visible in the response (as ``{"raw": ...}``) which is more
    useful for debugging than a 500 page.
    """
    try:
        detail = json.loads(alert.detail_json)
    except (json.JSONDecodeError, TypeError):
        detail = {"raw": alert.detail_json}
    return {
        "timestamp": alert.timestamp,
        "timestamp_iso": format_ts(alert.timestamp),
        "detector": alert.detector,
        "severity": alert.severity,
        "src_ip": alert.src_ip,
        "dst_ip": alert.dst_ip,
        "summary": alert.summary,
        "detail": detail,
    }


def _event_to_dict(event: EventRow) -> dict[str, Any]:
    """Serialize an ``EventRow`` for the JSON API.

    This is the forensic-context counterpart to ``_alert_to_dict``.
    An ``EventRow`` is already flat packet metadata — there is no
    nested ``detail_json`` to parse — so the serialization is a
    straight field copy plus the ISO timestamp the UI wants. The
    shape intentionally mirrors ``_alert_to_dict``'s connection
    fields (``src_ip``, ``dst_ip``, ``timestamp``, ``timestamp_iso``)
    so a client can line up an alert with the events it came from
    without a field-name translation table.
    """
    return {
        "timestamp": event.timestamp,
        "timestamp_iso": format_ts(event.timestamp),
        "src_ip": event.src_ip,
        "dst_ip": event.dst_ip,
        "dst_port": event.dst_port,
        "proto": event.proto,
        "event_kind": event.event_kind,
    }


def _open_store_or_error(db: Path) -> tuple[AlertStore | None, Response | None]:
    """Open ``db`` for a single request; return ``(store, None)`` or ``(None, response)``.

    The per-request connection model (see ``create_app``'s docstring)
    means every request can fail at the open. The failure is a user
    error (bad path, missing directory, unwritable filesystem), not a
    bug, and it should not become a 500 with a traceback. The return
    type is the "either/or" that makes the caller's job explicit: it
    either gets a store to use, or a response to return, and it must
    not get both.

    The exception is caught narrowly: ``sqlite3.Error`` covers
    ``OperationalError`` ("unable to open database file") and
    ``DatabaseError`` (a corrupt file). It does **not** catch
    ``FileNotFoundError`` — that's not raised by ``sqlite3.connect``;
    SQLite creates the file. A path with a nonexistent parent
    directory raises ``OperationalError``, which is why that specific
    case is caught. Other exceptions (a ``TypeError`` from a bad
    ``Path`` argument, a programming error) propagate to Flask's
    default 500 handler, which is the right outcome: a real bug
    should traceback, not be silently converted to "the database is
    unavailable."
    """
    try:
        store = AlertStore(db)
        store.open()
        return store, None
    except sqlite3.Error:
        # The specific message is deliberately generic: see the
        # module docstring's "The error page is minimal" limitation.
        # The path is not echoed to the response.
        message = (
            "The alerts database could not be opened. "
            "The configured database path is invalid or the file is unreadable."
        )
        # Two response formats, because the two routes have different
        # consumers. The content negotiation is by ``Accept`` header:
        # ``application/json`` gets JSON, everything else gets HTML.
        # A browser sends an HTML-friendly Accept; a script with
        # ``curl`` gets JSON by default if it asks for it. This is the
        # same split as the success path.
        if request.path.startswith("/api/"):
            # ``jsonify`` returns a Response with status 200. Set the
            # status explicitly on the response object; returning the
            # 3-tuple ``(None, response, 503)`` would violate the
            # helper's declared 2-tuple return and raise ValueError in
            # the caller's unpack — which is exactly the bug this
            # comment replaces. The HTML branch below uses ``Response``
            # directly and sets ``status=503`` in the constructor, which
            # is correct; the JSON branch must do the same for the JSON
            # response, not for a tuple.
            resp = jsonify({"error": message})
            resp.status_code = 503
            return None, resp
        return None, Response(
            render_template_string(_ERROR_TEMPLATE, message=message),
            status=503,
            mimetype="text/html",
        )


def create_app(db_path: str | Path) -> Flask:
    """Build a Flask app bound to ``db_path``.

    The app does not open the database at construction time; each
    request opens a short-lived ``AlertStore`` and closes it in the
    same request handler. Rationale: Flask's dev server is threaded
    (one thread per request by default in debug mode, and even in
    production the WSGI server may be multi-threaded), and
    ``AlertStore`` is explicitly **not** thread-safe. Opening a
    connection per request sidesteps the thread-safety question
    entirely — each request has its own connection, SQLite's WAL
    mode makes the concurrent *reads* safe, and the connection is
    closed before the handler returns.

    The cost is one connection open/close per request, which is
    microseconds for a local SQLite file. The benefit is not
    needing to reason about connection sharing, pooling, or
    thread-locals for a dashboard whose traffic is "a human
    refreshing a page."

    The alternative (open once at app construction, share across
    requests) is what a production app would do with a real
    connection pool, but a pool is complexity this project does not
    need. If request volume ever becomes a problem, the fix is a
    connection pool, not a global connection — a global connection
    is the bug, not the optimization.

    A failed open is handled by ``_open_store_or_error``: the request
    returns a 503 with a clean message instead of a 500 traceback.
    See the module docstring.
    """
    app = Flask(__name__)
    db = Path(db_path)

    @app.get("/")
    def index() -> Any:
        """HTML view of the most recent alerts."""
        store, error = _open_store_or_error(db)
        if error is not None:
            return error
        assert store is not None  # _open_store_or_error returns one or the other
        try:
            # Cap at 200: the dashboard is a glance view, not a log
            # browser. A larger number would make the page slow to
            # render and hard to scroll; the JSON API with ?limit= is
            # the right place for "I need more."
            rows = store.recent_alerts(limit=200)
            total = store.count_alerts()
        finally:
            store.close()
        view_rows = [
            {
                "ts": format_ts(a.timestamp),
                "detector": a.detector,
                "severity": a.severity,
                "src_ip": a.src_ip,
                "dst_ip": a.dst_ip,
                "summary": a.summary,
            }
            for a in rows
        ]
        return render_template_string(
            _INDEX_TEMPLATE, alerts=view_rows, count=total
        )

    @app.get("/api/alerts")
    def api_alerts() -> Any:
        """JSON view of the most recent alerts.

        ``?limit=N`` caps the number of rows (default 50, max 1000).
        The cap is enforced because an unbounded ``?limit=10_000_000``
        would OOM the server; the max is a hard ceiling that is
        documented in the response (``limit`` field echoes what was
        actually used).
        """
        raw_limit = request.args.get("limit", "50")
        try:
            limit = int(raw_limit)
        except ValueError:
            return jsonify({"error": f"limit must be an integer, got {raw_limit!r}"}), 400
        if limit < 1:
            return jsonify({"error": f"limit must be >= 1, got {limit}"}), 400
        # The hard cap is a defensive ceiling, not a product decision.
        # 1000 rows of summary-only JSON is a few hundred KB; larger
        # requests start to look like "let's scrape the database,"
        # which the API does not intend to support.
        limit = min(limit, 1000)

        store, error = _open_store_or_error(db)
        if error is not None:
            return error
        assert store is not None
        try:
            rows = store.recent_alerts(limit=limit)
            total = store.count_alerts()
        finally:
            store.close()
        return jsonify(
            {
                "count": len(rows),
                "total": total,
                "limit": limit,
                "alerts": [_alert_to_dict(a) for a in rows],
            }
        )

    @app.get("/api/events")
    def api_events() -> Any:
        """JSON view of recorded observations (forensic context).

        This endpoint only returns rows if captures/replays were run
        with ``--record-events``; otherwise the ``events`` table is
        empty and ``count`` is 0. It is the dashboard's answer to
        "what traffic produced this alert?" — a client reads an
        alert's ``src_ip`` from ``/api/alerts`` and then polls
        ``/api/events?src_ip=<ip>`` to pull the matching packet
        metadata.

        Parameters:

        - ``?limit=N`` caps rows (default 50, max 1000), same ceiling
          and same OOM rationale as ``/api/alerts``.
        - ``?src_ip=<ip>`` filters to one source. It is an exact
          match, not a prefix; the store builds a parameterized query
          so the value is never interpolated into SQL.

        The ``src_ip`` filter is intentionally the only filter: it is
        the pivot an analyst actually uses. Filtering by port or proto
        is a ``curl | jq`` away on the returned rows and does not earn
        a query parameter.
        """
        raw_limit = request.args.get("limit", "50")
        try:
            limit = int(raw_limit)
        except ValueError:
            return jsonify({"error": f"limit must be an integer, got {raw_limit!r}"}), 400
        if limit < 1:
            return jsonify({"error": f"limit must be >= 1, got {limit}"}), 400
        limit = min(limit, 1000)

        # An empty ``?src_ip=`` (present but blank) is treated as "no
        # filter," not "match the empty string," because the latter can
        # never match a real observation and a blank query arg is almost
        # always a client that built the URL without a value.
        src_ip = request.args.get("src_ip") or None

        store, error = _open_store_or_error(db)
        if error is not None:
            return error
        assert store is not None
        try:
            rows = store.recent_events(limit=limit, src_ip=src_ip)
            total = store.count_events()
        finally:
            store.close()
        return jsonify(
            {
                "count": len(rows),
                "total": total,
                "limit": limit,
                "src_ip": src_ip,
                "events": [_event_to_dict(e) for e in rows],
            }
        )

    return app
