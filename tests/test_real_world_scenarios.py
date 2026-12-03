"""Incident-response scenarios — the tool used the way an analyst uses it.

``test_scenarios.py`` answers "does the pipeline raise the right alerts
on realistic traffic?" This file answers the next question an analyst
asks: **"an alert fired — now what?"** The scenarios here walk the
workflows that happen *after* a detection, and the attack shapes that a
SOC actually sees but that the first scenario file did not cover:

- **``ftp_brute_force`` / ``rdp_brute_force``** — the brute-force
  detector is not SSH-only. Credential stuffing against FTP (21) and
  RDP (3389) is at least as common in the wild, and both ports are in
  the default sensitive-port list. These pin that the detector fires
  for them exactly as it does for SSH.
- **``multi_host_recon``** — one attacker sweeping ports across
  several hosts. This documents a real property of the detector: it
  keys on *source*, not on (source, destination), so a scan spread
  thin across many hosts still trips the per-source port threshold.
  A reader who assumed per-host keying learns otherwise here.
- **``two_simultaneous_attackers``** — two unrelated sources attacking
  at once. The detectors key state by source, so the two must produce
  two independent alerts; one attacker must not mask or merge with the
  other. This is the test that would catch a global-state bug.
- **``alert_storm_is_suppressed``** — a large scan that, without the
  per-source cooldown, would emit one alert *per port past the
  threshold* (a pager storm). The cooldown must collapse it to one.
  This is the alert-fatigue test: a detector that pages 130 times for
  one scan gets muted, and a muted detector is a disabled detector.
- **``cooldown_expiry_reattack``** — the other side of the cooldown.
  A second scan *after* the cooldown window must alert again; the
  cooldown suppresses a storm, it does not blind the tool to a later,
  separate attack.
- **``analyst_triage_workflow``** — the end-to-end human workflow, and
  the reason the ``events`` table exists. Replay with event recording
  on, read the alerts, pick the attacker's IP off an alert, read the
  alert's ``detail_json``, then **pivot**: pull that source's recorded
  observations back out of the store and confirm they are the traffic
  the alert described. This is "what did this host actually send?"
  answered against real stored rows.
- **``forensic_pivot_via_cli``** — the same pivot, but through the
  actual CLI (``replay --record-events`` then ``events --src-ip``), so
  the command an operator types is tested, stdout and all.
- **``dashboard_incident_review``** — the same pivot through the HTTP
  API (``/api/alerts`` then ``/api/events?src_ip=``), the path a
  future Grafana/Slack integration would take.
- **``event_recording_is_off_by_default``** — the honest-default test.
  A replay *without* ``--record-events`` must still alert but must
  write zero event rows, because event recording is opt-in by design
  (it costs a write per packet). If this ever starts recording by
  default, the cost regression should fail a test, not surprise an
  operator whose disk fills up.

Like ``test_scenarios.py``, these run against the production
``DetectorConfig()`` defaults, not lowered thresholds: a workflow that
only works with a tuned config is not the workflow a user has.
"""

from __future__ import annotations

import json

from intrusionDetection.__main__ import main
from intrusionDetection.config import DetectorConfig
from intrusionDetection.dashboard import create_app
from intrusionDetection.store import AlertStore

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _syn(src: str, dst: str, port: int, t: float):
    """One TCP SYN packet stamped at time ``t``.

    SYN with ACK clear is the "connection attempt" the brute-force and
    port-scan detectors key on. Timestamps are set explicitly so a
    scenario expresses its window in data, never in ``sleep()``.
    """
    from scapy.layers.inet import IP, TCP
    p = IP(src=src, dst=dst) / TCP(dport=port, flags="S")
    p.time = t
    return p


def _replay(pcap_path, tmp_path, *, record_events: bool, config=None):
    """Replay ``pcap_path`` and return ``(alerts, stats, db_path)``.

    Leaves the database on disk (in ``tmp_path``) so a scenario can
    reopen it the way a second tool invocation — the ``events``
    subcommand, the dashboard — would. The store is closed before
    return; each reader opens its own connection, exactly as the real
    one-writer/many-readers model does.
    """
    from intrusionDetection.capture import run_pcap
    if config is None:
        config = DetectorConfig()
    db = tmp_path / "incident.db"
    with AlertStore(db) as store:
        stats = run_pcap(pcap_path, config, store, record_events=record_events)
        alerts = store.recent_alerts(limit=1000)
    return alerts, stats, db


# ---------------------------------------------------------------------------
# Scenario: FTP brute force
# ---------------------------------------------------------------------------


def test_scenario_ftp_brute_force(synthetic_pcap, tmp_path):
    """A credential-stuffing run against FTP (port 21) fires brute_force.

    The setup: 15 SYNs from 203.0.113.7 to an internal FTP server's
    port 21 over ~1.5 seconds. Port 21 is in the default sensitive-port
    list, so the brute-force detector treats this exactly as it treats
    an SSH spray — it is a connection-rate detector, not an SSH
    detector.

    Expected: exactly one brute_force alert naming port 21. No
    port_scan (one distinct port), no spike (15 < 200 packets).
    """
    pkts = [_syn("203.0.113.7", "10.0.0.21", 21, 100.0 + i * 0.1) for i in range(15)]
    pcap = synthetic_pcap(packets=pkts)
    alerts, _stats, _db = _replay(pcap, tmp_path, record_events=False)

    brute = [a for a in alerts if a.detector == "brute_force"]
    assert len(brute) == 1
    assert "port_scan" not in [a.detector for a in alerts]
    assert json.loads(brute[0].detail_json)["dst_port"] == 21


# ---------------------------------------------------------------------------
# Scenario: RDP brute force
# ---------------------------------------------------------------------------


def test_scenario_rdp_brute_force(synthetic_pcap, tmp_path):
    """A credential-stuffing run against RDP (port 3389) fires brute_force.

    RDP password-guessing against exposed 3389 is one of the most
    common real-world intrusions. Same shape as the FTP case, different
    port, and the assertion pins that the alert names 3389 — so a
    regression that hard-coded port 22 somewhere would be caught.
    """
    pkts = [_syn("198.51.100.4", "10.0.0.50", 3389, 200.0 + i * 0.2) for i in range(12)]
    pcap = synthetic_pcap(packets=pkts)
    alerts, _stats, _db = _replay(pcap, tmp_path, record_events=False)

    brute = [a for a in alerts if a.detector == "brute_force"]
    assert len(brute) == 1
    assert json.loads(brute[0].detail_json)["dst_port"] == 3389
    assert brute[0].src_ip == "198.51.100.4"


# ---------------------------------------------------------------------------
# Scenario: multi-host reconnaissance
# ---------------------------------------------------------------------------


def test_scenario_multi_host_recon(synthetic_pcap, tmp_path):
    """One attacker scanning a few ports on each of several hosts still fires.

    The setup: 192.0.2.50 probes a different handful of services on
    each of three internal hosts (.10, .11, .12) — 18 distinct
    destination ports in total, over ~2 seconds, no single host
    scanned past the 15-port threshold on its own (6 ports each).

    This documents a deliberate property: the port-scan detector keys
    on *source*, counting distinct destination ports regardless of
    which host they were on. A recon sweep spread thin across hosts to
    stay under a per-host radar is therefore still caught, because the
    detector has no per-host radar — it has a per-source one. A reader
    who expected per-(source,host) keying finds the real behavior
    pinned here.

    Expected: exactly one port_scan alert, attributed to the attacker.
    """
    pkts = []
    t = 100.0
    # A distinct block of 6 ports per host, so the ports are different
    # across hosts (18 distinct total) rather than the same 6 repeated.
    # That is what a sweep looks like: different services probed on
    # different boxes, no single box scanned heavily.
    for block, host_suffix in enumerate((10, 11, 12)):
        for offset in range(6):
            port = 1000 + block * 100 + offset
            pkts.append(_syn("192.0.2.50", f"10.0.0.{host_suffix}", port, t))
            t += 0.1
    pcap = synthetic_pcap(packets=pkts)
    alerts, _stats, _db = _replay(pcap, tmp_path, record_events=False)

    port_scans = [a for a in alerts if a.detector == "port_scan"]
    assert len(port_scans) == 1
    assert port_scans[0].src_ip == "192.0.2.50"
    assert json.loads(port_scans[0].detail_json)["distinct_ports"] >= 15


# ---------------------------------------------------------------------------
# Scenario: two simultaneous, unrelated attackers
# ---------------------------------------------------------------------------


def test_scenario_two_simultaneous_attackers(synthetic_pcap, tmp_path):
    """Two sources attacking at the same time produce two independent alerts.

    The setup: 203.0.113.7 sprays SSH (port 22) while 198.51.100.4
    sprays RDP (port 3389), their packets interleaved in time. The
    detectors keep per-source state, so the two attacks must not merge,
    mask each other, or share a cooldown.

    Expected: exactly two brute_force alerts, one per source, naming
    the two different ports. This is the test that fails loudly if a
    future refactor accidentally makes detector state global instead of
    per-source.
    """
    pkts = []
    for i in range(12):
        t = 100.0 + i * 0.1
        pkts.append(_syn("203.0.113.7", "10.0.0.9", 22, t))
        pkts.append(_syn("198.51.100.4", "10.0.0.50", 3389, t + 0.05))
    pcap = synthetic_pcap(packets=pkts)
    alerts, _stats, _db = _replay(pcap, tmp_path, record_events=False)

    brute = [a for a in alerts if a.detector == "brute_force"]
    assert len(brute) == 2
    by_src = {a.src_ip: json.loads(a.detail_json)["dst_port"] for a in brute}
    assert by_src == {"203.0.113.7": 22, "198.51.100.4": 3389}


# ---------------------------------------------------------------------------
# Scenario: alert-storm suppression
# ---------------------------------------------------------------------------


def test_scenario_alert_storm_is_suppressed(synthetic_pcap, tmp_path):
    """A huge scan collapses to a single alert, not one alert per port.

    The setup: 150 distinct ports from one source in under 1.5 seconds
    — a loud, fast scan. Without the per-source cooldown the detector
    would fire on the 15th port and then again on the 16th, 17th, ...
    150th, because the window still holds 15+ distinct ports at every
    step: ~136 alerts for one scan. That is a pager storm, and a tool
    that pages 136 times for one event gets silenced by its operator.

    Expected: exactly one port_scan alert. The cooldown is what turns
    "136 pages" into "one page," and this test pins that it does.

    (The scan is kept to 150 packets, below the 200-packet per-source
    spike threshold, so this isolates the port-scan cooldown rather
    than also tripping the spike detector.)
    """
    pkts = [_syn("192.0.2.80", "10.0.0.9", 1000 + i, 100.0 + i * 0.01) for i in range(150)]
    pcap = synthetic_pcap(packets=pkts)
    alerts, _stats, _db = _replay(pcap, tmp_path, record_events=False)

    port_scans = [a for a in alerts if a.detector == "port_scan"]
    assert len(port_scans) == 1, (
        f"cooldown failed to suppress the storm: {len(port_scans)} port_scan alerts"
    )
    assert "spike" not in [a.detector for a in alerts]


# ---------------------------------------------------------------------------
# Scenario: cooldown expiry — a later scan alerts again
# ---------------------------------------------------------------------------


def test_scenario_cooldown_expiry_reattack(synthetic_pcap, tmp_path):
    """A second scan after the cooldown window fires a second alert.

    The setup: the same source scans 20 ports at t≈100 (fires once,
    then cooldown of 60s), goes quiet, and scans 20 fresh ports again
    at t≈200 — well past the 60-second cooldown. The cooldown is meant
    to suppress a *storm*, not to blind the detector to a *later,
    separate* attack.

    Expected: exactly two port_scan alerts, the second at least 60
    seconds after the first. This is the complement of the
    storm-suppression test: together they pin that the cooldown
    suppresses duplicates within a burst but not a genuine re-attack.
    """
    pkts = []
    for i in range(20):
        pkts.append(_syn("192.0.2.90", "10.0.0.9", 2000 + i, 100.0 + i * 0.01))
    for i in range(20):
        pkts.append(_syn("192.0.2.90", "10.0.0.9", 4000 + i, 200.0 + i * 0.01))
    pcap = synthetic_pcap(packets=pkts)
    alerts, _stats, _db = _replay(pcap, tmp_path, record_events=False)

    port_scans = sorted(
        (a for a in alerts if a.detector == "port_scan"), key=lambda a: a.timestamp
    )
    assert len(port_scans) == 2
    assert port_scans[1].timestamp - port_scans[0].timestamp >= 60.0


# ---------------------------------------------------------------------------
# Scenario: the analyst triage workflow (the reason events exist)
# ---------------------------------------------------------------------------


def _mixed_incident_pcap(synthetic_pcap):
    """A pcap with one attacker (SSH spray) and one benign host.

    Returns (pcap_path, attacker_ip, benign_ip). The benign host is
    present so the forensic pivot has something to *exclude*: a src-IP
    filter that returned the benign host's traffic too would be a bug,
    and the triage scenario checks that it does not.
    """
    attacker = "203.0.113.66"
    benign = "10.0.0.25"
    pkts = []
    # Attacker: 14 SYNs to SSH over ~1.4s → one brute_force alert.
    for i in range(14):
        pkts.append(_syn(attacker, "10.0.0.9", 22, 500.0 + i * 0.1))
    # Benign host: a handful of ordinary HTTPS connection attempts,
    # spread out, to a normal web port — nothing that should alert.
    for i in range(4):
        pkts.append(_syn(benign, "93.184.216.34", 443, 500.0 + i * 5.0))
    return synthetic_pcap(packets=pkts), attacker, benign


def test_scenario_analyst_triage_workflow(synthetic_pcap, tmp_path):
    """Replay → read alert → pivot to the traffic behind it, against the store.

    This is the full human workflow the ``events`` table exists for:

    1. An analyst replays a capture with ``--record-events`` on.
    2. They read the alerts and see a brute_force detection.
    3. They take the attacker's IP *off the alert* and read the
       alert's ``detail_json`` to learn the targeted port and attempt
       count.
    4. They **pivot**: ask the store for that source's recorded
       observations — "what did this host actually send?" — and get
       back the raw packet metadata.
    5. They confirm the pivoted traffic matches the alert's story
       (all SSH SYNs from the attacker) and that the benign host's
       traffic is *not* swept in by the filter.

    Every step runs against real stored rows, so this test fails if
    recording, the src-IP filter, or the alert/event join drift apart.
    """
    pcap, attacker, benign = _mixed_incident_pcap(synthetic_pcap)
    alerts, _stats, db = _replay(pcap, tmp_path, record_events=True)

    # Step 2–3: find the detection and read its context off the alert.
    brute = [a for a in alerts if a.detector == "brute_force"]
    assert len(brute) == 1
    incident = brute[0]
    assert incident.src_ip == attacker
    detail = json.loads(incident.detail_json)
    assert detail["dst_port"] == 22
    assert detail["attempts"] >= 10

    # Step 4–5: pivot to the traffic behind the alert.
    with AlertStore(db) as store:
        attacker_events = store.recent_events(limit=1000, src_ip=attacker)
        benign_events = store.recent_events(limit=1000, src_ip=benign)
        total_events = store.count_events()

    # The attacker's recorded traffic is exactly the SSH SYNs.
    assert len(attacker_events) == 14
    assert {e.dst_port for e in attacker_events} == {22}
    assert {e.event_kind for e in attacker_events} == {"syn"}
    assert all(e.src_ip == attacker for e in attacker_events)

    # The filter is an exact source match: the benign host is pulled
    # separately and is never mixed into the attacker's pivot.
    assert len(benign_events) == 4
    assert all(e.src_ip == benign for e in benign_events)

    # Every observation was recorded, attacker and benign alike —
    # recording is not alert-gated, which is what makes "what else did
    # this host do, before and after?" answerable.
    assert total_events == 14 + 4


# ---------------------------------------------------------------------------
# Scenario: the forensic pivot through the real CLI
# ---------------------------------------------------------------------------


def test_scenario_forensic_pivot_via_cli(synthetic_pcap, tmp_path, capsys):
    """The pivot as an operator types it: replay --record-events, then events.

    Runs the actual CLI entry point twice — once to replay and record,
    once to dump the attacker's events — and checks the second
    command's stdout. This exercises argument parsing, the store round
    trip, and the ``events`` table-formatting code, i.e. the surface a
    person actually touches.

    Expected: the replay reports events were recorded; the filtered
    ``events`` dump shows the attacker's SSH traffic and not the
    benign host's.
    """
    pcap, attacker, benign = _mixed_incident_pcap(synthetic_pcap)
    db = str(tmp_path / "cli_incident.db")

    rc_replay = main(["replay", "--pcap", str(pcap), "--db", db, "--record-events"])
    replay_out = capsys.readouterr().out
    assert rc_replay == 0
    assert "events recorded: 18" in replay_out

    rc_events = main(["events", "--db", db, "--src-ip", attacker])
    events_out = capsys.readouterr().out
    assert rc_events == 0
    assert attacker in events_out
    assert benign not in events_out
    assert "14 event(s)." in events_out
    # The forensic view shows the connection tuple, not a human
    # summary: the targeted SSH port must be visible in the dump.
    assert ":22" in events_out


def test_scenario_events_cli_hint_when_recording_was_off(synthetic_pcap, tmp_path, capsys):
    """Querying events after a non-recording replay hints at the missing flag.

    An operator who forgets ``--record-events`` and then runs
    ``events`` gets an empty table. The common cause is the missing
    flag, so the empty-result message says so rather than leaving them
    to wonder whether the attack simply produced no traffic. This pins
    that guidance.
    """
    pcap, attacker, _benign = _mixed_incident_pcap(synthetic_pcap)
    db = str(tmp_path / "norec.db")

    assert main(["replay", "--pcap", str(pcap), "--db", db]) == 0
    capsys.readouterr()
    rc = main(["events", "--db", db, "--src-ip", attacker])
    out = capsys.readouterr().out
    assert rc == 0
    assert "--record-events" in out


# ---------------------------------------------------------------------------
# Scenario: the forensic pivot through the dashboard HTTP API
# ---------------------------------------------------------------------------


def test_scenario_dashboard_incident_review(synthetic_pcap, tmp_path):
    """The pivot over HTTP: /api/alerts to spot it, /api/events to drill in.

    The path a future integration (a Slack bot, a Grafana panel) takes:
    poll the alerts endpoint, read an alert's ``src_ip``, then query
    the events endpoint filtered to that source to pull the supporting
    traffic. Runs against Flask's test client, no server process.

    Expected: the alerts API surfaces the brute_force detection with
    the attacker's IP, and the events API returns only that source's
    observations when filtered.
    """
    pcap, attacker, _benign = _mixed_incident_pcap(synthetic_pcap)
    _alerts, _stats, db = _replay(pcap, tmp_path, record_events=True)

    client = create_app(db).test_client()

    alerts_resp = client.get("/api/alerts")
    assert alerts_resp.status_code == 200
    alert_body = alerts_resp.get_json()
    attacker_alerts = [
        a for a in alert_body["alerts"]
        if a["detector"] == "brute_force" and a["src_ip"] == attacker
    ]
    assert len(attacker_alerts) == 1

    events_resp = client.get(f"/api/events?src_ip={attacker}")
    assert events_resp.status_code == 200
    event_body = events_resp.get_json()
    assert event_body["src_ip"] == attacker
    assert event_body["count"] == 14
    assert {e["dst_port"] for e in event_body["events"]} == {22}
    assert all(e["src_ip"] == attacker for e in event_body["events"])

    # And the unfiltered endpoint sees both hosts' traffic.
    all_events = client.get("/api/events").get_json()
    assert all_events["total"] == 18


# ---------------------------------------------------------------------------
# Scenario: event recording is off by default
# ---------------------------------------------------------------------------


def test_scenario_event_recording_is_off_by_default(synthetic_pcap, tmp_path):
    """A replay without --record-events alerts but records zero events.

    Event recording costs a database write per observation, so it is
    opt-in. A capture that silently recorded every packet by default
    would be a disk-space and performance surprise for an operator
    running a long live capture. This pins the honest default:
    detection still works, the events table stays empty, and the stats
    report zero events recorded.

    If a future change flips the default to on, this test fails — which
    is the intended early warning, not a nuisance.
    """
    pkts = [_syn("203.0.113.7", "10.0.0.21", 21, 100.0 + i * 0.1) for i in range(15)]
    pcap = synthetic_pcap(packets=pkts)
    alerts, stats, db = _replay(pcap, tmp_path, record_events=False)

    assert any(a.detector == "brute_force" for a in alerts)
    assert stats.events_written == 0
    with AlertStore(db) as store:
        assert store.count_events() == 0
