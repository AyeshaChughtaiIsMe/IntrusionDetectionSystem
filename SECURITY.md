# Security Policy and Authorized Use

## Authorized use only

`intrusionDetection` is a **network monitoring tool**. It observes traffic on a network interface or reads packet capture files and records alerts about suspicious patterns (port scans, connection-rate brute force, traffic spikes).

**You may run this tool only against networks and traffic you own, or for which you have explicit written authorization to monitor.** Monitoring traffic on a network you do not own or administer is, depending on jurisdiction, a criminal offense (in the US, for example, the Computer Fraud and Abuse Act; in the UK, the Computer Misuse Act; in the EU, national implementations of the Directive on attacks against information systems). This tool does not change that fact. Installing it does not grant you permission to use it anywhere.

If you are uncertain whether you have authorization, you do not. Stop and ask the network owner in writing before you run it.

## What this tool does

- Passively observes packet metadata (source/destination IP, destination port, protocol, TCP flags, timestamp) on an interface you point it at, or reads a pcap file you supply.
- Runs four heuristic detectors over that metadata: per-source port scan, per-source connection-rate brute force against sensitive ports, per-source packet-rate spike, and global traffic-volume spike.
- Writes **alerts** to a local SQLite database. Optionally — only when started with `--record-events` — it also writes a minimal, tailored
  **events** row per observation, for forensic context. Event recording is off by default.
- Serves a read-only local Flask dashboard and JSON API over that database.

## What this tool does **not** do

- It does not capture, store, or display packet payloads, credentials, cookies, tokens, or application-layer content. It stores packet **metadata
  only**. There is no DPI, no reassembly, no payload export path, and the database schema has no column for payload bytes by design.
- It does not inject, modify, or block traffic. It is passive only — no ARP spoofing, no TCP RST injection, no firewall integration.
- It does not attempt to authenticate to anything, brute-force credentials, or interact with the services whose ports it observes.
- It is not a substitute for a production IDS/IPS (Suricata, Zeek, Snort). It is a demonstration of detection logic and data flow, not a hardened security product.

## Where data is stored

By default, the tool writes its SQLite database to `alerts.db` in the **current working directory** (the directory you are in when you run the
command). Every subcommand that touches the database accepts `--db PATH` to override this. The dashboard and the `alerts` subcommand read the same file; capture and replay write to it.

**The default is a directory-relative path, not a fixed location.** If you run the tool from different directories, you will get different databases, and a capture run from directory A will not be visible to a dashboard started from directory B. This is standard CLI behavior, and it is stated here because "where did my alerts go" is a question the default invites if you do not know it.

## Data handling and privacy

- **The SQLite database contains network metadata.** Even though no payloads are stored, IP addresses and port activity are personal data in many
  jurisdictions (e.g. under GDPR). Treat a generated `alerts.db` the same way you would treat a packet capture: do not commit it, do not share it, do not upload it to a public artifact store.
- `.gitignore` excludes `*.db`, `*.pcap`, `*.pcapng`, and `*.cap` for this reason. If you find one of those in a commit, that is a bug — open an
  issue rather than "fixing" it silently in a later commit, because it is already in history.
- The tool retains alerts indefinitely by default. There is no automatic retention/expiry mechanism in this version. If you run it for an extended period on a real network, you are responsible for pruning the database and for any data-protection obligations that follow from retaining it.
- The `events` table is deliberately minimal: `timestamp`, `src_ip`, `dst_ip`, `dst_port`, `proto`, `event_kind`. No payload, no hostname
  resolution, no geolocation, no user-agent. This is a scope choice: the detectors do not need more than this, so the tool does not collect more
  than this.
- **Event recording is opt-in (`--record-events`) and records every observation, not only the ones that triggered an alert.** That is a
  larger privacy footprint than alerts alone — it is a metadata record of all observed traffic for the run — and it grows with traffic volume. It
  is off by default for exactly this reason. Turn it on for a bounded replay or an active investigation, treat the resulting database as you
  would a packet capture, and prune it when the investigation is done.

### A note on what the schema does and does not enforce

The `alerts` and `events` tables are SQLite `STRICT` tables, and the fields the detectors and dashboard rely on carry `typeof(...)` `CHECK` constraints. **These constraints are not a guarantee of type safety against a caller that bypasses the `AlertStore` write methods.** SQLite applies type affinity to values on insert before it checks `STRICT`, so a coercible wrong-typed value — `dst_port="22"` into an `INTEGER` column — is coerced to `22` and accepted. Strict enforcement of the *Python* type is the value-object layer's job (`Alert` and `EventRow` validate their fields in `__post_init__`). A direct `sqlite3` insert that bypasses the value objects can put a coercible value into a column whose declared type says otherwise.

This is documented in `store.py`'s module docstring ("Type enforcement: three layers") and in `TESTING.md`'s findings. It is stated here because a reader of the schema file might otherwise assume `STRICT` + `CHECK` means "the database rejects all wrong types," and it does not.

## The `__global__` sentinel

The `alerts` table declares `src_ip` `NOT NULL` because every detector has a source — except one. The global spike detector fires on *aggregate* traffic and has no single source, so it writes the sentinel string `"__global__"` to `alerts.src_ip`. This value is not an IP address and cannot collide with one.

**Queries that group or filter by `src_ip` must treat `"__global__"` as its own bucket.** A query that assumes every `src_ip` is a real IP will either miss the global-spike alerts or fail to parse them. The sentinel is documented in `detectors/global_spike.py` and in `store.py`'s schema
comment.

## The dashboard

The dashboard is a **read-only**, **localhost-bound** Flask app. It reads
the SQLite database and serves HTML and JSON. It has:

- **No authentication.** No login, no shared secret, no API key.
- **No TLS.** The default is `http://127.0.0.1:5000`.
- **No rate limiting.**
- **No CSRF protection** (there are no state-changing requests, so CSRF is
  not relevant, but it is named because "no CSRF" and "no CSRF *because
  it's read-only*" are different claims).
- **No security headers** (no CSP, no HSTS, no X-Frame-Options).

The default bind is `127.0.0.1`, which means the dashboard is reachable only from the machine it runs on. **Do not expose it.** The absence of authentication and TLS is not an oversight — adding half of each would suggest the dashboard is safe to expose when it is not. If you need a dashboard reachable from elsewhere, put it behind a reverse proxy that terminates TLS and enforces authentication; do not expose the Flask dev server directly.

## Privileges

- Live capture on Windows requires **Npcap** installed and the process run as **Administrator**. Running elevated grants broad system access; run only trusted code. This tool's elevation requirement is documented in README/TESTING; a failure to capture without elevation is expected behavior, not a bug.
- On Linux, live capture requires `CAP_NET_RAW` (typically `sudo`, or `setcap cap_net_raw+ep` on the interpreter). Running the tool as root when it does not need to be root for anything else is a bad habit; prefer capabilities or a dedicated user.
- Offline pcap replay does **not** require elevation. It reads a file.
- The dashboard does **not** require elevation. It reads a file.

## Reporting a vulnerability in this tool

This is a personal project, not a maintained product. If you find a security issue in the code itself (e.g. a path traversal in the dashboard, SQL injection in the store, a malformed pcap that crashes the parser), open an issue on the GitHub repository with a description and, if possible, a minimal reproduction. Do not include real captured traffic or real IPs in the report; redact or synthesize.

There is no bug bounty and no SLA. Please do not test the tool against networks you do not own while "looking for bugs" — see the authorized-use section above.

## Scope of this document

This document describes what the tool does and does not do, where it stores data, what the dashboard exposes, and the legal and ethical conditions of its use. It is **not** a security guarantee for the networks you monitor with it, and it does not describe a hardened deployment. If you deploy this on a network, you are the operator and you own the consequences.