# Examples

## `demo.py` — end-to-end walkthrough

A self-contained demonstration of the whole pipeline. It needs no network, no elevation, and no committed capture files.

```bash
python examples/demo.py
```

What it does:

1. Synthesizes a short slice of traffic into a temporary pcap — ordinary HTTPS browsing mixed with an SSH credential spray and a port scan.
2. Replays it through the real detectors with event recording on.
3. Prints the alerts an analyst would see, then **pivots** from the brute-force attacker's IP to the exact recorded observations that produced its alert.

The traffic is generated in source (not shipped as a binary pcap) so it is readable and cannot leak real captured data — the same rationale the test suite uses. Because the demo reads whatever the pipeline actually produced, its output tracks the detectors: change a threshold and the printed counts change with it.

The script is a thin narrator over the public API (`run_pcap` + `AlertStore`), the same entry points the CLI drives. The equivalent CLI session is printed at the end of the run.

## Demo Output

======================================================================
1. Generating a slice of traffic (benign + SSH spray + port scan)
======================================================================
   wrote synthetic capture: demo.pcap

======================================================================
2. Replaying it through the detectors (with --record-events)
======================================================================
   packets observed : 63
   alerts written   : 2
   events recorded  : 63

======================================================================
3. The alerts an analyst would see
======================================================================
   1. [high  ] port_scan    198.51.100.7    Port scan from 198.51.100.7: 15 distinct ports in 10s
   2. [high  ] brute_force  203.0.113.66    Connection-rate brute force from 203.0.113.66: 10 SYN attempts to port 22 in 30s

======================================================================
4. Forensic pivot: what did 203.0.113.66 actually send?
======================================================================
   alert context: 10 attempts to port 22
   first 5 recorded observations from 203.0.113.66:
     1970-01-01T00:18:21+00:00  tcp  syn    -> 10.0.0.9:22
     1970-01-01T00:18:21+00:00  tcp  syn    -> 10.0.0.9:22
     1970-01-01T00:18:21+00:00  tcp  syn    -> 10.0.0.9:22
     1970-01-01T00:18:21+00:00  tcp  syn    -> 10.0.0.9:22
     1970-01-01T00:18:21+00:00  tcp  syn    -> 10.0.0.9:22

======================================================================
Done
======================================================================
   This is the same pipeline the CLI drives. To do it yourself:
     intrusion-detection replay --pcap <file> --db alerts.db --record-events
     intrusion-detection alerts --db alerts.db
     intrusion-detection events --db alerts.db --src-ip <attacker-ip>


