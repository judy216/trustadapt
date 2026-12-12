# Week 13 results: Precision, Recall and F1 (NFR-02) – Student 2

On the eight scored scenarios the detector found every attack window (Recall 1.000, 49 of 49), with
Precision 0.831, F1 0.907 and a false-alarm rate of 0.8% (10 of 1,178 normal windows). The ground truth is the
real attack time printed by the device (docs/TEST_SCENARIOS_W13.md), not the features.

Reproduce: `python -m trustadapt.anomaly.evaluate_w13` (data in `data/processed/w13/`, labels in
`data/processed/w13/w13_labels.csv`). Recorded by Fatimah on 2026-12-12; all nine captures pass `validate` against
their pcaps. Processed with `--drop-partial` (B11 decision); attack scenarios use the N0 baseline.

## Per scenario

| Scenario | TP | FN | FP | TN | Precision | Recall | F1 | False-alarm rate |
|---|---|---|---|---|---|---|---|---|
| N0 baseline normal (after learning) | 0 | 0 | 0 | 114 | – | – | – | 0.0% |
| N1 second normal | 0 | 0 | 2 | 175 | – | – | – | 1.1% |
| A1 flood on therm-01 | 7 | 0 | 1 | 115 | 0.875 | 1.000 | 0.933 | 0.9% |
| A2 scan on sensor-01 | 4 | 0 | 0 | 110 | 1.000 | 1.000 | 1.000 | 0.0% |
| A3 low-and-slow exfil, cam-01 | 13 | 0 | 0 | 107 | 1.000 | 1.000 | 1.000 | 0.0% |
| A4 weak flood (0.1), cam-01 | 7 | 0 | 2 | 114 | 0.778 | 1.000 | 0.875 | 1.7% |
| A5 two devices at once | 11 | 0 | 0 | 106 | 1.000 | 1.000 | 1.000 | 0.0% |
| R1 attack + 15 min recovery | 7 | 0 | 5 | 327 | 0.583 | 1.000 | 0.737 | 1.5% |
| **All (except P1)** | **49** | **0** | **10** | **1,168** | **0.831** | **1.000** | **0.907** | **0.8%** |

The 60 s after each scan (A2, A5: 12 windows) are left out as "tail"; 10 of them were also flagged, as expected
from the rolling `failed_conn_count`.

## Per attack

| Scenario | Device | Attack | Attack windows | Detected | First detection after start | Lowest score |
|---|---|---|---|---|---|---|
| A1 | therm-01 | flood | 7 | 7 | 7.6 s | 0 |
| A2 | sensor-01 | scan | 4 | 4 | 4.8 s | 0 |
| A3 | cam-01 | exfil, speed 0.25, 2 hosts | 13 | 13 | 4.7 s | 0 |
| A4 | cam-01 | flood, speed 0.1 | 7 | 7 | 4.4 s | 0 |
| A5 | therm-01 | scan | 4 | 4 | 9.1 s | 0 |
| A5 | cam-01 | flood | 7 | 7 | 9.1 s | 0 |
| R1 | cam-01 | flood | 7 | 7 | 3.2 s | 0 |

Every attack is caught in its first window (delay below one 10 s window). In R1 the Trust Score returns to
Trusted (80) 443 s (about 7.4 min) after the flood ends; this is the score only, the access level stays Blocked
because of the latch (F1, Student 3).

## B11: with and without the partial windows

Same captures, processed both ways:

| | Precision | Recall | F1 | False alarms | False-alarm rate |
|---|---|---|---|---|---|
| `--drop-partial` (used) | 0.831 | 1.000 | 0.907 | 10 | 0.8% |
| keep partial windows | 0.628 | 1.000 | 0.772 | 29 | 2.4% |

Dropping the cut first and last windows removes 19 of 29 false alarms and changes no detection, which confirms
the B11 decision on new data.

## Findings

1. **Most false alarms are "too quiet" windows.** 9 of the 13 false alarms (10 scored + 3 in P1) have no feature
   above normal: cam-01 sent 2 posts in a window instead of 3–4 (`connection_count` and `packet_rate_10s` at
   z = -2.4). Less traffic than normal is not an attack sign for these features. Proposal for the team: count only
   upward deviations for the volume features (packet rate, bytes, connections, new destinations, failed
   connections) in the z-score part. Not changed this week; it would change the Trust Score.
2. **Attack during learning (P1) is refused, not learned.** `build_baseline` refused sensor-01: 7 of its first 50
   windows are far outside its own range (BaselineContaminated). The poisoned baseline is never used; the device
   stays without a profile until an administrator re-runs learning. The other two devices learned normally
   (3 false alarms, 3.9%).
3. **Low-and-slow is still caught.** A3 (exfil at a quarter speed to 2 hosts) and A4 (flood at a tenth, about 25
   packets/s) were detected in every window; `new_destination_count` and `unusual_port_flag` carry them.
4. **Recovery is slow by design.** From 0 back to 80 takes about 7.4 min of normal traffic (recovery steps of
   2, 4 and 6 points). Whether this is too slow for the demo is a team decision.
