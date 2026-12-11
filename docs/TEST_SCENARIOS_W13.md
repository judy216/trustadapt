# Week 13 test scenarios (FR-11) – Student 1

Nine lab captures test the whole system on cases the Week 10 capture did not cover: attacks on every device, a
low-and-slow attack, two devices at once, a long recovery and an attack during learning. Every attack is started
by a script at a fixed second and its real start and end are saved, so Precision, Recall and F1 (Student 2) are
measured against the true attack time and not against the features.

## Scenarios

Defined in `src/trustadapt/scenarios.py` (one place for the runner, the scoring and the tests).

| Id | Capture | Length | Attack (offset, length, speed) | What it tests |
|---|---|---|---|---|
| N0 | Baseline normal | 900 s | none | Baseline for all others: 50 LEARNING windows, then 40 normal windows |
| N1 | Second normal | 600 s | none | False alarms on normal traffic the model has never seen (best on another day) |
| A1 | Flood on the thermostat | 420 s | flood therm-01 @120 s, 60 s | Detection does not depend on cam-01 |
| A2 | Port scan on the sensor | 420 s | scan sensor-01 @120 s, 30 s | failed_conn_count and its 60 s tail |
| A3 | Low-and-slow exfiltration | 420 s | exfil cam-01 @120 s, 120 s, speed 0.25, 2 hosts | The detection limit |
| A4 | Weak flood | 420 s | flood cam-01 @120 s, 60 s, speed 0.1 (about 25 packets/s) | Is it above the spike threshold? |
| A5 | Two devices at once | 420 s | flood cam-01 @120 s, 60 s + scan therm-01 @140 s, 30 s | Each device judged on its own |
| R1 | Attack then long recovery | 1140 s | flood cam-01 @120 s, 60 s, then 15 min normal | Recovery time of the score; the latch (F1) |
| P1 | Attack during learning | 900 s | exfil sensor-01 @150 s, 60 s, 4 hosts | Baseline poisoning (known limit, DESIGN_NOTES.md) |

Total about 98 minutes. All scenarios except P1 use the baseline of N0 (`--baseline-from`); N0 and P1 learn their
own baseline.

## Ground truth

Until Week 12, `anomaly/evaluate.py` called a window an attack window when a flag was set or
`failed_conn_count > 0`. That is circular: an attack that sets no flag counts as normal, so a missed attack never
lowers the recall. A3 and A4 are built to test exactly that case.

From Week 13 a window `[window_start, window_start + 10 s)` of one device is:

| Label | Rule | Used in |
|---|---|---|
| attack | overlaps an attack interval of that device (partly covered windows included) | Recall, Precision |
| tail | no overlap, but starts less than 60 s after a scan of that device ended (the 60 s rolling `failed_conn_count`) | Left out; reported apart |
| normal | everything else, including every window of a device that was not attacked | False-alarm rate, Precision |

The device simulator prints `ATTACK_START` / `ATTACK_END` (epoch time from the container, same clock as tcpdump),
and `lab/run_scenarios.py` writes them to `data/raw/w13_labels.csv`.

## B11 decision (first window of a capture)

All Week 13 captures are processed with `--drop-partial`. The first and last window of a capture are cut by the
tcpdump start and stop; in the Week 10 attack capture the first window caused 2 of the 5 false alarms (cam-01 and
sensor-01). In Week 11 the option shifted the baseline when it was applied to one capture and not the other
(Week 11 report, Section 2.2); here it is applied to all of them, N0 included, so the baseline and the scored
windows follow the same rule. Student 2 can still report the false-alarm rate with and without the first window
by processing a capture both ways.

## How to run (on the lab machine, WSL or Linux, Docker running)

```bash
cd ~/trustadapt && source .venv/bin/activate
git pull
python3 lab/run_scenarios.py --list     # the plan and the total time
python3 lab/run_scenarios.py all        # about 1 h 40 min; the lab image is rebuilt first
```

Output: `data/raw/w13_<id>_<date_time>.pcap` (one per scenario) and `data/raw/w13_labels.csv`. One scenario can be
run again on its own (`python3 lab/run_scenarios.py A3`); its new row is added to the labels file and the newest
pcap of each scenario is used.

## Device options added (`lab/device/device.py`)

- `--rate` speed factor of an attack: 1 = as before, 0.1 = ten times slower.
- `--hosts` (exfil only): number of new hosts, 1 to 8.
- Each attack prints its start and end time. The defaults give exactly the Week 10 attacks.
