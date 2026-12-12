# Week 13: dashboard tests on the FR-11 captures – Student 4

The dashboard was checked on all nine Week 13 captures and tells the same story as the evaluation in every
case: the same Trust Score in all 1,315 scored windows, the same final access level per device, an explanation
for each of the 72 anomalous windows, and all five pages render without an error (45 page runs). Five display problems were found and fixed (D1–D5).

Run: `pytest -q tests/test_dashboard_w13.py` (75 tests). In the app, the captures appear in the Scenario list as
"Week 13 - <id> <title>" (`dashboard/data.py`: `w13_scenarios()`, `load_w13()`), scored against the N0 baseline
like `anomaly/evaluate_w13.py`; N0 and P1 learn from their own first 50 windows.

## Results

| Capture | Cards (final applied level) | Banner |
|---|---|---|
| N0, N1 | all Trusted | All scored devices are Trusted. No action needed. |
| A1 | therm-01 Blocked, others Trusted | therm-01: Blocked |
| A2 | sensor-01 Blocked, others Trusted | sensor-01: Blocked |
| A3, A4 | cam-01 Blocked, others Trusted | cam-01: Blocked |
| A5 | cam-01 and therm-01 Blocked, sensor-01 Trusted | therm-01, cam-01: Blocked |
| R1 | cam-01 Blocked (score back at 100, latched), others Trusted | cam-01: Blocked |
| P1 | cam-01, therm-01 Trusted; sensor-01 No baseline | warning: sensor-01 needs an administrator |

## Problems found and fixed

| # | Problem | Fix |
|---|---|---|
| D1 | `evaluate_w13.py` sent the 50 learning windows of N0 and P1 through the Trust Score engine before scoring started, so P1 scores differed from the dashboard by up to 6.3 points | Learning windows are now skipped before the engine starts, as the dashboard does. Precision, Recall and F1 are unchanged; the lowest healthy score in ACCESS_W13.md moved from 87.8 to 90.8 |
| D2 | P1: the banner said "All scored devices are Trusted. No action needed." while sensor-01 had no baseline because learning was refused | The banner turns yellow and names the device: "learning was refused ...; an administrator must check the device and re-run learning" |
| D3 | P1: the sensor-01 card said "no score until the baseline (50 windows) is complete", but the baseline was refused, not unfinished | The card now says learning was refused and an administrator must re-run it |
| D5 | The event log (Overview, Device, Alerts) listed the score's own level, so in R1 cam-01 appeared to go "Blocked -> Quarantined -> Suspicious -> Trusted" while its card said Blocked | The log now shows the level that applies (FR-07 policy), the same as the cards; in R1 the last change is "Quarantined -> Blocked" |
| D4 | The note under the cards said "Network enforcement (FR-08) is not active yet" | Now: "FR-08 runs in dry-run: each change is logged with its nftables commands, no rule is installed" |

## Screenshots (`docs/screenshots/`)

| File | Shows |
|---|---|
| `w13_R1_overview.png` | R1: cam-01 Blocked by the latch while its score is back at 100 |
| `w13_A5_overview.png` | A5: two devices Blocked at the same time, sensor-01 Trusted |
| `w13_P1_overview.png` | P1: the yellow banner and the "No baseline" card |
| `w13_A3_explain.png` | A3 low-and-slow exfiltration: the explanation of the first detected window (data sent 23x normal) |
| `w13_R1_device.png` | R1: cam-01 events with the applied level (Blocked to the end) |

## Open point for the team

The R1 card shows "Blocked" with a score of 100 and "+9.4 in the last minute". This is the agreed behaviour (the
score keeps being computed, the latch holds the access), but a reader may find it confusing. Proposal: add
"Awaiting release" under the level when the latch holds a device whose score is above 80.
