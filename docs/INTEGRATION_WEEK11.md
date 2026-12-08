# Integration Report - Week 11

**Task:** Test integration end-to-end (Week 11: "Develop core UI and integrate with behavior monitoring system")
**Owner:** Student 5 - Integration & Docs (Fatimah Alruthea)
**Date:** 2026-12-08
**Code tested:** `main` after PR #24 (commit `ea07278`)
**Test file:** `tests/test_e2e_week11.py`

## 1. Summary

All Week 11 work was reviewed, tested, and merged into `main`. The system now works as one chain, from a captured pcap to the access level shown on the dashboard:

```
pcap -> features (FR-03) -> shared SQLite store -> dashboard data feed
     -> anomaly detector + Trust Score (FR-05/06) -> access policy (FR-07) -> dashboard cards (FR-10)
```

| Check | Result |
|---|---|
| Full test suite on `main` + the new end-to-end tests | **154 passed, 1 xfailed** (known limit, see section 6) |
| End-to-end tests (`tests/test_e2e_week11.py`) | **11 / 11 passed** (about 30 s) |
| Real attack capture | 23/23 attack windows detected; cam-01 ends at **4.0 -> Blocked**; therm-01 and sensor-01 **Trusted** |
| Real normal capture | All 3 devices stay **Trusted** the whole time (lowest score 90.16) |
| Dashboard vs `evaluate.py` (B10) | Same severity, score and level for every window |
| SQLite store vs CSV | Same scores for every window |

## 2. Pull requests reviewed and merged in Week 11

Each PR was tested on its own and merged together with the others before approval.

| PR | Owner | Content | Tests (alone) | Result |
|---|---|---|---|---|
| #19 | Student 1 | Data feed: capture column in the SQLite store, dashboard reads the store; `--drop-partial` | 89 passed | Merged |
| #20 | Student 2 | Trust Score parameter sweep (NFR-02) | 86 passed | Merged |
| #23 | Student 3 | Access levels shown in the UI (`policy/`, FR-07) | 113 passed | Merged |
| #21 | Student 1 | B8 baseline formats, B4 reproduce check, TCP endings | 103 passed, 1 xfailed | Merged |
| #22 | Student 4 | Core dashboard UI (FR-10): status cards, event log, filters | 106 passed | Merged (conflict in `BUG_LOG.md` resolved: B8 from #21, B9/B10 from #22) |
| #24 | Student 5 | Wire `access_levels()` to the FR-07 policy; cards show the applied level | 143 passed, 1 xfailed | Merged (approved by Student 3) |

Merge order: #19 -> #20 -> #23 -> #21 -> #22 -> #24. Before each merge the PRs were tested merged together (#19 + #20: 92 passed; #21 + #22 + #23: 138 passed, 1 xfailed). On `main` after the last merges: 138 passed (after #22) and 143 passed (after #24), each with 1 xfailed.

## 3. What the end-to-end test checks

### Part A - synthetic pcaps (runs on every machine)
The test generates a normal and an attack pcap (`features/synth.py`, fixed seed) and runs them through every module, with nothing skipped or mocked.

| Test | Checks | Result |
|---|---|---|
| A1 | Features follow the schema: 20 columns, 3 devices, no duplicate windows | Pass |
| A2 | What the dashboard reads from SQLite is exactly what the pipeline wrote | Pass |
| A3 | Every window is scored exactly once; all scores are between 0 and 100 | Pass |
| A4 | Every attack window is detected, and only on cam-01; cam-01 falls below 20 | Pass |
| A5 | One access row per scored window; the policy uses the engine score unchanged; `enforced` = 0 | Pass |
| A6 | The policy never gives more access than the score alone allows | Pass |
| A7 | Once Blocked, cam-01 stays Blocked even after its score recovers (rule F1) | Pass |
| A8 | Cards and the headline show the applied level (cam-01 Blocked, others Trusted) | Pass |

### Part B - real lab captures (`data/processed/`, skipped if missing)

| Test | Checks | Result |
|---|---|---|
| B1 | Scoring the attack capture from SQLite gives exactly the same result as from CSV | Pass |
| B2 | Attack capture: 23/23 attack windows found; cam-01 final score 4.0, Blocked (latched); others Trusted on the policy and the cards | Pass |
| B3 | Normal capture: no score below 80; all devices Trusted on the policy, the cards and the headline | Pass |

## 4. Results on the real captures

| Capture | Windows | Attack windows found | False alarms | Final levels |
|---|---|---|---|---|
| Normal (`normal_20261119_024550`) | 216 (72 per device) | - | 2 / 216 | cam-01, therm-01, sensor-01: Trusted |
| Attack (`attack_20261119_030826`) | 219 (73 per device) | 23 / 23 | 5 / 196 | cam-01: Blocked (latched); therm-01, sensor-01: Trusted |

Lowest score per device: normal capture: cam-01 90.16, therm-01 93.50, sensor-01 100. Attack capture: cam-01 0.0, sensor-01 88.64, therm-01 100.
The false alarms never moved a normal device out of Trusted.

On the attack capture, cam-01 is Blocked from window 46 of 73 to the end. In 4 windows the applied level is stricter than the score alone (the latch and the slower way back up). On the normal capture the applied level and the score level are always the same.

## 5. Decisions taken during integration

1. **Status cards show the level the policy applies, not only the level of the score** (#24).
   Reason: FR-07 is a zero-trust rule. A device that was Blocked should not get its access back on its own because its score went up again.
   Effect: in the synthetic attack sample, cam-01's last score is 32 (Quarantined by score alone), but the card shows Blocked, because the device fell to 0 earlier. Two assertions in `test_dashboard_ui.py` were updated for this. Approved by Student 3 in #24.
2. **Bug log:** B4, B8, B9 and B10 are now Resolved (see `BUG_LOG.md`).

## 6. Open points and known limits

| Point | Owner | Note |
|---|---|---|
| Rules F1-F3 in `ACCESS_ENFORCEMENT_REVIEW.md` are still marked "proposal" | Team | F1 is already used by the dashboard (#24). Mark F1-F3 Agreed or Changed. |
| FR-08 enforcement is not active (`enforced` = 0, `settings.ENFORCE = False`) | Student 3 | The dashboard shows the access decision; no network rule is applied yet. |
| Administrator release of a Blocked device is not in the UI | Student 3 / 4 | `DevicePolicy.release()` exists; no dashboard button yet. |
| xfailed test `test_port_reuse_within_10s_counts_two` | Student 1 | Known NFStream limit: the same 5-tuple reused within 10 s is one flow. Rare in the lab (Linux TIME_WAIT is 60 s). |
| B7: evaluate table differs by 1-3 windows from the PR #10 description | Student 2 | Still open. |
| `--drop-partial` effect on the real captures | Student 1 | Documented in #21; not used by the end-to-end test. |
| SHAP explanations (FR-09) | Student 3 | Week 12. `integrations.explanations()` still returns None. |

## 7. How to reproduce

```
pip install -r requirements.txt && pip install -e .
pytest -q tests/test_e2e_week11.py     # end-to-end test only (about 30 s)
pytest -q                              # full suite: 154 passed, 1 xfailed
```

Part B needs the real captures in `data/processed/` (they are in the repo). Part A needs no lab data.
