# Dashboard (FR-10) - Week 9 skeleton, Week 10: connected to the detector, Trust Score and real captures

## Run
From the repo root, with the venv active:
```bash
pip install -r requirements.txt     # Windows without WSL: pip install streamlit==1.64.0 pandas==3.0.6 scikit-learn==1.9.1 pytest
                                    # (nfstream has no Windows build; the dashboard does not need it)
PYTHONPATH=src pytest -q            # all tests, incl. tests/test_dashboard.py
streamlit run src/trustadapt/dashboard/app.py   # http://localhost:8501
```
Sidebar -> **Synthetic - attack**: only cam-01 shows alerts (flood, scan, exfil). **Upload files** takes any
feature CSV (+ optional baseline JSON / devices.csv) produced by the features module.

| File (`src/trustadapt/dashboard/`) | Role |
|---|---|
| `app.py` | entry: sidebar data source + page navigation |
| `contract.py` | UI labels/units; columns from `features.schema`, std floors + trust levels from `trust_score.engine` |
| `data.py` | load + check CSV/JSON, device summary, rule-based alerts (pure pandas, tested) |
| `integrations.py` | placeholders: `trust_scores()`, `access_levels()`, `explanations()` |
| `views/` | overview, device, alerts, explain, data_health |
| `samples/` | ~75 KB synthetic feature CSVs + baseline JSON + devices.csv (no real traffic; `data/` is git-ignored) |

## Expected result on the samples
| Page | Synthetic - normal | Synthetic - attack |
|---|---|---|
| Overview | 3 devices, 3 monitoring, 0 alert windows | 20 alert windows |
| Device details (cam-01) | packet rate below ~6 pkt/s | jumps to ~255 pkt/s |
| Alerts | "No alerts" | 20 alerts, all cam-01 |
| Data health | 72 windows per device, 0 gaps | same |

## Decisions taken (review in the PR)
1. **Status:** MONITORING if a complete baseline exists for the device or after 50 windows, otherwise LEARNING.
2. **Week 9 alerts are rule-based:** windows with `traffic_spike_flag`, `unusual_port_flag` or
   `failed_conn_count > 0`. `new_destination_count` is an optional toggle (a fresh capture counts every
   destination as new in its first window).
3. **Severity 0-6** only sorts the alert table (spike +2, failed conn +2, unusual port +1, new destination +1).
   It is not the Trust Score.
4. **Explanations page:** z-score vs baseline with the same std floors as `TrustScoreEngine` (1.0 / 0.2 for
   flags), until SHAP (FR-09) exists.
5. **Samples in the code folder:** small synthetic files only, so the dashboard runs for everyone after a clone.

## Next (Week 10-11)
* Week 10: load the real lab captures (Upload, or replace the files in `samples/` if the team agrees).
* Week 11: fill `trust_scores()` from `AnomalyDetectorRegistry` + `TrustScoreEngine.update()` records
  (`new_score`, `trust_level`, `access_decision`, `contributions`), add a score column + colour per
  `TRUST_LEVELS` (Trusted / Suspicious / Quarantined / Blocked) and a score-over-time chart.


## Week 10: dashboard connected to the model output (Student 4)
New file `scoring.py` wires the team's modules to a `Dataset`, the same pipeline as `anomaly/evaluate.py`:
`build_baseline()` (first 50 windows of each device in the **normal** capture) -> `DeviceAnomalyDetector.score_table()` ->
`TrustScoreEngine.update()` in time order (start score 100). No model code was added or changed.
`integrations.trust_scores()` now returns that table (columns of the agreed contract + `phase`, `source`, `why`);
`access_levels()` and `explanations()` stay `None` (Student 3).

| Page | What changed |
|---|---|
| Overview | Trust score + level per device, score-over-time chart (level borders 80 / 50 / 20), "Model anomalies" metric |
| Device details | Trust score metric and chart for the selected device |
| Alerts | Tabs: **Model anomalies** (severity, detected by, points lost per feature) and the Week 9 rule-based table |
| Explanations | Points lost per feature (engine `contributions`) next to the z-score table, score after the window |
| Data health | Scoring status: which devices have a baseline, refused baselines with the reason |
| Sidebar | Real lab captures (`data/processed/normal_*` / `attack_*`, newest) next to the synthetic samples; optional normal capture for uploads |

Rules: a device without a baseline (fewer than 50 windows, or a baseline the data check refused) shows LEARNING / NO BASELINE
and **no score**. Without a normal capture an upload learns from its own first 50 windows, and those windows are LEARNING.

### Expected result (model, `PYTHONPATH=src pytest tests/test_dashboard_scoring.py`)
| Scenario | Model anomalies | Trust score |
|---|---|---|
| Synthetic - normal | 4 (cam-01 1, therm-01 3) | all Trusted at the end |
| Synthetic - attack | 23 (cam-01 20, therm-01 3) | cam-01 reaches 0, ends Quarantined (32); others Trusted |
| Real lab - normal | 2 | all Trusted |
| Real lab - attack | 28 (cam-01 27, sensor-01 1) | cam-01 Blocked (ends at 4); others Trusted. 23/23 attack windows, 5/196 false alarms = `docs/ANOMALY_WEEK10.md` |

The synthetic samples are not what the model was tuned on: therm-01 has 3 false alarms there (lowest score 71).

## Next
* Week 11: core UI (FR-10) on top of this; `access_levels()` when Student 3 delivers FR-07/08.
* Week 12: `explanations()` with SHAP values (Student 3); the Explanations page already shows the penalty split.


## Week 11: core dashboard UI (FR-10, Student 4)
New file `ui.py` (pure pandas, tested in `tests/test_dashboard_ui.py`) decides what the pages show; the pages only lay it out.
Levels, score ranges and access texts come from `TRUST_LEVELS` in `trust_score/engine.py`.

| Where | What is new |
|---|---|
| Overview | Banner coloured by the worst level present; devices per level (Trusted / Suspicious / Quarantined / Blocked / Learning); one card per device, worst first (level badge, score, change in the last minute, access, anomalies, last reason); "Latest events" next to the score chart; the Week 10 table and packet-rate chart moved into expanders |
| Device details | Level badge, access and last anomaly reason; the events of this device |
| Alerts | New **Events** tab: trust level changes + model anomalies, newest first, CSV download; time-range filter on all three tabs |
| Sidebar | **Reload data** (clears the cache and re-scores, for new captures from the pipeline or the store); trust level legend |

Event log rule: a level change is listed when the level differs from the previous window; the first window is compared with the
start level (score 100 = Trusted), so a drop in the very first window is listed too.

### Bugs closed
* **B9** (therm-01 dips): Isolation Forest false alarms on the synthetic sample only (3 windows, lowest 71); not on the real captures.
* **B10** (dashboard vs engine): identical severity, score and level for all 435 windows of the real captures.

### Expected result
| Scenario | Banner | Cards (worst first) | Events |
|---|---|---|---|
| Synthetic - normal | All Trusted | 3 Trusted | 4 anomalies, 2 level changes (therm-01) |
| Synthetic - attack | cam-01 Quarantined | cam-01 32, then 2 Trusted | 23 anomalies, 6 level changes |
| Real lab - normal | All Trusted | 3 Trusted | 2 anomalies, 0 level changes |
| Real lab - attack | cam-01 Blocked | cam-01 4, then 2 Trusted | 28 anomalies, 5 level changes |

### Still open
* Access enforcement (FR-07/08): `access_levels()` still returns None; the card shows the engine's access text. Student 3.
* ~~SHAP on the Explanations page (FR-09, Week 12).~~ Done in Week 12, see below.

## Week 12 - explanations on the dashboard (FR-09 display, Student 4)

| Where | What changed |
|---|---|
| `scoring.py` | Every scored window gets an `Explanation` (`explain/explanation.py`), built once with the scores. New columns `old_score`, `method` (shap / zscore / none) and `points` (feature -> points, adds up to `penalty`). `why` is now the explanation's plain line, e.g. `Data sent 41x normal (-17.9); Packet rate 14x normal (-7.2)` instead of `Bytes sent rate (B/s): -17.9`. Scores and levels are unchanged. |
| `integrations.explanations()` | Returns the `Explanation` of one window, or None when the window has no score. |
| Explanations page | Rebuilt: (1) summary box with the level badge, the headline, up to 3 reasons and the access; the policy level is shown when it is stricter than the score (latched Blocked); (2) bar chart "What cost the points" (bars add up to the penalty); (3) "How this was decided": which detector decided, the SHAP chart (red = toward unusual), severity, largest abs(z), model score; (4) all 12 features. The window picker starts on the window that lost the most points; a toggle limits it to windows where the score dropped. |
| Alerts, Device details, Overview | Unchanged code; their "Why" columns now show the plain-language line from the explanation. |

Answer to SHAP_GROUNDWORK open question 1: both. The summary uses the top-3 list (plain text), the chart shows the
points of every blamed feature, and the SHAP bar chart is in the "How this was decided" section for readers who want the
model view. Tests: `tests/test_dashboard_explain.py` (6), `test_integration_contract` updated.
