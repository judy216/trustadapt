# Week 12 - Explainable AI for the Trust Score (FR-09)

**Task:** Implement Explainable AI (XAI) feature for trust score reasoning
**Owner:** Students 1-5 (Week 12 roles)
**Branch:** `feature/xai-week12`, based on `main` after PR #25 (commit `34eb58b`)

| Role | Task | Code | Tests | Result |
|---|---|---|---|---|
| Student 3 | Implement SHAP explanations (FR-09) | `explain/explanation.py`, `store/explanations.py` | `tests/test_explanation.py` (25), `tests/test_store_explanations.py` (4) | Done |
| Student 4 | Display explanations in dashboard | `dashboard/scoring.py`, `integrations.py`, `views/explain.py` | `tests/test_dashboard_explain.py` (6) | Done |
| Student 1 | Validate feature values behind explanations | `explain/validate.py` (V1-V9) | `tests/test_explain_validation.py` | 9/9 PASS or N/A |
| Student 2 | Validate score-to-explanation mapping | `explain/validate.py` (M1-M10) | `tests/test_explain_validation.py` (17 in total) | 10/10 PASS |
| Student 5 | Review explanation clarity (NFR-04) | `explain/clarity.py` | `tests/test_clarity.py` (9) | 8/8 rules on 100% of windows; questionnaire (3 readers): 3 of 5 questions met, Q3 and Q5 to Week 14 |

Full test suite: **217 passed, 1 xfailed** (Week 11: 154 passed, 1 xfailed). The 63 new tests are the ones listed above plus 2 in the end-to-end test (A9, B4); no
existing test changed except `test_integration_contract`, which asserted that `explanations()` returns None.

## 1. How an explanation is built (Student 3, FR-09)

Every scored window gets one `Explanation`. It follows the detector's `source`, because that is the part that decided
(plan in `SHAP_GROUNDWORK.md` section 5):

| Window | Method | Reasons and points come from |
|---|---|---|
| `source = iforest` (unusual combination) | `shap` | SHAP on the device's Isolation Forest; only negative SHAP values (pushed toward unusual); points = penalty x SHAP share |
| `source = zscore` (one value far outside its range) | `zscore` | The engine's z-split (`contributions`), unchanged, with rule sentences for flags, failed connections and new destinations |
| Not anomalous | `none` | No points; the text says the score went up (or stays at 100) |

**Why SHAP is not used for the reasons of `zscore` windows (measured this week).** On the real attack capture, 26 of the
28 anomalous windows are `zscore`. On **25 of those 26** the feature SHAP ranks first is not the feature that cost the most
points. On 13 of the 14 flood and exfiltration windows SHAP puts `activity_time` first (on the last one
`connection_count`), while `bytes_sent_rate` is at z = 171 to 884. On the
failed-connections window (t = 610 s) every SHAP value is 0, because the forest never splits on features that are
constant in the baseline (G1). The forest isolates an extreme window in very few splits, so the path length saturates
and SHAP spreads the credit over whatever features the trees happen to split on first. SHAP is still computed for
every window and shown in the "How this was decided" section.

**Points always add up to the engine penalty.** Only the split between features depends on the method, so no Trust Score,
level or access decision changes (B10 still holds: dashboard = `evaluate.py` window by window). SHAP points use
largest-remainder rounding, so they add up to the penalty to 0.01.

**Answers to the open questions in `SHAP_GROUNDWORK.md` section 6.**
1. *Top-3 list or bar chart?* Both: the summary gives the top 3 in plain text, a bar chart shows the points of every
   blamed feature, and the SHAP chart is under "How this was decided".
2. *Points by SHAP share or z-split for `iforest` windows?* By SHAP share (`to_points` idea, made exact). The points then
   follow the detector that decided. **Agreed by the team in the PR #26 review** (section 8). There is one split per
   window for everyone: the explanation's points (`points` in the score table, `penalty_split` in the `explanations`
   table) are what the dashboard shows, what is saved and what the FR-14 audit records. The engine's `contributions`
   stay inside the engine only (they are the z-split that `zscore` windows reuse) and no page shows them; a test
   (`test_d2_dashboard_never_shows_the_engine_split`) keeps it that way.

**Text rules.** Plain feature names (Data sent, Time between packets, ...), units on every number, comparison with the
device's own normal ("41x its normal 2.1 KB/s", "39% below its normal"), at most 3 reasons, the new score, level and
access. When the score is already at 0, the text says so instead of "score 0 -> 0".

**Saved as well as displayed (FR-09 acceptance: "Every score change has a saved and displayed text explanation").**
`store/explanations.py` writes one row per scored window to the table `explanations` of the shared SQLite store, with the
columns the report's data-store table lists (device_mac, timestamp, penalty split, SHAP values, text) plus capture,
window_start, old and new score, level, access, penalty and method. Writing a window again replaces its row.
`tests/test_store_explanations.py` checks, window by window, that the saved text, points and level are exactly what the
dashboard displays. On the real attack capture: 219 rows saved, 28 of them with points lost.

    python -m trustadapt.store.explanations data/processed/attack_20261119_030826_features.csv \
        --normal data/processed/normal_20261119_024550_features.csv --db data/trustadapt.db

## 2. Examples from the real attack capture (`attack_20261119_030826`)

Flood (t = 430 s, `zscore`):
> cam-01 lost 30.0 trust points in this window (score 100 → 70, now Suspicious) because a value was far outside this device's normal range.
> - Data sent was 87.9 KB/s, 41x its normal 2.1 KB/s.
> - Packet rate was 89.4 packets/s, 14x its normal 6.2 packets/s.
> - Average packet size was 993 bytes, 2.5x its normal 403 bytes.
>
> Access now: Limited access to essential services only.

Port scan (t = 530 s, `zscore`, score reaches 0):
> cam-01 got a 30.0-point penalty in this window because a value was far outside this device's normal range. The score cannot go below 0 (score 6 → 0, now Blocked).
> - 44 connection attempts failed in the last 60 s (normally 0); with an unusual port in the same window, this can indicate port scanning.
> - New connections were 47, 15x its normal 3.2.
> - Packet rate was 14.8 packets/s, 2.4x its normal 6.2 packets/s.

Model window (t = 80 s, `shap`; one of the 5 false alarms in the attack capture):
> cam-01 lost 5.4 trust points in this window (score 92 → 86, now Trusted) because the overall traffic pattern was unusual for this device.
> - Active time was 5 s of 10, 47% above its normal 3.4 s of 10.
> - Packet rate was 8.0 packets/s, 29% above its normal 6.2 packets/s.
> - New connections were 4, 26% above its normal 3.2.

Same window in Week 11 (`why` column): `Active time (s of 10): -2.1; Packet rate (pkt/s): -1.8; Inter-arrival std (ms): -1.5`.
The Week 11 split came from the z-scores, although the Isolation Forest decided this window.

## 3. Dashboard (Student 4)

![Explanations page, cam-01, flood window](img/week12_explanations_page.png)

* **Explanations page** rebuilt: summary box (level badge, headline, reasons, access; the policy level is added when it is
  stricter, e.g. latched Blocked), "What cost the points" bar chart, "How this was decided" (detector, SHAP chart, severity,
  largest |z|, model score), all 12 features. Opens on the window that lost the most points.
* **Alerts, Device details, Overview:** the "Why" columns now show the explanation line, e.g.
  `Data sent 41x normal (-17.9); Packet rate 14x normal (-7.2)`.
* `integrations.explanations(ds, mac, window_start)` returns the `Explanation` (None for an unscored window).
* Explanations are built once, together with the scores: **0.9 ms per window** (2.08 s instead of 1.88 s for the
  219-window attack capture).

## 4. Validation of the feature values behind the explanations (Student 1)

`python -m trustadapt.explain.validate`. Every number is recomputed independently: the raw CSV is read with
`pd.read_csv` (not the dashboard loader), and the normal mean and floored std are recomputed with numpy from the first 50
windows of the normal capture (not with `build_baseline`).

| Check | What | Real attack: checked / failed | Real normal | Result |
|---|---|---|---|---|
| V1 | Every value shown = raw feature CSV (12 features) | 2,628 / 0 | 2,592 / 0 | PASS |
| V2 | Normal mean = numpy mean of the 50 baseline windows = pipeline JSON `ml_mean` | 2,628 / 0 | 2,592 / 0 | PASS |
| V3 | Normal std = floored std, recomputed; = floor applied to JSON `ml_std` (B8) | 2,628 / 0 | 2,592 / 0 | PASS |
| V4 | z = (value - mean) / std, recomputed | 2,628 / 0 | 2,592 / 0 | PASS |
| V5 | Physically possible values (rates x 10 whole, counts whole, flags 0/1, activity <= 10 s, frames <= 1514 B) | 219 / 0 | 216 / 0 | PASS |
| V6 | Each reason prints the CSV value and the normal mean correctly | 77 / 0 | 6 / 0 | PASS |
| V7 | Each reason says the right direction (above / below / x normal) | 77 / 0 | 6 / 0 | PASS |
| V8 | Unusual-port flag backed by the ports file (a port outside the whitelist in that window) | 18 / 0 | - | PASS |
| V9 | Traffic-spike flag = packet rate above `spike_threshold` of the baseline JSON | 219 / 0 | 216 / 0 | PASS |

The synthetic samples give the same result (V8, V9 N/A there: no ports file, no `spike_threshold` in the sample JSON).

## 5. Validation of the score-to-explanation mapping (Student 2)

| Check | What | Real attack: checked / failed | Result |
|---|---|---|---|
| M1 | One explanation per scored window, none for unscored windows | 2 / 0 | PASS |
| M2 | Points add up to the penalty | 219 / 0 | PASS |
| M3 | Engine arithmetic: new = max(0, old - penalty) if anomalous, else min(100, old + 2) | 219 / 0 | PASS |
| M4 | Anomalous <=> severity > 0.3 <=> points lost; normal windows have no reasons | 219 / 0 | PASS |
| M5 | Method follows the detector (iforest -> SHAP, zscore -> z-split) | 28 / 0 | PASS |
| M6 | z-split windows: points = engine `contributions` exactly | 26 / 0 | PASS |
| M7 | SHAP windows: every blamed feature has negative SHAP; points / penalty = SHAP share (+-0.01) | 2 / 0 | PASS |
| M8 | SHAP adds up: base + sum(SHAP) reproduces the model's `decision_function` (< 1e-6) | 219 / 0 | PASS |
| M9 | At most 3 reasons, in descending points, the first has the most points | 28 / 0 | PASS |
| M10 | Headline states the right points, old -> new score and level; level fits the score | 219 / 0 | PASS |

Real normal capture: all PASS, V8 N/A (no unusual-port window; 2 anomalous windows, 1 SHAP, 1 z-split). Synthetic attack: all PASS, V8 and V9 N/A (no ports file or spike threshold in the sample; 23 anomalous,
3 SHAP, 20 z-split).

**Can the checks fail?** `tests/test_explain_validation.py` breaks an explanation on purpose for every check (a value
+0.1, raw std without the floor, points +1, wrong method, SHAP +0.05, reasons reversed, wrong level in the headline, a
flag without port evidence, a spike threshold that does not match, a wrong score change, reasons on a normal window).
All 19 checks (V1-V9, M1-M10) have such a test, and the matching check reports FAIL in every case.

## 6. Clarity review (Student 5, NFR-04)

NFR-04 (report, section 3.3.2): *Explainability - explanations are understandable to a non-ML specialist*; measured by
*user evaluation through a short questionnaire*. The review has two parts: rules checked automatically on every window
(sections 6.1-6.3), and the questionnaire itself (section 6.4), which is the measure NFR-04 names.

### 6.1 Rules (`python -m trustadapt.explain.clarity`)

| Rule | Requirement | Real attack | Real normal | Synthetic (both) |
|---|---|---|---|---|
| C1 | No model terms in the user text (SHAP, z-score, Isolation Forest, std, severity, baseline, feature, ...) | 100% | 100% | 100% |
| C2 | Every sentence at most 30 words | 100% | 100% | 100% |
| C3 | At most 3 reasons | 100% | 100% | 100% |
| C4 | Every reason compares with the device's normal (or names the limit crossed) | 100% | 100% | 100% |
| C5 | Readable numbers (at most 1 decimal, no scientific notation, thousands separated) | 100% | 100% | 100% |
| C6 | Consequence stated: points, new score and level, access for a drop | 100% | 100% | 100% |
| C7 | Whole text at most 90 words | 100% | 100% | 100% |
| C8 | Every number in a reason has a unit or a comparison | 100% | 100% | 100% |

Sentence length on the real attack capture: mean 14.8 words, longest 24.

### 6.2 Week 11 vs Week 12 (anomalous windows of the real attack capture)

| Rule | Week 11 `why` line | Week 12 explanation |
|---|---|---|
| C1 no model terms | 89% (the label "Inter-arrival std") | 100% |
| C4 compared with normal | 0% | 100% |
| C6 consequence stated | 0% | 100% |
| C8 units | 100% | 100% |
| C3, C5 | 100% | 100% |

### 6.3 Problems found in the review and fixed before merging

| # | Found | Fix |
|---|---|---|
| R1 | "Time between packets was 0.1 ms, 0% of its normal 115 ms" | Ratios below 10% are written "far below its normal" |
| R2 | "-39% vs its normal" (sign plus "vs" is hard to read) | "39% below its normal" / "55% above its normal" |
| R3 | "New connections was 4" | Verb agreement per feature ("were" for counts) |
| R4 | "lost 30.0 trust points (score 0 → 0)" once the score is at 0 | "got a 30.0-point penalty ... The score cannot go below 0 (score already 0, now Blocked)" |
| R5 | Week 11 labels used model words ("Inter-arrival std", "Bytes sent rate (B/s)") | Plain names: "Variation in time between packets", "Data sent" with KB/s |
| R6 | Chart labels cut off ("Packet size variati...") and every other SHAP label hidden | Label width and row height increased (checked on a screenshot) |

Still open (no code change this week):
* **First window of a capture.** At t = 0 the window is partial, so time between packets looks "far below normal" (cam-01
  and sensor-01 in the attack capture). The explanation is correct for the data, but the cause is the capture start, not
  the device. Logged as B11 for Student 1 (`--drop-partial`).
* ~~"This is often a sign of port scanning" is a hint, not a verdict.~~ Reworded after the PR #26 review (D3): scanning is
  named only when an unusual port was contacted in the same window; otherwise the text says "this can indicate port
  scanning or a service the device cannot reach" (failed connections can also come from an unreachable server).
* Model windows (`shap`) can list values only 26-47% above normal. The headline says "the overall traffic pattern was
  unusual", but a reader may still ask why such small changes cost points. Question 3 of the review below checks this.

### 6.4 Review by people (NFR-04 questionnaire)

The questionnaire is `docs/Clarity_Review_Form.docx` (one page, also sent as a fillable PDF): the three examples of
section 2 plus one recovery window ("cam-01 behaved like its own normal ... went up by 2 points"). Score 1 (disagree) to
5 (agree); target: average 4 or higher on every question. Three readers who did not build the system answered (all CS
students). They used the form before the D3 rewording, so Example B still read "this is often a sign of port scanning".
One further form was filled in by an AI assistant, not by a person; it was excluded and is not counted below.

| # | Question | Reader 1 | Reader 2 | Reader 3 | Average | Target 4+ |
|---|---|---|---|---|---|---|
| 1 | I understand why the trust score of this device changed. | 3 | 5 | 4 | 4.00 | Met |
| 2 | I know what access the device has now. | 4 | 4 | 4 | 4.00 | Met |
| 3 | The reasons look large enough to explain the points lost. | 4 | 4 | 3 | 3.67 | Not met |
| 4 | No word in the text was unclear to me. | 4 | 5 | 5 | 4.67 | Met |
| 5 | I could decide what to check next on the device. | 3 | 3 | 4 | 3.33 | Not met |

Free-text answers:
* **Hardest example:** all three readers chose Example B (score reaching 0, Blocked): "the penalty explanation and the
  connection attempts", "the reason for blocking was unclear", "what does it mean by penalty?".
* **Unclear words:** "port scanning", "traffic pattern" (reader 1; reader 1 also wrote "Glazing", which does not appear in
  the form); none (readers 2 and 3).

**Result.** NFR-04 is met for understanding why the score changed (Q1), the access now (Q2) and the words used (Q4). It is
not yet met for Q3 (3.67) and Q5 (3.33). Improvements, logged for Week 14 ("Fix explanation edge cases"):
* **B14 (Q5):** the text says why the score changed but not what to check. Add one short "Check:" line per reason (for
  example, for failed connections: check which ports the device contacted).
* **B15 (Example B):** replace "penalty" in the headline of a window that reaches 0 with plain words, and say why the
  device is Blocked (its score reached 0). The port-scanning sentence was already reworded after the PR #26 review (D3).
* **Q3** (model windows whose reasons are only 26-47% above normal) is the limit noted in section 6.3; B14's check line
  and a short note that the combination, not one value, was unusual address it.

## 7. Integration (Student 5)

| Check | Result |
|---|---|
| Full suite on `main` + Week 12 PRs | 217 passed, 1 xfailed (known NFStream port-reuse limit) |
| End-to-end test (`tests/test_e2e_week11.py`), extended to FR-09 | 13/13 passed: the 11 Week 11 tests unchanged, plus A9 (synthetic pcap chain) and B4 (real attack capture): every anomaly explained, saved in the store and displayed, saved text = displayed text |
| Week 11 plan item "release button for Blocked devices" | Not done in Week 12. It is part of FR-13 (admin override), which has no week in the task sheet; `DevicePolicy.release()` already exists. Proposed for Week 13/14 with Students 3 and 4 (needs the `admin_actions` table of the report's data store) |
| B10 (dashboard = `evaluate.py`) | Still passes: severity, score and level identical window by window |
| `python -m trustadapt.explain.validate` | Exit code 0 on the 4 captures (867 windows) |
| Dashboard on the real captures | All 5 pages open without errors on both real captures (AppTest), the Explanations page for each of the 3 devices; checked by eye with `streamlit run` on cam-01 |
| Windows that lose points | Same windows as the false-alarm table in `ANOMALY_WEEK10.md` (cam-01 t = 0, 80, 180, 270; sensor-01 t = 0; normal capture cam-01 t = 620, therm-01 t = 220) |

Note for the test command: `tests/test_data_feed.py::test_reproduce_pass_and_fail` runs `python -m trustadapt...` in a
subprocess, so it needs `pip install -e .` (README setup). Without it, that one test fails with `No module named
'trustadapt'`; this is an environment step, not a code problem.

## 8. Team decisions (PR #26 review)

| # | Decision | Why | Outcome |
|---|---|---|---|
| D1 | Explanation follows the detector source (SHAP for `iforest`, z-split + rules for `zscore`) | Section 1: SHAP names the wrong top cause on 25/26 `zscore` windows | Agreed. The reason must be stated in the final report (Week 15) |
| D2 | Points of `iforest` windows are split by SHAP share | The points follow the detector that decided; no score changes | Agreed, with one split per window: the explanation's split is shown, saved and audited; the engine's `contributions` are internal only (section 1) |
| D3 | Wording of the scanning hint (section 6.3) | Failed connections can also come from an unreachable server | Reworded: scanning named only with an unusual port in the same window (section 6.3) |

For the final report (Week 15), from D1: *"Explanations follow the detector that decided the window. For a window
flagged by the Isolation Forest, SHAP splits the points among the features. For a window flagged because a value was far
outside the device's normal range, the points are split by how far each value was from normal, because on the real attack
capture SHAP's top feature differed from the real top cause on 25 of 26 such windows."*

## 9. How to reproduce

```
pip install -r requirements.txt && pip install -e .
pytest -q                                          # 217 passed, 1 xfailed
python -m trustadapt.explain.validate              # Student 1 + 2 checks on the lab captures
python -m trustadapt.explain.clarity               # Student 5 clarity rules + Week 11 comparison
python -m trustadapt.store.explanations data/processed/attack_20261119_030826_features.csv \
    --normal data/processed/normal_20261119_024550_features.csv --db data/trustadapt.db   # save explanations (FR-09)
streamlit run src/trustadapt/dashboard/app.py      # Explanations page
```
