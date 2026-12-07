# Access levels shown in the UI (FR-07) - Week 11, Explainability & Access

Code: `src/trustadapt/policy/` (`levels.py`, `state.py`, `table.py`, `settings.py`). Tests: `tests/test_policy.py`.
The score ranges and the access sentence come from `trust_score/engine.py` (`TRUST_LEVELS`); the policy only adds what the UI needs.

## 1. The four levels

| Level | Score | Colour | Streamlit badge | What the UI says it means | Allowed | Blocked | Network action (FR-08) |
|---|---|---|---|---|---|---|---|
| Trusted | 80-100 | #2E7D32 green | `green` | Behaves like its own normal. No restrictions. | Everything in the lab network | Nothing | `allow_all` |
| Suspicious | 50-79 | #F9A825 yellow | `yellow` | Behaviour changed, or the device is new. It keeps only the services it normally uses. | Only the services in the device's own baseline (in the lab: MQTT to the broker, HTTP to the cloud for cam-01 and therm-01) | Everything else | `restrict_essential` |
| Quarantined | 20-49 | #EF6C00 orange | `orange` | Clearly abnormal. The device is isolated and must show normal behaviour again. | Nothing except ARP, so monitoring still sees it | All IP traffic | `isolate_segment` |
| Blocked | 0-19 | #C62828 red | `red` | Severely abnormal. Cut off until an administrator releases it. | Nothing | All traffic to and from the device | `block_all` |

Two state tags are shown next to a level, not as levels of their own:
- **Learning** (blue): a new device whose baseline is still being built (about 8 minutes). It is treated as Suspicious.
- **Awaiting release** (red): shown on every Blocked device, which stays blocked even when its behaviour looks normal again.

In code: `ACCESS_LEVELS`, `LEVEL_BY_NAME["Trusted"].color / .st_color / .icon / .meaning / .allowed / .blocked`, `legend_table()` (a ready table for a legend), `level_for_score(score)`.

## 2. Rules that move a device between levels
The numbers are in `policy/settings.py`. **F1-F3 are still proposals** in `ACCESS_ENFORCEMENT_REVIEW.md` until the team marks them Agreed or Changed; F4 is kept.

| Rule | Behaviour |
|---|---|
| Down | Immediate, and may skip levels (Trusted -> Quarantined in one window) |
| Up (F2) | One level at a time, only after the score is at least 5 points above the lower bound of the higher level for 3 windows in a row (Suspicious -> Trusted needs 85, three times) |
| Quarantined (F3) | Needs 30 normal windows in a row (5 minutes) before it moves to Suspicious |
| Blocked (F1) | Latched: stays Blocked whatever the score does until `DevicePolicy.release()` |
| Release | Quarantined or Blocked -> Suspicious, and the Trust Score engine must be set to 50 (`engine.score = policy.release()`). The Week 8 design said "back to Quarantined"; this follows the Week 9 review (restart at 50) |
| New device (F4) | Suspicious with the Learning tag until the baseline is complete |

## 3. The table the dashboard reads
`access_levels_table(scores)` returns the format proposed in `dashboard/contract.py`:
`device_mac, window_start, trust_level, access_decision, enforced`, followed by extra columns `score, instant_level, reason, detail, tags, learning`.
- `trust_level` is the level that applies (after hysteresis and latch); `instant_level` is what the score alone would give.
- `reason` explains the last decision (`dropped`, `recovering`, `recovered`, `reverifying`, `reverified`, `latched`, `learning`, `stable`); `detail` is a short text such as `12/30 normal windows`.
- `enforced` is 0 for every row: no enforcement module exists yet (`settings.ENFORCE = False`).
- Input: `device_mac`, `window_start` and the score in `new_score` (or `trust`). Optional: `severity` or `anomaly_score` (to tell normal windows), `learning` (True while a device builds its baseline).

Wiring in `dashboard/integrations.py` (not changed here):
```python
from trustadapt.policy import access_levels_table

def access_levels(ds):
    scores = trust_scores(ds)           # device_mac, window_start, new_score, severity, learning
    return None if scores is None else access_levels_table(scores)
```

## 4. Result on the real captures of 2026-11-19
- Normal capture: all 216 windows are Trusted.
- Attack capture, cam-01: Trusted until 420 s, then Suspicious (430 s), Quarantined (440 s) and Blocked (450 s), 30 seconds after the flood starts. It stays Blocked until the end of the capture (latch). The other two devices are Trusted in all 73 windows.

## 5. Findings and open points
- **The first window of a capture can be partial.** In the attack capture cam-01's first window has 1 s of activity and 1.9 packets/s (typical: 3.4 s and 5.2), so the detector gives it severity 0.82 and the device is shown as Suspicious for the first 50 s until the hysteresis rule lets it recover. The policy behaves correctly; the extractor could drop or mark the first and last window of a capture, or the detector could skip them. Owners: Data & Features and ML.
- `trust_scores()` in the dashboard is still a placeholder, so the Access level column stays "pending" until it returns scores.
- A "Release device" button (FR-13) needs a live `DevicePolicy` per device whose state survives between windows (for example in the store), and the engine score reset. Open with the dashboard and store work.
- Enforcement (nftables, FR-08) is not part of this task, so `enforced` stays 0.
- F1-F3 values need team confirmation.
