# Week 13: access decisions and enforcement (FR-07, FR-08) – Student 3

On the Week 13 captures every attacked device was restricted in its first attack window, reached Blocked within
30 s and stayed Blocked until release; no device without an attack ever left Trusted. FR-08 now exists as a
dry-run enforcer whose nftables rules were tested on real traffic.

Reproduce: `python -m trustadapt.policy.check_w13` (uses the windows scored by `anomaly/evaluate_w13.py`).

## Access decisions per attack

| Scenario | Device | Attack | Suspicious after | Quarantined after | Blocked after | Score back to Trusted | Applied level at the end |
|---|---|---|---|---|---|---|---|
| A1 | therm-01 | flood | 7.6 s | 17.6 s | 27.6 s | – | Blocked, awaiting release |
| A2 | sensor-01 | scan | 4.8 s | 14.8 s | 24.8 s | – | Blocked, awaiting release |
| A3 | cam-01 | low-and-slow exfil | 4.7 s | 14.7 s | 24.7 s | – | Blocked, awaiting release |
| A4 | cam-01 | weak flood | 4.4 s | 14.4 s | 24.4 s | – | Blocked, awaiting release |
| A5 | therm-01 | scan | 9.1 s | 19.1 s | 29.1 s | – | Blocked, awaiting release |
| A5 | cam-01 | flood | 9.1 s | 19.1 s | 29.1 s | – | Blocked, awaiting release |
| R1 | cam-01 | flood | 3.2 s | 13.2 s | 23.2 s | 443 s after the flood | Blocked, awaiting release |
| P1 | sensor-01 | exfil during learning | – | – | – | – | no baseline: learning refused |

Times are from the attack start to the end of the window where the level applied. Each level is one window
(10 s) apart because the score falls about 30 points per severe window (finding F5).

Devices without an attack: 19 device-scenarios, none restricted. The lowest score was 87.8 (P1, therm-01): the 13
false alarms cost a few points each but never reached the Suspicious threshold (80).

## Decisions F1–F3 (still "proposal" in ACCESS_ENFORCEMENT_REVIEW.md)

Evidence from the Week 13 captures, for the team to mark each one **Agreed** or **Changed**:

| Rule | What it does | Week 13 evidence | Recommendation |
|---|---|---|---|
| F1 latch | Blocked stays Blocked until an administrator releases the device (restart at 50) | R1: the score alone returned to Trusted 443 s after the flood; without the latch cam-01 would have regained full access with no review. With the latch it stayed Blocked | Agree |
| F2 hysteresis | Up only when 5 points above the next level for 3 windows; down at once | No healthy device came near a boundary (lowest 87.8), so nothing flapped; going down is immediate, so detection is not slowed | Agree (costs nothing, protects against flapping on noisier networks) |
| F3 re-verification | A Quarantined device needs 30 normal windows (5 min) to move to Suspicious | No device stayed in Quarantined: every attack went on to Blocked in the next window, where the latch applies instead | Agree, and note it only applies when a score stops between 20 and 49 |

## FR-08 enforcement (`src/trustadapt/enforcement/nft.py`)

- One nftables `bridge` table on `trustadapt0` with four MAC sets (Section 6 of the review). A level change moves
  the MAC between sets in one `nft -f` transaction; a failed `nft` call leaves the level unchanged.
- Dry-run by default (`policy.settings.ENFORCE = False`): every change is written to the audit log (FR-14:
  time, device, window, old and new level, score, reason, enforced, the exact nft commands).
- Replay on a Week 13 capture: `python -m trustadapt.enforcement.nft --scenario R1` gives 3 changes for cam-01
  (Trusted → Suspicious → Quarantined → Blocked) and none for the other devices.
- Tested on real traffic: `tests/test_enforcement.py` builds a bridge named trustadapt0 with two network
  namespaces and checks TCP from a device MAC: Trusted = broker and other ports open; Suspicious = broker open,
  port 8080 blocked; Blocked = both blocked; released = both open again.

**Open question 3 of the review answered:** the capture on `trustadapt0` still sees frames from a Blocked device
(its ARP requests were counted on the bridge while the forward chain dropped them). Monitoring continues, but a
Blocked device can only send ARP, so its features cannot show recovery; release stays a manual decision (F1).

## For the team

1. Mark F1, F2 and F3 Agreed or Changed (table above), then update `ACCESS_ENFORCEMENT_REVIEW.md` and remove
   "proposal" from `policy/settings.py`.
2. F6 (dry-run until the normal scenario keeps all devices Trusted) is now met on N0, N1 and every healthy device.
   Turning `ENFORCE` on for the lab demo is a team decision; it needs root on the lab machine (`--apply`).
3. P1 shows a device whose baseline is refused has no access decision at all. Proposal: keep it Suspicious
   (the F4 learning state) until an administrator re-runs learning.
