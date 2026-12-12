"""Week 13 test scenarios (FR-11) and the ground-truth rule for scoring them.

Until Week 12 the ground truth of the attack capture was taken from the features themselves ("a window is an
attack window when a flag is set or failed_conn_count > 0", anomaly/evaluate.py). That is circular: an attack
that sets no flag is counted as normal, so a missed low-and-slow attack never lowers the recall. From Week 13 the
ground truth comes from the time each attack really ran, printed by the device simulator (ATTACK_START /
ATTACK_END) and saved by lab/run_scenarios.py in data/raw/w13_labels.csv.

Rule (window = [window_start, window_start + 10 s) of one device):
  attack  the window overlaps an attack interval of that device
  tail    no overlap, but it starts within TAIL_S after the end of a scan of that device: failed_conn_count is a
          60 s rolling count, so these windows still carry the scan by design. Left out of precision, recall and
          the false-alarm rate, and reported apart.
  normal  everything else, including every window of a device that was not attacked

This module has no third-party imports, so lab/run_scenarios.py can use it outside the project venv.
"""
from __future__ import annotations

import csv
from dataclasses import dataclass, field
from pathlib import Path

WINDOW_S = 10
TAIL_S = 60                    # = FAILED_CONN_WINDOW_S in features/schema.py
BASELINE_CAPTURE = "N0"        # every scenario except P1 is scored against the baseline of this capture

DEVICES = {"cam-01": "02:42:0a:4d:00:11", "therm-01": "02:42:0a:4d:00:12", "sensor-01": "02:42:0a:4d:00:13"}
LABEL_COLUMNS = ["scenario", "pcap", "device", "device_mac", "attack", "rate", "hosts", "start_epoch", "end_epoch"]


@dataclass(frozen=True)
class Attack:
    at_s: int                  # seconds after the capture starts
    device: str
    kind: str                  # flood | scan | exfil
    seconds: int
    rate: float = 1.0          # 1 = default speed, 0.1 = ten times slower
    hosts: int = 8             # exfil only


@dataclass(frozen=True)
class Scenario:
    sid: str
    title: str
    duration_s: int
    purpose: str
    attacks: tuple[Attack, ...] = field(default_factory=tuple)
    own_baseline: bool = False  # True: learn the baseline from this capture (LEARNING state), no --baseline-from


SCENARIOS: tuple[Scenario, ...] = (
    Scenario("N0", "Baseline normal", 900,
             "Baseline for every other scenario: 50 LEARNING windows, then 40 normal windows (false alarms after learning)",
             own_baseline=True),
    Scenario("N1", "Second normal capture", 600,
             "False-alarm rate on normal traffic the model has never seen (best run on another day than N0)"),
    Scenario("A1", "Flood on the thermostat", 420,
             "Same flood as Week 10 on another device: detection must not depend on cam-01",
             (Attack(120, "therm-01", "flood", 60),)),
    Scenario("A2", "Port scan on the sensor", 420,
             "Scan from the quietest device; checks failed_conn_count and the 60 s tail",
             (Attack(120, "sensor-01", "scan", 30),)),
    Scenario("A3", "Low-and-slow exfiltration", 420,
             "Exfiltration to 2 new hosts at a quarter of the speed: the hardest case, measures the detection limit",
             (Attack(120, "cam-01", "exfil", 120, rate=0.25, hosts=2),)),
    Scenario("A4", "Weak flood", 420,
             "Flood at a tenth of the speed (about 25 packets/s): is it still above the spike threshold?",
             (Attack(120, "cam-01", "flood", 60, rate=0.1),)),
    Scenario("A5", "Two devices at once", 420,
             "Flood on cam-01 and scan on therm-01 overlapping: each device must be judged on its own",
             (Attack(120, "cam-01", "flood", 60), Attack(140, "therm-01", "scan", 30))),
    Scenario("R1", "Attack then long recovery", 1140,
             "One flood, then 15 min of normal traffic: recovery time of the score and the latch of a Blocked device",
             (Attack(120, "cam-01", "flood", 60),)),
    Scenario("P1", "Attack during learning", 900,
             "Exfiltration inside the first 50 windows (baseline poisoning, known limit in DESIGN_NOTES.md)",
             (Attack(150, "sensor-01", "exfil", 60, hosts=4),), own_baseline=True),
)


def by_id(sid: str) -> Scenario:
    for s in SCENARIOS:
        if s.sid == sid:
            return s
    raise KeyError(f"unknown scenario {sid}; known: {', '.join(s.sid for s in SCENARIOS)}")


def check_scenarios(scenarios=SCENARIOS) -> list[str]:
    """Plan errors (empty = OK): attacks inside the capture, at least 120 s of normal traffic after the last one,
    and for scenarios scored against N0, no attack before 120 s (the first windows must be clean)."""
    errors = []
    for s in scenarios:
        for a in s.attacks:
            if a.device not in DEVICES:
                errors.append(f"{s.sid}: unknown device {a.device}")
            if a.kind not in ("flood", "scan", "exfil"):
                errors.append(f"{s.sid}: unknown attack {a.kind}")
            if a.at_s + a.seconds + 120 > s.duration_s:
                errors.append(f"{s.sid}: less than 120 s of normal traffic after the {a.kind} on {a.device}")
            if not s.own_baseline and a.at_s < 120:
                errors.append(f"{s.sid}: attack before 120 s")
            if not 0 < a.rate <= 1:
                errors.append(f"{s.sid}: rate must be in (0, 1]")
    return errors


def read_labels(path: str | Path) -> list[dict]:
    with open(path, newline="") as fh:
        return [dict(r, start_epoch=float(r["start_epoch"]), end_epoch=float(r["end_epoch"])) for r in csv.DictReader(fh)]


def window_label(device_mac: str, window_start: float, labels: list[dict]) -> str:
    """'attack', 'tail' or 'normal' for one window of one device (rule in the module docstring).
    labels: rows of one capture (read_labels, filtered by pcap or scenario)."""
    w0, w1 = float(window_start), float(window_start) + WINDOW_S
    mac = device_mac.lower()
    tail = False
    for r in labels:
        if r["device_mac"].lower() != mac:
            continue
        if w0 < r["end_epoch"] and w1 > r["start_epoch"]:
            return "attack"
        if r["attack"] == "scan" and r["end_epoch"] <= w0 < r["end_epoch"] + TAIL_S:
            tail = True
    return "tail" if tail else "normal"
