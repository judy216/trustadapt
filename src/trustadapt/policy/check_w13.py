"""Week 13 (Student 3): access decisions of the FR-07 policy on the FR-11 test scenarios.

    python -m trustadapt.policy.check_w13

For every attack: how long after its start the device reached each level, and whether the latch held it Blocked.
For every device that was not attacked: the lowest score and whether it ever left Trusted (a false restriction).
Scores and detections come from anomaly/evaluate_w13.py, so the access decisions use exactly the scored windows.
"""
from __future__ import annotations

from functools import lru_cache

import pandas as pd

from trustadapt.anomaly.evaluate_w13 import LABELS, evaluate
from trustadapt.policy.table import access_levels_table
from trustadapt.scenarios import WINDOW_S, read_labels

LEVELS = ("Suspicious", "Quarantined", "Blocked")


@lru_cache(maxsize=1)
def _windows() -> pd.DataFrame:
    return evaluate()["_windows"]


def scenario_levels(sid: str) -> pd.DataFrame:
    w = _windows()
    g = w[w.scenario == sid]
    if g.empty:
        raise KeyError(f"no scored windows for scenario {sid}")
    return access_levels_table(g.rename(columns={"trust": "new_score"})[["device_mac", "window_start", "new_score", "severity"]])


def attack_timeline() -> pd.DataFrame:
    rows = []
    for lab in read_labels(LABELS):
        try:
            t = scenario_levels(lab["scenario"])
        except KeyError:
            continue
        d = t[t.device_mac.str.lower() == lab["device_mac"].lower()].sort_values("window_start")
        if d.empty:                                   # no baseline for this device (P1): nothing to decide
            rows.append({"scenario": lab["scenario"], "device": lab["device"], "attack": lab["attack"],
                         "note": "no baseline (refused while learning)"})
            continue
        after = d[d.window_start + WINDOW_S > lab["start_epoch"]]
        row = {"scenario": lab["scenario"], "device": lab["device"], "attack": lab["attack"]}
        for lv in LEVELS:
            hit = after[after.trust_level == lv]
            row[f"{lv} after s"] = round(float(hit.window_start.iloc[0] + WINDOW_S - lab["start_epoch"]), 1) if len(hit) else None
        back = d[(d.window_start >= lab["end_epoch"]) & (d.instant_level == "Trusted")]
        row["score Trusted again after end s"] = round(float(back.window_start.iloc[0] - lab["end_epoch"]), 1) if len(back) else None
        row["final level"] = d.trust_level.iloc[-1]
        row["awaiting release"] = "Awaiting release" in d.tags.iloc[-1]
        rows.append(row)
    return pd.DataFrame(rows)


def healthy_devices() -> pd.DataFrame:
    """Devices with no attack in a scenario: did a false alarm restrict them?"""
    labs = read_labels(LABELS)
    attacked = {(r["scenario"], r["device_mac"].lower()) for r in labs}
    rows = []
    for sid in _windows().scenario.unique():
        t = scenario_levels(sid)
        for mac, d in t.groupby("device_mac"):
            if (sid, mac.lower()) in attacked:
                continue
            rows.append({"scenario": sid, "device_mac": mac, "lowest score": round(float(d.score.min()), 1),
                         "left Trusted": bool((d.trust_level != "Trusted").any())})
    return pd.DataFrame(rows)


def main(argv=None) -> int:
    pd.set_option("display.width", 200)
    print(attack_timeline().to_string(index=False))
    h = healthy_devices()
    print(f"\nhealthy device-scenarios: {len(h)}, restricted by a false alarm: {int(h['left Trusted'].sum())}, "
          f"lowest score: {h['lowest score'].min()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
