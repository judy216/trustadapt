"""Week 14 (B19, NFR-02): one-sided z-scores for volume features.

Week 13 found that most false alarms are "too quiet" windows (for example cam-01 sent 2 posts instead of 3-4,
z = -2.4). Less traffic is not an attack sign for volume features. This script re-scores the nine Week 13
captures with the same detector, baselines and engine, changing only which z-scores count:

    A  two-sided (the Week 13 detector, used as the check: it must give the Week 13 table)
    B  volume features count only upward deviations
    C  B, and the inter-arrival times count only downward deviations (a longer gap = a quieter device)

detector.py, baseline_profile.py and engine.py are not changed: the detector method is replaced only while
this script runs.

    python -m trustadapt.anomaly.evaluate_w14
"""
from __future__ import annotations

import argparse

import numpy as np
import pandas as pd

from trustadapt.anomaly import evaluate_w13 as ev
from trustadapt.anomaly.detector import BLAME_Z, DeviceAnomalyDetector, _as_array, _ramp
from trustadapt.baseline.baseline_profile import FEATURES

VOLUME = ("packet_rate_10s", "bytes_sent_rate", "connection_count", "new_destination_count",
          "activity_time", "failed_conn_count")
SLOW = ("mean_inter_arrival", "std_inter_arrival")        # a longer gap between packets = a quieter device

VARIANTS = {
    "A two-sided (Week 13)": None,
    "B volume features up only": {f: 1 for f in VOLUME},
    "C B + inter-arrival down only": {**{f: 1 for f in VOLUME}, **{f: -1 for f in SLOW}},
}


def make_explain(directions: dict):
    """Same as DeviceAnomalyDetector.explain, but a feature with direction +1 counts only when z > 0 and
    a feature with direction -1 only when z < 0."""
    def explain(self, vector):
        self._check()
        p = self.profile
        x = _as_array(vector)
        raw = float(p.model.decision_function(x.reshape(1, -1))[0])
        z = np.array(p.z_scores(x), dtype=float)
        counted = z.copy()
        for i, f in enumerate(FEATURES):
            d = directions.get(f)
            if d == 1:
                counted[i] = max(z[i], 0.0)
            elif d == -1:
                counted[i] = min(z[i], 0.0)
        max_z = float(np.abs(counted).max())
        a_if = _ramp(p.if_threshold - raw, p.if_spread)
        a_z = _ramp(max_z - p.z_threshold, p.z_threshold)
        if max_z < BLAME_Z:                     # nothing to blame -> no penalty (as in detector.py)
            a_if = a_z = 0.0
        sev = max(a_if, a_z)
        return {
            "severity": sev, "a_iforest": a_if, "a_zscore": a_z,
            "if_score": raw, "max_abs_z": max_z,
            "source": "" if sev == 0 else ("iforest" if a_if >= a_z else "zscore"),
            "z": dict(zip(FEATURES, (float(v) for v in z))),
        }
    return explain


def run_variant(directions):
    original = DeviceAnomalyDetector.explain
    if directions:
        DeviceAnomalyDetector.explain = make_explain(directions)
    try:
        return ev.evaluate()
    finally:
        DeviceAnomalyDetector.explain = original


def summary(name, res):
    o = res["overall (all except P1)"]
    delays = [a["delay s"] for sid, r in res["scenarios"].items() if sid != "P1" for a in r["attacks"]]
    seen = [d for d in delays if d is not None]
    return {"variant": name, "TP": o["TP"], "FN": o["FN"], "FP": o["FP"], "TN": o["TN"],
            "precision": round(o["precision"], 3), "recall": round(o["recall"], 3), "F1": round(o["F1"], 3),
            "false alarm %": round(100 * o["false alarm rate"], 2),
            "attacks missed": len(delays) - len(seen),
            "slowest first detection s": max(seen) if seen else None}


def main(argv=None) -> int:
    argparse.ArgumentParser(description="Week 14 B19: one-sided z for volume features").parse_args(argv)
    rows, fp_by_scenario = [], {}
    for name, directions in VARIANTS.items():
        res = run_variant(directions)
        rows.append(summary(name, res))
        fp_by_scenario[name] = {sid: r["FP"] for sid, r in res["scenarios"].items() if sid != "P1"}
    out = pd.DataFrame(rows)
    print(out.to_string(index=False))
    print("\nfalse alarms per scenario:")
    print(pd.DataFrame(fp_by_scenario).fillna(0).astype(int).to_string())
    out.to_csv("b19_results.csv", index=False)
    print("\nSaved: b19_results.csv")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
    