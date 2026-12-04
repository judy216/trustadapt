"""NFR-02 (start): how the Trust Score reacts to different engine parameters.

The score of TrustScoreEngine depends only on the severity A of each window:
    A > ANOMALY_THRESHOLD:  score -= P_MAX * A ** GAMMA
    otherwise:              score += RECOVERY_RATE (kept within 0-100)
So the per-window severity written by evaluate.py can be replayed with other
parameters, without retraining anything and without changing engine.py.

Run:
    PYTHONPATH=src python -m trustadapt.anomaly.evaluate --out windows.csv
    PYTHONPATH=src python -m trustadapt.trust_score.tuning windows.csv
(evaluate.py writes a folder named windows.csv with normal_scored.csv and attack_scored.csv)
"""

import itertools
import sys
from pathlib import Path

import pandas as pd

from trustadapt.trust_score import engine as E

SEVERITY = ("severity", "anomaly_score", "A")
DEVICE = ("device_mac", "device", "device_name")
SCENARIO = ("scenario", "scen")
TIME = ("window_start", "time", "t")
TRUTH = ("truth", "is_attack")


def simulate(severities, p_max=None, gamma=None, recovery=None,
             threshold=None, start=100.0):
    """Scores after every window, with the same rule as TrustScoreEngine.update()."""
    p_max = E.P_MAX if p_max is None else p_max
    gamma = E.GAMMA if gamma is None else gamma
    recovery = E.RECOVERY_RATE if recovery is None else recovery
    threshold = E.ANOMALY_THRESHOLD if threshold is None else threshold
    score, out = start, []
    for a in severities:
        if a > threshold:
            score = max(0.0, score - p_max * (a ** gamma))
        else:
            score = min(100.0, score + recovery)
        out.append(score)
    return out


def load(path):
    """A folder with normal_scored.csv and attack_scored.csv, or one csv with a scenario column."""
    p = Path(path)
    if p.is_dir():
        frames = []
        for scen in ("normal", "attack"):
            f = pd.read_csv(p / (scen + "_scored.csv"))
            f["scenario"] = scen
            frames.append(f)
        return pd.concat(frames, ignore_index=True)
    return pd.read_csv(p)


def _pick(df, names, what):
    for n in names:
        if n in df.columns:
            return n
    raise SystemExit("No %s column found. Columns in the file: %s" % (what, list(df.columns)))


def check_against_engine(df, sev, dev, scen, time):
    """Largest difference between this replay and the real engine score (column trust)."""
    if "trust" not in df.columns:
        return None
    worst = 0.0
    for _, g in df.groupby([scen, dev]):
        g = g.sort_values(time)
        mine = simulate(g[sev].astype(float).tolist())
        real = g["trust"].astype(float).tolist()
        worst = max(worst, max(abs(a - b) for a, b in zip(mine, real)))
    return round(worst, 3)


def evaluate(df, sev, dev, scen, time, truth, **params):
    """What happens to normal devices, untouched devices and the attacked device."""
    res = {"normal_min": 100.0, "other_min": 100.0, "attack_min": None,
           "to_50": None, "to_20": None, "final": None, "back_to_80": None}
    for (s, d), g in df.groupby([scen, dev]):
        g = g.sort_values(time)
        scores = simulate(g[sev].astype(float).tolist(), **params)
        if str(s).lower().startswith("norm"):
            res["normal_min"] = min(res["normal_min"], min(scores))
            continue
        flags = g[truth].fillna(False).astype(bool).tolist()
        if not any(flags):
            res["other_min"] = min(res["other_min"], min(scores))
            continue
        first = flags.index(True)
        last = len(flags) - 1 - flags[::-1].index(True)
        res["attack_min"] = min(scores)
        res["final"] = scores[-1]
        res["to_50"] = next((i - first for i, v in enumerate(scores) if i >= first and v < 50), None)
        res["to_20"] = next((i - first for i, v in enumerate(scores) if i >= first and v < 20), None)
        res["back_to_80"] = next((i - last for i, v in enumerate(scores) if i > last and v >= 80), None)
    res = {k: (round(v, 2) if isinstance(v, float) else v) for k, v in res.items()}
    res["ok"] = (res["normal_min"] >= 80 and res["other_min"] >= 80
                 and res["to_50"] is not None)
    return res


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if not args:
        raise SystemExit("usage: python -m trustadapt.trust_score.tuning windows.csv")
    df = load(args[0])
    sev = _pick(df, SEVERITY, "severity")
    dev = _pick(df, DEVICE, "device")
    scen = _pick(df, SCENARIO, "scenario")
    time = _pick(df, TIME, "time")
    truth = _pick(df, TRUTH, "attack truth")

    diff = check_against_engine(df, sev, dev, scen, time)
    if diff is not None:
        print("Check against the real engine: largest score difference = %s (should be 0.01 or less)" % diff)
    print("ok = normal devices and untouched devices stay at 80 or more, and the attacked device drops below 50.")
    rows = [{"P_MAX": E.P_MAX, "GAMMA": E.GAMMA, "RECOVERY": E.RECOVERY_RATE,
             **evaluate(df, sev, dev, scen, time, truth)}]
    print("First row = the current engine parameters.")
    for p, g, r in itertools.product((20.0, 30.0, 40.0), (1.0, 1.5, 2.0), (1.0, 2.0, 3.0)):
        rows.append({"P_MAX": p, "GAMMA": g, "RECOVERY": r,
                     **evaluate(df, sev, dev, scen, time, truth, p_max=p, gamma=g, recovery=r)})
    out = pd.DataFrame(rows)
    print(out.to_string(index=False))
    out.to_csv("tuning_results.csv", index=False)
    print("Saved: tuning_results.csv")


if __name__ == "__main__":
    main()