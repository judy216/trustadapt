"""Week 13 (NFR-02): Precision, Recall and F1 of the detector on the FR-11 test scenarios.

    python -m trustadapt.anomaly.evaluate_w13                                   # data/processed/w13 + labels
    python -m trustadapt.anomaly.evaluate_w13 --processed data/processed/w13_keep --out results_keep

Inputs: the features of each scenario (extract.py --drop-partial, attack scenarios with --baseline-from N0) and
data/raw/w13_labels.csv written by lab/run_scenarios.py (a copy is kept in data/processed/w13/). Ground truth = scenarios.window_label (the real attack
times), not the features. A window is a detection when the Week 10 detector gives severity > 0.3, the same rule
as anomaly/evaluate.py and the Trust Score engine.

Baselines: the first 50 windows of each device in N0. P1 is scored with its own first 50 windows, as a device
that is attacked while it learns; if baseline_profile refuses them (BaselineContaminated) that is the result.
The 50 learning windows of N0 are not scored.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd

from trustadapt.anomaly.detector import AnomalyDetectorRegistry
from trustadapt.baseline.baseline_profile import FEATURES, BaselineContaminated, BaselineNotReady, build_baseline
from trustadapt.scenarios import BASELINE_CAPTURE, SCENARIOS, WINDOW_S, read_labels, window_label
from trustadapt.trust_score.engine import ANOMALY_THRESHOLD, TrustScoreEngine

ROOT = Path(__file__).resolve().parents[3]
PROCESSED = ROOT / "data/processed/w13"
LABELS = ROOT / "data/processed/w13/w13_labels.csv"   # copy of data/raw/w13_labels.csv (raw/ is not committed)
DEVICES = ROOT / "lab/devices.csv"
TRUSTED = 80


def load(processed: Path, sid: str) -> pd.DataFrame:
    f = processed / f"w13_{sid}_features.csv"
    return pd.read_csv(f, keep_default_na=False, na_values=[]) if f.exists() else pd.DataFrame()


def registry_from(features: pd.DataFrame) -> tuple[AnomalyDetectorRegistry, dict[str, str]]:
    reg, refused = AnomalyDetectorRegistry(), {}
    for mac, g in features.groupby("device_mac", sort=True):
        try:
            reg.add_profile(build_baseline(mac, g.sort_values("window_start")))
        except (BaselineNotReady, BaselineContaminated) as err:
            refused[mac] = f"{type(err).__name__}: {err}"
    return reg, refused


def score(reg: AnomalyDetectorRegistry, table: pd.DataFrame, labels: list[dict], skip_first: int = 0) -> pd.DataFrame:
    """Per-window detector output, Trust Score (engine starts at 100) and ground-truth label."""
    parts = []
    for mac in reg.devices():
        rows = table[table.device_mac == mac].sort_values("window_start")
        if rows.empty:
            continue
        det = reg.get(mac)
        sc = det.score_table(rows)
        engine, base = TrustScoreEngine(mac, score=100.0), det.engine_baseline()
        recs = [engine.update(dict(zip(FEATURES, r[list(FEATURES)].astype(float))), base, s)
                for (_, r), s in zip(rows.iterrows(), sc.severity)]
        sc["trust"] = [r["new_score"] for r in recs]
        sc["trust_level"] = [r["trust_level"] for r in recs]
        sc["label"] = [window_label(mac, w, labels) for w in rows.window_start]
        sc["detected"] = sc.severity > ANOMALY_THRESHOLD
        sc["scored"] = np.arange(len(sc)) >= skip_first
        parts.append(sc)
    return pd.concat(parts, ignore_index=True) if parts else pd.DataFrame()


def counts(sc: pd.DataFrame) -> dict:
    s = sc[sc.scored & (sc.label != "tail")]
    att, det = s.label == "attack", s.detected
    tp, fn = int((att & det).sum()), int((att & ~det).sum())
    fp, tn = int((~att & det).sum()), int((~att & ~det).sum())
    return {"TP": tp, "FN": fn, "FP": fp, "TN": tn,
            "tail windows": int((sc.scored & (sc.label == "tail")).sum()),
            "tail detected": int((sc.scored & (sc.label == "tail") & sc.detected).sum())}


def ratios(c: dict) -> dict:
    p = c["TP"] / (c["TP"] + c["FP"]) if c["TP"] + c["FP"] else float("nan")
    r = c["TP"] / (c["TP"] + c["FN"]) if c["TP"] + c["FN"] else float("nan")
    f1 = 2 * p * r / (p + r) if p == p and r == r and p + r else float("nan")
    far = c["FP"] / (c["FP"] + c["TN"]) if c["FP"] + c["TN"] else float("nan")
    return {"precision": p, "recall": r, "F1": f1, "false alarm rate": far}


def per_attack(sc: pd.DataFrame, labels: list[dict]) -> list[dict]:
    """Detected or not, delay (end of the first detected window - attack start), lowest score, recovery."""
    out = []
    for lab in labels:
        rows = sc[sc.device_mac.str.lower() == lab["device_mac"].lower()].sort_values("window_start")
        hit = rows[(rows.label == "attack") & rows.detected
                   & (rows.window_start + WINDOW_S > lab["start_epoch"]) & (rows.window_start < lab["end_epoch"])]
        after = rows[rows.window_start >= lab["end_epoch"]]
        low = rows[rows.window_start + WINDOW_S > lab["start_epoch"]].trust.min() if len(rows) else float("nan")
        back = after[after.trust >= TRUSTED]
        out.append({
            "device": lab["device"], "attack": lab["attack"], "rate": lab["rate"],
            "attack windows": int(((rows.label == "attack") & (rows.window_start + WINDOW_S > lab["start_epoch"])
                                   & (rows.window_start < lab["end_epoch"])).sum()),
            "detected windows": len(hit),
            "delay s": round(float(hit.window_start.iloc[0] + WINDOW_S - lab["start_epoch"]), 1) if len(hit) else None,
            "lowest score": round(float(low), 1),
            "back to Trusted after s": (round(float(back.window_start.iloc[0] - lab["end_epoch"]), 1)
                                        if len(back) else None),
        })
    return out


def evaluate(processed: Path = PROCESSED, labels_path: Path = LABELS) -> dict:
    labels = read_labels(labels_path)
    newest = {}
    for r in labels:                       # a scenario run twice: keep the newest pcap
        newest[r["scenario"]] = max(newest.get(r["scenario"], ""), r["pcap"])
    labels = [r for r in labels if r["pcap"] == newest[r["scenario"]]]

    n0 = load(processed, BASELINE_CAPTURE)
    reg_n0, refused_n0 = registry_from(n0)
    result = {"scenarios": {}, "refused_baselines": {BASELINE_CAPTURE: refused_n0}}
    frames = []
    for s in SCENARIOS:
        table = load(processed, s.sid)
        if table.empty:
            continue
        lab = [r for r in labels if r["scenario"] == s.sid]
        if s.own_baseline and s.sid != BASELINE_CAPTURE:
            reg, refused = registry_from(table)
            result["refused_baselines"][s.sid] = refused
        else:
            reg = reg_n0
        sc = score(reg, table, lab, skip_first=50 if s.sid == BASELINE_CAPTURE else 0)
        if s.own_baseline and s.sid != BASELINE_CAPTURE:
            sc["scored"] &= sc.groupby("device_mac").cumcount() >= 50
        sc["scenario"] = s.sid
        frames.append(sc)
        c = counts(sc)
        result["scenarios"][s.sid] = {"title": s.title, **c, **ratios(c), "attacks": per_attack(sc, lab)}
    allsc = pd.concat(frames, ignore_index=True)
    main = allsc[allsc.scenario != "P1"]                       # P1 is a known-limit test, reported apart
    c = counts(main)
    result["overall (all except P1)"] = {**c, **ratios(c)}
    result["_windows"] = allsc
    return result


def _fmt(x):
    return "-" if x is None or (isinstance(x, float) and x != x) else (f"{x:.3f}" if isinstance(x, float) else str(x))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Week 13 Precision / Recall / F1 on the FR-11 scenarios")
    ap.add_argument("--processed", type=Path, default=PROCESSED)
    ap.add_argument("--labels", type=Path, default=LABELS)
    ap.add_argument("--out", type=Path, default=None, help="folder for per-window CSV and results JSON")
    a = ap.parse_args(argv)
    res = evaluate(a.processed, a.labels)
    cols = ["TP", "FN", "FP", "TN", "precision", "recall", "F1", "false alarm rate", "tail windows"]
    print("scenario | " + " | ".join(cols))
    for sid, r in res["scenarios"].items():
        print(f"{sid:3} | " + " | ".join(_fmt(r[c]) for c in cols))
    o = res["overall (all except P1)"]
    print("ALL | " + " | ".join(_fmt(o[c]) for c in cols))
    print("\nper attack:")
    for sid, r in res["scenarios"].items():
        for at in r["attacks"]:
            print(f"  {sid}: " + ", ".join(f"{k}={_fmt(v)}" for k, v in at.items()))
    for sid, ref in res["refused_baselines"].items():
        for mac, why in ref.items():
            print(f"baseline refused ({sid}, {mac}): {why[:160]}")
    if a.out:
        a.out.mkdir(parents=True, exist_ok=True)
        w = res.pop("_windows")
        w.drop(columns=[c for c in w.columns if c == "contributions"], errors="ignore").to_csv(a.out / "windows.csv", index=False)
        (a.out / "results.json").write_text(json.dumps(res, indent=2, default=float))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
