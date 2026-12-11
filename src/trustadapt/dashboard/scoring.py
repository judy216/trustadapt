"""Model scores for the dashboard: baseline -> detector (FR-05) -> TrustScoreEngine (FR-06).

Same pipeline as anomaly/evaluate.py: one baseline per device built with baseline_profile.build_baseline(),
every window scored by detector.py and fed, in time order, to the real TrustScoreEngine (start score 100).
No model code lives here; this module only wires the team's modules to a Dataset.
Week 12 (FR-09): every scored window also gets an Explanation (explain/explanation.py). `why` and `points` come from
it, so the tables, the event log and the Explanations page all give the same reasons. The score is unchanged.
Pure pandas, no Streamlit import (tested in tests/test_dashboard_scoring.py).
"""
from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from trustadapt.anomaly.detector import AnomalyDetectorRegistry
from trustadapt.baseline.baseline_profile import FEATURES, BaselineNotReady, build_baseline
from trustadapt.explain.explanation import explain_device
from trustadapt.trust_score.engine import ANOMALY_THRESHOLD, TrustScoreEngine

START_SCORE = 100.0          # same start as anomaly/evaluate.py
SCORE_COLUMNS = ["device_mac", "device_name", "time", "window_start", "phase", "old_score", "new_score", "trust_level",
                 "access_decision", "anomaly_score", "anomalous", "source", "a_iforest", "a_zscore",
                 "penalty", "contributions", "method", "points", "why"]


@dataclass
class ScoreResult:
    table: pd.DataFrame
    refused: dict = field(default_factory=dict)      # device_mac -> why no baseline could be built
    profiles: dict = field(default_factory=dict)     # device_mac -> BaselineProfile used for scoring
    explanations: dict = field(default_factory=dict)  # (device_mac, window_start) -> Explanation (FR-09)

    def explanation(self, device_mac: str, window_start: float):
        return self.explanations.get((device_mac, float(window_start)))


def _unscored(rows: pd.DataFrame, phase: str) -> pd.DataFrame:
    out = pd.DataFrame({c: np.nan for c in SCORE_COLUMNS}, index=range(len(rows)))
    for c in ("device_mac", "device_name", "time", "window_start"):
        out[c] = rows[c].to_numpy() if c in rows else np.nan
    out["phase"], out["anomalous"] = phase, False
    out["trust_level"] = "Learning" if phase == "LEARNING" else "No baseline"
    out["contributions"] = [{} for _ in range(len(rows))]
    out["points"] = [{} for _ in range(len(rows))]
    out["method"] = ""
    out["why"] = ""
    return out


def score_features(features: pd.DataFrame, baseline_features: pd.DataFrame | None = None,
                   allow_suspect: bool = False) -> ScoreResult:
    """Score every window of `features`.

    baseline_features: a normal capture (already loaded) the baselines are learned from. If None, each
    device learns from its own first 50 windows and those windows are shown as LEARNING (not scored).
    """
    own = baseline_features is None
    source = features if own else baseline_features
    reg, refused, kind = AnomalyDetectorRegistry(), {}, {}
    for mac in features["device_mac"].unique():
        g = source[source["device_mac"] == mac]
        if g.empty:
            refused[mac], kind[mac] = "device not found in the baseline capture", "NO BASELINE"
            continue
        try:
            reg.add_profile(build_baseline(mac, g, allow_suspect=allow_suspect))
        except ValueError as err:                     # BaselineNotReady / BaselineContaminated / bad values
            refused[mac] = str(err)
            kind[mac] = "LEARNING" if isinstance(err, BaselineNotReady) else "NO BASELINE"

    parts, explanations = [], {}
    for mac, g in features.groupby("device_mac", sort=True):
        g = g.sort_values("window_start").reset_index(drop=True)
        if mac in refused:
            parts.append(_unscored(g, kind[mac]))
            continue
        n_learn = 50 if own else 0
        learning, rows = g.iloc[:n_learn], g.iloc[n_learn:].reset_index(drop=True)
        if len(learning):
            parts.append(_unscored(learning, "LEARNING"))
        det = reg.get(mac)
        sev = det.score_table(rows)
        engine, base = TrustScoreEngine(mac, score=START_SCORE), det.engine_baseline()
        recs = [engine.update(dict(zip(FEATURES, r[list(FEATURES)].astype(float))), base, s)
                for (_, r), s in zip(rows.iterrows(), sev["severity"])]
        out = _unscored(rows, "MONITORING")
        out["old_score"] = [r["old_score"] for r in recs]
        out["new_score"] = [r["new_score"] for r in recs]
        out["trust_level"] = [r["trust_level"] for r in recs]
        out["access_decision"] = [r["access_decision"] for r in recs]
        out["anomaly_score"] = sev["severity"].to_numpy()
        out["anomalous"] = out["anomaly_score"] > ANOMALY_THRESHOLD
        out["source"] = sev["source"].to_numpy()
        out["a_iforest"], out["a_zscore"] = sev["a_iforest"].to_numpy(), sev["a_zscore"].to_numpy()
        out["penalty"] = [r["penalty"] for r in recs]
        out["contributions"] = [r["contributions"] for r in recs]   # engine z-split: internal, never shown (D2)
        name = str(g["device_name"].iloc[0]) if "device_name" in g else mac
        expl = explain_device(det.profile, rows, recs, sev["source"].tolist(), name, detector_rows=sev)
        explanations.update({(mac, e.window_start): e for e in expl})
        out["method"] = [e.method for e in expl]
        out["points"] = [e.points for e in expl]
        out["why"] = [e.why() for e in expl]
        parts.append(out)
    table = pd.concat(parts, ignore_index=True)[SCORE_COLUMNS]
    profiles = {m: reg.get(m).profile for m in reg.devices()}
    return ScoreResult(table.sort_values(["device_mac", "window_start"]).reset_index(drop=True), refused,
                       profiles, explanations)


def attach_scores(ds, allow_suspect: bool = False):
    """Compute the scores once and keep them on the Dataset (call inside a cached loader)."""
    ds.scores = score_features(ds.features, ds.baseline_features, allow_suspect)
    return ds


def get_scores(ds) -> ScoreResult:
    if ds.scores is None:
        attach_scores(ds)
    return ds.scores
