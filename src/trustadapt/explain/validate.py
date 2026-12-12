"""Week 12 validation of the FR-09 explanations.

Two independent checks, each recomputing its numbers in its own way instead of trusting explanation.py:

check_feature_values()  Student 1 - Data & Features: "Validate feature values behind explanations".
    Are the numbers an explanation shows the real numbers? Values against the raw feature CSV, the normal
    mean / std recomputed with numpy from the first 50 windows of the normal capture and from the pipeline
    baseline JSON (B8), z recomputed, physical ranges from DATA_DICTIONARY.md, the flags behind rule
    reasons re-derived from the ports file and the spike threshold, and the numbers printed in each sentence.

check_mapping()         Student 2 - ML / Anomaly Detection: "Validate score-to-explanation mapping".
    Does every explanation match the score change it explains? Points add up to the penalty, the score
    arithmetic of the engine, the method follows the detector source, z-split equals the engine contributions,
    SHAP points follow SHAP shares, SHAP adds up to the model's decision_function, and the headline states the
    right score and level.

Each returns a DataFrame with one row per check: check, what, checked, failed, status, example.
Run on the lab captures:  python -m trustadapt.explain.validate
"""
from __future__ import annotations

import math
import re
from typing import Dict, Iterable, Optional

import numpy as np
import pandas as pd

from trustadapt.baseline.baseline_profile import ABS_FLOOR, FEATURES, REL_FLOOR
from trustadapt.explain.explanation import METHOD_NONE, METHOD_SHAP, METHOD_ZSCORE, compare, fmt
from trustadapt.explain.shap_explainer import _c
from trustadapt.features.schema import BASELINE_WINDOWS
from trustadapt.trust_score.engine import ANOMALY_THRESHOLD, RECOVERY_RATE, TRUST_LEVELS

MTU_FRAME = 1514                 # link-sized frames after resegment.py (DATA_DICTIONARY.md)
COUNTS = ("connection_count", "new_destination_count", "failed_conn_count")
FLAGS = ("traffic_spike_flag", "unusual_port_flag")


class _Check:
    def __init__(self, check: str, what: str):
        self.check, self.what, self.checked, self.failed, self.example = check, what, 0, 0, ""

    def __call__(self, ok: bool, where: str = "") -> None:
        self.checked += 1
        if not ok:
            self.failed += 1
            if not self.example:
                self.example = where

    def row(self) -> dict:
        status = "PASS" if self.failed == 0 and self.checked > 0 else ("N/A" if self.checked == 0 else "FAIL")
        return {"check": self.check, "what": self.what, "checked": self.checked, "failed": self.failed,
                "status": status, "example": self.example}


def _where(e) -> str:
    return f"{e.device_name} t={e.window_start:.0f}"


def _close(a: float, b: float, rel: float = 1e-9, abs_: float = 1e-9) -> bool:
    return math.isclose(float(a), float(b), rel_tol=rel, abs_tol=abs_)


def _int_like(v: float, tol: float = 1e-6) -> bool:
    return abs(v - round(v)) < tol


# =========================================================================== Student 1
def check_feature_values(explanations: Iterable, features_csv: pd.DataFrame, normal_csv: pd.DataFrame,
                         pipeline_baseline: Optional[Dict] = None, ports: Optional[pd.DataFrame] = None
                         ) -> pd.DataFrame:
    """Student 1: the values behind the explanations.

    features_csv      : the raw feature CSV of the explained capture (pd.read_csv, not the dashboard loader)
    normal_csv        : the raw feature CSV the baselines were learned from (first 50 windows per device)
    pipeline_baseline : the pipeline baseline JSON {mac: {...}} of the normal capture (optional)
    ports             : the <stem>_ports.csv of the explained capture (optional)
    """
    exps = list(explanations)
    raw = features_csv.copy()
    raw["device_mac"] = raw["device_mac"].str.lower()
    raw = raw.set_index(["device_mac", "window_start"])
    norm = normal_csv.copy()
    norm["device_mac"] = norm["device_mac"].str.lower()
    base = {k.lower(): v for k, v in (pipeline_baseline or {}).items()}

    # Normal mean / floored std recomputed with numpy from the first 50 windows (not with build_baseline)
    stats = {}
    for mac, g in norm.groupby("device_mac"):
        X = g.sort_values("window_start").head(BASELINE_WINDOWS)[list(FEATURES)].astype(float).to_numpy()
        mean = X.mean(axis=0)
        floor = np.maximum([ABS_FLOOR[f] for f in FEATURES], REL_FLOOR * np.abs(mean))
        stats[mac] = (dict(zip(FEATURES, mean)), dict(zip(FEATURES, np.maximum(X.std(axis=0), floor))))

    v1 = _Check("V1", "Every value shown equals the raw feature CSV (all 12 features)")
    v2 = _Check("V2", "Normal mean = mean of the first 50 normal windows (numpy) and = pipeline JSON ml_mean")
    v3 = _Check("V3", "Normal std = floored std, recomputed; = floor(pipeline JSON ml_std) (B8)")
    v4 = _Check("V4", "z = (value - normal mean) / normal std, recomputed")
    v5 = _Check("V5", "Values are physically possible (DATA_DICTIONARY.md ranges, units)")
    v6 = _Check("V6", "Each reason sentence prints the CSV value and the normal mean, correctly formatted")
    v7 = _Check("V7", "Each reason sentence says the right direction (above / below / x normal)")
    v8 = _Check("V8", "Unusual-port flag backed by the ports file (a port outside the whitelist that window)")
    v9 = _Check("V9", "Traffic-spike flag = packet rate above the baseline spike threshold")

    for e in exps:
        w = _where(e)
        key = (e.device_mac.lower(), e.window_start)
        row = raw.loc[key] if key in raw.index else None
        if row is None:
            v1(False, f"{w}: window not in the CSV")
            continue
        m_np, s_np = stats.get(e.device_mac.lower(), ({}, {}))
        jb = base.get(e.device_mac.lower(), {})
        for f in FEATURES:
            v = float(row[f])
            v1(e.values[f] == v, f"{w} {f}: shown {e.values[f]} vs CSV {v}")
            if f in m_np:
                ok = _close(e.normal_mean[f], m_np[f])
                if "ml_mean" in jb:
                    ok &= _close(e.normal_mean[f], jb["ml_mean"][f], rel=1e-6, abs_=1e-6)
                v2(ok, f"{w} {f}: {e.normal_mean[f]} vs {m_np[f]} / JSON {jb.get('ml_mean', {}).get(f)}")
                ok = _close(e.normal_std[f], s_np[f])
                if "ml_std" in jb:
                    m_j = jb["ml_mean"][f]
                    ok &= _close(e.normal_std[f], max(jb["ml_std"][f], ABS_FLOOR[f], REL_FLOOR * abs(m_j)),
                                 rel=1e-6, abs_=1e-6)
                v3(ok, f"{w} {f}: {e.normal_std[f]} vs {s_np[f]}")
                v4(_close(e.z[f], (v - m_np[f]) / s_np[f], rel=1e-7, abs_=1e-7), f"{w} {f}: z {e.z[f]}")

        # V5 - ranges and units (DATA_DICTIONARY.md)
        vals = {f: float(row[f]) for f in FEATURES}
        ok = all(vals[f] >= 0 for f in FEATURES)
        ok &= _int_like(vals["packet_rate_10s"] * 10, 1e-4) and _int_like(vals["bytes_sent_rate"] * 10, 1e-4)
        ok &= all(_int_like(vals[f]) for f in COUNTS) and all(vals[f] in (0.0, 1.0) for f in FLAGS)
        ok &= _int_like(vals["activity_time"]) and vals["activity_time"] <= 10
        ok &= vals["mean_packet_size"] <= MTU_FRAME and vals["std_packet_size"] <= MTU_FRAME / 2
        if vals["packet_rate_10s"] == 0:
            ok &= vals["activity_time"] == 0 and vals["mean_packet_size"] == 0
        v5(ok, f"{w}: {vals}")

        # V6/V7 - numbers and direction in the sentences
        for r in e.reasons:
            v = vals[r.feature]
            if r.feature in FLAGS:
                v6(v == 1.0, f"{w} {r.feature}: reason given but CSV flag = {v}")
                continue
            ok = fmt(r.feature, v) in r.sentence
            if abs(r.normal) > 1e-9:
                ok &= compare(r.feature, v, r.normal) in r.sentence and fmt(r.feature, r.normal) in r.sentence
            else:
                ok &= "normally 0" in r.sentence
            v6(ok, f"{w} {r.feature}: '{r.sentence}'")
            s = r.sentence
            if abs(r.normal) < 1e-9:
                good = v > 0
            elif v / r.normal >= 2:
                good = "x its normal" in s
            elif v > r.normal:
                good = "above its normal" in s or "same as" in s
            elif v < r.normal:
                good = "below its normal" in s
            else:
                good = "same as" in s
            v7(good, f"{w} {r.feature}: value {v} normal {r.normal}: '{s}'")

        # V8 - unusual_port_flag against the ports file
        if ports is not None and vals["unusual_port_flag"] == 1:
            p = ports[(ports["device_mac"].str.lower() == e.device_mac.lower())
                      & (ports["window_start"] == e.window_start)]
            v8(bool((p["outside_whitelist"] == 1).any()), f"{w}: flag = 1 but no port outside the whitelist")
        # V9 - traffic_spike_flag against the spike threshold of the baseline JSON
        if "spike_threshold" in jb:
            spike = vals["packet_rate_10s"] > jb["spike_threshold"]
            v9(spike == (vals["traffic_spike_flag"] == 1),
               f"{w}: rate {vals['packet_rate_10s']} threshold {jb['spike_threshold']} flag {vals['traffic_spike_flag']}")

    return pd.DataFrame([c.row() for c in (v1, v2, v3, v4, v5, v6, v7, v8, v9)])


# =========================================================================== Student 2
def _level(score: float) -> str:
    return next(lvl for lo, hi, lvl, _ in TRUST_LEVELS if lo <= score < hi + 1)


def check_mapping(explanations: Iterable, score_table: pd.DataFrame, profiles: Dict) -> pd.DataFrame:
    """Student 2: does every explanation match the score change of its window?

    score_table : ScoreResult.table (one row per window, engine records)
    profiles    : {device_mac: BaselineProfile} used for scoring (ScoreResult.profiles)
    """
    exps = {(e.device_mac, e.window_start): e for e in explanations}
    t = score_table[score_table["phase"] == "MONITORING"]

    m1 = _Check("M1", "One explanation per scored window, and none for unscored windows")
    m2 = _Check("M2", "Points add up to the penalty (the score drop before clamping at 0)")
    m3 = _Check("M3", "Score arithmetic: new = max(0, old - penalty) if anomalous, else min(100, old + 2)")
    m4 = _Check("M4", "Anomalous <=> severity > 0.3 <=> points lost; normal windows have no reasons")
    m5 = _Check("M5", "Method follows the detector: iforest -> SHAP, zscore -> z-split")
    m6 = _Check("M6", "z-split windows: points = the engine's contributions, exactly")
    m7 = _Check("M7", "SHAP windows: every blamed feature has negative SHAP; points / penalty = SHAP share")
    m8 = _Check("M8", "SHAP adds up: base + sum(SHAP) gives the model's decision_function (error < 1e-6)")
    m9 = _Check("M9", "Reasons: at most 3, in descending points, the first one has the most points")
    m10 = _Check("M10", "Headline states the right points, old -> new score and level; level fits the score")

    m1(len(exps) == len(t) and all((r.device_mac, r.window_start) in exps for r in t.itertuples()),
       f"{len(exps)} explanations for {len(t)} scored windows")
    unscored = score_table[score_table["phase"] != "MONITORING"]
    m1(not any((r.device_mac, r.window_start) in exps for r in unscored.itertuples()),
       "an unscored window has an explanation")

    for r in t.itertuples():
        e = exps.get((r.device_mac, r.window_start))
        if e is None:
            continue
        w = _where(e)
        pts = sum(e.points.values())
        tol = 0.005 if e.method == METHOD_SHAP else 0.05      # engine rounds each contribution to 2 dp
        m2(abs(pts - r.penalty) <= tol if r.anomalous else pts == 0, f"{w}: points {pts:.2f} penalty {r.penalty}")
        exp_new = max(0.0, r.old_score - r.penalty) if r.anomalous else min(100.0, r.old_score + RECOVERY_RATE)
        m3(abs(r.new_score - round(exp_new, 2)) <= 0.011 and e.new_score == r.new_score
           and e.old_score == r.old_score, f"{w}: {r.old_score} -> {r.new_score}, expected {exp_new:.2f}")
        m4(bool(r.anomalous) == (r.anomaly_score > ANOMALY_THRESHOLD) == e.anomalous == (r.penalty > 0)
           and (e.anomalous or (not e.reasons and e.method == METHOD_NONE)), f"{w}: severity {r.anomaly_score}")
        if e.anomalous:
            want = METHOD_SHAP if r.source == "iforest" else METHOD_ZSCORE
            m5(e.method == want or (r.source == "iforest" and e.details.get("fallback_to_zscore")),
               f"{w}: source {r.source} method {e.method}")
            if e.method == METHOD_ZSCORE:
                m6(e.points == {f: p for f, p in r.contributions.items() if p > 0},
                   f"{w}: {e.points} vs {r.contributions}")
            if e.method == METHOD_SHAP:
                ok = all(e.shap[f] < 0 for f in e.points)
                ok &= all(abs(e.points.get(f, 0) / r.penalty - s) <= 0.01 for f, s in e.shap_share.items())
                m7(ok, f"{w}: {e.points}")
            m9(1 <= len(e.reasons) <= 3
               and [x.points for x in e.reasons] == sorted((x.points for x in e.reasons), reverse=True)
               and e.reasons[0].points == max(e.points.values()), f"{w}: {[x.points for x in e.reasons]}")

        # M8 - SHAP additivity against the model itself
        p = profiles[r.device_mac]
        x = np.array([e.values[f] for f in FEATURES]).reshape(1, -1)
        h = e.details["base_value"] + sum(e.shap.values())
        dec = -(2.0 ** (-h / _c(int(p.model.max_samples_)))) - p.model.offset_
        m8(abs(dec - p.model.decision_function(x)[0]) < 1e-6, f"{w}: error {abs(dec - p.model.decision_function(x)[0]):.1e}")

        # M10 - headline
        hl = e.headline
        ok = e.trust_level == r.trust_level == _level(r.new_score) and e.trust_level in hl
        if e.anomalous:
            ok &= f"{r.penalty:.1f}" in hl
            ok &= (f"{r.old_score:.0f} → {r.new_score:.0f}" in hl) or ("cannot go below 0" in hl)
        else:
            ok &= f"{r.new_score:.0f}" in hl
        m10(ok, f"{w}: '{hl}'")

    return pd.DataFrame([c.row() for c in (m1, m2, m3, m4, m5, m6, m7, m8, m9, m10)])


# =========================================================================== CLI
def _number_check(text: str) -> bool:
    """No raw machine numbers: >1 decimal, scientific notation, or 5+ digits without a thousands separator."""
    return not re.search(r"\d\.\d{2,}|\de[+-]\d|\d{5,}", text)


def run_lab(verbose: bool = True) -> Dict[str, pd.DataFrame]:
    """Both checks on the real lab captures (data/processed) and the synthetic samples."""
    import json

    from trustadapt.dashboard.data import (REAL_DIR, SAMPLE_DIR, SAMPLE_NORMAL, SAMPLE_SCENARIOS, SAMPLE_BASELINE,
                                           _latest, load_real, load_sample, real_scenarios)
    from trustadapt.dashboard.scoring import score_features

    runs = {}
    normal_real = _latest("normal_*_features.csv")
    for label in [s for s in real_scenarios() if s.startswith("Real lab")] + list(SAMPLE_SCENARIOS):
        if label in SAMPLE_SCENARIOS:
            ds = load_sample(label)
            csv, normal = SAMPLE_DIR / SAMPLE_SCENARIOS[label], SAMPLE_DIR / SAMPLE_NORMAL
            bj, ports = SAMPLE_DIR / SAMPLE_BASELINE, None
        else:
            ds = load_real(label)
            csv = normal_real if label.endswith("normal") else _latest("attack_*_features.csv")
            normal, bj = normal_real, _latest("normal_*_baseline.json")
            ports_file = REAL_DIR / csv.name.replace("_features.csv", "_ports.csv")
            ports = pd.read_csv(ports_file) if ports_file.exists() else None
        runs[label] = _check(ds, csv, normal, bj, ports, label, verbose)
    runs.update(run_w13(verbose))
    return runs


def run_w13(verbose: bool = True) -> Dict[str, pd.DataFrame]:
    """Week 13 (Student 5): both checks on every FR-11 capture in data/processed/w13 (skipped if absent)."""
    from trustadapt.dashboard.data import W13_DIR, load_w13, w13_scenarios
    from trustadapt.scenarios import BASELINE_CAPTURE, by_id

    runs = {}
    for label, sid in w13_scenarios().items():
        own = by_id(sid).own_baseline
        base = sid if own else BASELINE_CAPTURE
        csv = W13_DIR / f"w13_{sid}_features.csv"
        ports_file = W13_DIR / f"w13_{sid}_ports.csv"
        runs[label] = _check(load_w13(sid), csv, W13_DIR / f"w13_{base}_features.csv", W13_DIR / f"w13_{base}_baseline.json",
                             pd.read_csv(ports_file) if ports_file.exists() else None, label, verbose)
    return runs


def _check(ds, csv, normal, bj, ports, label, verbose):
    import json

    from trustadapt.dashboard.scoring import score_features
    if True:
        res = score_features(ds.features, ds.baseline_features)
        exps = list(res.explanations.values())
        v = check_feature_values(exps, pd.read_csv(csv), pd.read_csv(normal), json.load(open(bj)), ports)
        m = check_mapping(exps, res.table, res.profiles)
        out = pd.concat([v, m], ignore_index=True)
        if verbose:
            n_an = int(res.table["anomalous"].fillna(False).astype(bool).sum())
            by = res.table.loc[res.table["anomalous"].fillna(False).astype(bool), "method"].value_counts().to_dict()
            print(f"\n== {label}: {len(exps)} explained windows, {n_an} anomalous {by}")
            print(out[["check", "status", "checked", "failed", "what"]].to_string(index=False))
    return out


if __name__ == "__main__":
    out = run_lab()
    bad = {k: v for k, v in out.items() if (v["status"] == "FAIL").any()}
    raise SystemExit(1 if bad else 0)
