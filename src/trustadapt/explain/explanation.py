"""FR-09 explanations (Week 12): why did this window change the Trust Score?

Built on the Week 10 groundwork (shap_explainer.py) and the plan in docs/SHAP_GROUNDWORK.md section 5.
The explanation follows the detector's `source` (anomaly/detector.py), because that is the part that decided:

    source = "iforest"  The Isolation Forest found an unusual COMBINATION of values. Reasons and points come from
                        SHAP: only negative SHAP values (pushed toward anomalous), share_i = |shap_i| / sum.
    source = "zscore"   One value was far outside its normal range. SHAP is NOT used for the reasons here:
                        the forest never splits on features that are constant in the baseline (G1: flags,
                        failed_conn_count) and it saturates on extreme values (Week 12 finding: on the flood and
                        exfiltration windows SHAP blames activity_time while bytes_sent_rate is at z = 171-884;
                        SHAP's top feature differs from the real top cause on 25 of 26 such windows). Points = the
                        engine's z-split (`contributions`), unchanged. SHAP values are still kept in the table.
    not anomalous       No points. The explanation says the score recovered.

Points always add up to the engine penalty; only the split between features depends on the method. So the
Trust Score, the level and the access decision never change because of the explanation (B10 still holds).
The user-facing text (headline, reasons) is plain language without model terms (NFR-04, see clarity.py);
model details go in `details` and the table.

Pure numpy / pandas, no Streamlit import (tests: tests/test_explanation.py).
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

import numpy as np
import pandas as pd

from trustadapt.baseline.baseline_profile import FEATURES, BaselineProfile
from trustadapt.explain.shap_explainer import TOP_K, DeviceShapExplainer

METHOD_SHAP = "shap"          # reasons weighted by SHAP (source = iforest)
METHOD_ZSCORE = "zscore"      # reasons = engine z-split + rule sentences (source = zscore, or SHAP had nothing)
METHOD_NONE = "none"          # normal window, no points lost
POINTS_DP = 2                 # points are rounded like the engine's contributions
ZERO = 1e-9

# Plain name, unit, kind. Kind decides how a value is written. Names avoid model terms (NFR-04).
FEATURE_TEXT: Dict[str, tuple] = {
    "packet_rate_10s": ("Packet rate", "packets/s", "rate"),
    "bytes_sent_rate": ("Data sent", "B/s", "bytes_rate"),
    "connection_count": ("New connections", "per 10 s", "count"),
    "new_destination_count": ("New destinations", "per 10 s", "count"),
    "activity_time": ("Active time", "s of 10", "seconds"),
    "mean_packet_size": ("Average packet size", "bytes", "size"),
    "std_packet_size": ("Packet size variation", "bytes", "size"),
    "mean_inter_arrival": ("Time between packets", "ms", "ms"),
    "std_inter_arrival": ("Variation in time between packets", "ms", "ms"),
    "traffic_spike_flag": ("Traffic spike", "", "flag"),
    "unusual_port_flag": ("Unusual port", "", "flag"),
    "failed_conn_count": ("Failed connections", "in 60 s", "count"),
}
PLURAL = {"connection_count", "new_destination_count", "failed_conn_count"}   # "New connections were 47"
assert tuple(FEATURE_TEXT) == FEATURES, "FEATURE_TEXT must list the 12 ML features in ML_FEATURES order"


def plain_name(feature: str) -> str:
    return FEATURE_TEXT[feature][0]


# --------------------------------------------------------------------------- number formatting
def fmt(feature: str, v: float) -> str:
    """A value as a reader sees it: unit included, no more than one decimal, thousands separated."""
    kind = FEATURE_TEXT[feature][2]
    v = float(v)
    if kind == "bytes_rate":
        return f"{v / 1000:,.1f} KB/s" if abs(v) >= 1000 else f"{v:,.0f} B/s"
    if kind == "rate":
        return f"{v:,.1f} packets/s"
    if kind == "count":
        return f"{v:,.0f}" if abs(v - round(v)) < 0.05 else f"{v:,.1f}"
    if kind == "seconds":
        return f"{v:.0f} s of 10" if abs(v - round(v)) < 0.05 else f"{v:.1f} s of 10"
    if kind == "size":
        return f"{v:,.0f} bytes"
    if kind == "ms":
        return f"{v:,.1f} ms" if abs(v) < 10 else f"{v:,.0f} ms"
    return "on" if v >= 0.5 else "off"                                 # flag


def _ratio_text(v: float, mean: float, short: bool = False) -> str:
    """How far a value is from its normal, in words: '41x', '55% above', '39% below', 'far below'."""
    its = "" if short else "its "
    r = v / mean
    if r >= 2:
        return f"{r:.1f}x {its}normal" if r < 10 else f"{r:,.0f}x {its}normal"
    if abs(r - 1) < 0.005:
        return f"same as {its}normal"
    if r > 1:
        return f"{r - 1:.0%} above {its}normal"
    if r >= 0.1:
        return f"{1 - r:.0%} below {its}normal"
    return f"far below {its}normal"


def compare(feature: str, v: float, mean: float) -> str:
    """'41x its normal 2.1 KB/s' / 'normally 0' - used in the reason sentences."""
    if abs(mean) < ZERO:
        return "normally 0"
    return f"{_ratio_text(v, mean)} {fmt(feature, mean)}"


def compare_short(feature: str, v: float, mean: float) -> str:
    """'41x normal' / '44, normally 0' - used in the one-line 'why' column."""
    if abs(mean) < ZERO:
        return f"{fmt(feature, v)}, normally 0"
    return _ratio_text(v, mean, short=True)


def reason_sentence(feature: str, values: Dict[str, float], mean: float) -> str:
    """One plain sentence for one blamed feature. Rule wording for flags and counts that are 0 when normal."""
    v = float(values[feature])
    name = plain_name(feature)
    if feature == "traffic_spike_flag":
        rate = values.get("packet_rate_10s")
        extra = f" ({fmt('packet_rate_10s', rate)})" if rate is not None else ""
        return f"Traffic spike: the packet rate{extra} went over this device's spike limit."
    if feature == "unusual_port_flag":
        return "Sent traffic to a destination port it never used while its normal behaviour was learned."
    if feature == "failed_conn_count" and v > 0:
        # PR #26 review (D3): failed connections can also come from a server the device cannot reach, so scanning
        # is only named when an unusual port was contacted in the same window.
        head = f"{fmt(feature, v)} connection attempts failed in the last 60 s ({compare(feature, v, mean)})"
        if values.get("unusual_port_flag", 0) >= 0.5:
            return f"{head}; with an unusual port in the same window, this can indicate port scanning."
        return f"{head}; this can indicate port scanning or a service the device cannot reach."
    if feature == "new_destination_count" and v > 0 and abs(mean) < ZERO:
        return f"Contacted {fmt(feature, v)} new destination{'s' if round(v) != 1 else ''} it never talked to before."
    verb = "were" if feature in PLURAL else "was"
    return f"{name} {verb} {fmt(feature, v)}, {compare(feature, v, mean)}."


# --------------------------------------------------------------------------- points
def split_points(penalty: float, weights: Dict[str, float]) -> Dict[str, float]:
    """Split `penalty` by non-negative weights, rounded to POINTS_DP, adding up exactly to round(penalty, dp).

    Largest-remainder rounding: the rounding difference goes to the features with the largest remainders,
    so the explanation never shows points that do not add up to what the score lost.
    """
    w = {f: float(x) for f, x in weights.items() if x > 0}
    total = sum(w.values())
    if penalty <= 0 or total <= 0:
        return {}
    unit = 10 ** POINTS_DP
    target = int(round(penalty * unit))
    raw = {f: penalty * x / total * unit for f, x in w.items()}
    base = {f: math.floor(r) for f, r in raw.items()}
    left = target - sum(base.values())
    for f in sorted(raw, key=lambda k: raw[k] - base[k], reverse=True)[:max(left, 0)]:
        base[f] += 1
    return {f: n / unit for f, n in base.items() if n > 0}


# --------------------------------------------------------------------------- explanation object
@dataclass
class Reason:
    feature: str
    name: str
    value: float
    normal: float
    z: float
    points: float
    sentence: str
    short: str


@dataclass
class Explanation:
    """Explanation of one scored 10 s window of one device (FR-09). Built by build_explanation()."""
    device_mac: str
    device_name: str
    window_start: float
    anomalous: bool
    method: str                       # shap / zscore / none
    source: str                       # detector source: iforest / zscore / ""
    severity: float                   # A from the detector
    penalty: float                    # points lost (engine)
    old_score: float
    new_score: float
    trust_level: str                  # level of the score (engine); the policy may apply a stricter one
    access: str
    points: Dict[str, float]          # feature -> points lost; adds up to the penalty
    reasons: List[Reason]             # top TOP_K by points
    headline: str
    values: Dict[str, float]          # the 12 values of the window
    normal_mean: Dict[str, float]     # profile mean (FR-04)
    normal_std: Dict[str, float]      # profile std, floored
    z: Dict[str, float]
    shap: Dict[str, float]            # SHAP values (path-length units), all 12
    shap_share: Dict[str, float]      # share of the anomaly, negative SHAP only
    details: Dict[str, float] = field(default_factory=dict)   # model internals for the technical view

    def text(self) -> str:
        """Headline + one line per reason + access, as shown on the dashboard."""
        lines = [self.headline]
        lines += [f"- {r.sentence}" for r in self.reasons]
        if self.anomalous:
            lines.append(f"Access now: {self.access}.")
        return "\n".join(lines)

    def why(self) -> str:
        """One line for the tables: 'Data sent 41x normal (-17.9); Packet rate 14x normal (-7.2)'."""
        return "; ".join(f"{r.name} {r.short} (-{r.points:.1f})" for r in self.reasons)

    def table(self) -> pd.DataFrame:
        """All 12 features, strongest reason first: value, normal, z, SHAP, points."""
        rows = [{
            "feature": f, "name": plain_name(f), "value": self.values[f], "shown": fmt(f, self.values[f]),
            "normal_mean": self.normal_mean[f], "normal_std": self.normal_std[f], "z": self.z[f],
            "shap_value": self.shap[f], "shap_share": self.shap_share[f], "points": self.points.get(f, 0.0),
        } for f in FEATURES]
        t = pd.DataFrame(rows)
        t["_abs_z"] = t["z"].abs()
        return t.sort_values(["points", "_abs_z"], ascending=False).drop(columns="_abs_z").reset_index(drop=True)


def _headline(name: str, anomalous: bool, method: str, penalty: float, old: float, new: float, level: str) -> str:
    if not anomalous:
        gain = new - old
        if gain > 0:
            return (f"{name} behaved like its own normal in this window, so its trust score went up by "
                    f"{gain:.0f} points (to {new:.0f}, {level}).")
        return f"{name} behaved like its own normal in this window; its trust score stays at {new:.0f} ({level})."
    cause = ("the overall traffic pattern was unusual for this device"
             if method == METHOD_SHAP else "a value was far outside this device's normal range")
    if old - penalty < 0:                          # the engine keeps the score at 0 or above
        moved = f"score {old:.0f} → 0" if old > 0 else "score already 0"
        return (f"{name} got a {penalty:.1f}-point penalty in this window because {cause}. "
                f"The score cannot go below 0 ({moved}, now {level}).")
    return (f"{name} lost {penalty:.1f} trust points in this window (score {old:.0f} → {new:.0f}, now {level}) "
            f"because {cause}.")


def build_explanation(*, device_mac: str, device_name: str, window_start: float, values: Sequence[float],
                      profile: BaselineProfile, shap_row: Sequence[float], base_value: float, record: dict,
                      source: str, detector: Optional[dict] = None, k: int = TOP_K) -> Explanation:
    """Explain one window.

    values   : 12 values in FEATURES order (the row of the feature CSV)
    shap_row : 12 SHAP values of this window from DeviceShapExplainer (same order)
    record   : the TrustScoreEngine.update() record of this window (old_score, new_score, penalty,
               contributions, trust_level, access_decision)
    source   : detector source of this window ("iforest" / "zscore" / "")
    detector : optional extra detector numbers for the technical view (if_score, a_iforest, a_zscore, ...)
    """
    x = np.asarray(values, dtype=float)
    sv = np.asarray(shap_row, dtype=float)
    vals = dict(zip(FEATURES, (float(v) for v in x)))
    z = dict(zip(FEATURES, (float(v) for v in profile.z_scores(x))))
    neg = np.clip(-sv, 0.0, None)
    tot = float(neg.sum())
    share = {f: (float(v) / tot if tot > 0 else 0.0) for f, v in zip(FEATURES, neg)}

    penalty = float(record["penalty"])
    anomalous = penalty > 0
    fallback = False
    if not anomalous:
        method, points = METHOD_NONE, {}
    elif source == "iforest" and tot > 0:
        method, points = METHOD_SHAP, split_points(penalty, share)
    else:
        fallback = source == "iforest"           # forest decided but SHAP blamed nothing: use the z-split
        method, points = METHOD_ZSCORE, {f: float(p) for f, p in record.get("contributions", {}).items() if p > 0}

    mean = dict(zip(FEATURES, (float(m) for m in profile.mean)))
    std = dict(zip(FEATURES, (float(s) for s in profile.std)))
    top = sorted(points, key=lambda f: (-points[f], -abs(z[f])))[:k]
    reasons = [Reason(feature=f, name=plain_name(f), value=vals[f], normal=mean[f], z=z[f], points=points[f],
                      sentence=reason_sentence(f, vals, mean[f]), short=compare_short(f, vals[f], mean[f]))
               for f in top]

    h = base_value + float(sv.sum())
    details = {"base_value": float(base_value), "path_length": h, "fallback_to_zscore": fallback,
               "if_threshold": float(profile.if_threshold), "z_threshold": float(profile.z_threshold),
               "max_abs_z": float(max(abs(v) for v in z.values()))}
    details.update({k_: float(v) for k_, v in (detector or {}).items() if isinstance(v, (int, float, np.floating))})

    old, new = float(record["old_score"]), float(record["new_score"])
    level = record["trust_level"]
    return Explanation(
        device_mac=device_mac, device_name=device_name, window_start=float(window_start), anomalous=anomalous,
        method=method, source=source or "", severity=float(record.get("anomaly_score", 0.0)), penalty=penalty,
        old_score=old, new_score=new, trust_level=level, access=record["access_decision"], points=points,
        reasons=reasons, headline=_headline(device_name, anomalous, method, penalty, old, new, level),
        values=vals, normal_mean=mean, normal_std=std, z=z, shap=dict(zip(FEATURES, (float(v) for v in sv))),
        shap_share=share, details=details)


def explain_device(profile: BaselineProfile, rows: pd.DataFrame, records: List[dict], sources: Sequence[str],
                   device_name: str, detector_rows: Optional[pd.DataFrame] = None,
                   explainer: Optional[DeviceShapExplainer] = None) -> List[Explanation]:
    """Explain every scored window of one device. `rows`, `records` and `sources` are in the same (time) order.

    SHAP is computed once for all rows (one batch call), not window by window.
    """
    if len(rows) == 0:
        return []
    exp = explainer or DeviceShapExplainer(profile)
    X = rows[list(FEATURES)].astype(float).to_numpy()
    S = exp.shap_values(X)
    out = []
    for i in range(len(rows)):
        det = None
        if detector_rows is not None:
            d = detector_rows.iloc[i]
            det = {c: d[c] for c in ("if_score", "a_iforest", "a_zscore") if c in d}
        out.append(build_explanation(
            device_mac=profile.device_mac, device_name=device_name, window_start=float(rows["window_start"].iloc[i]),
            values=X[i], profile=profile, shap_row=S[i], base_value=exp.base_value, record=records[i],
            source=str(sources[i] or ""), detector=det))
    return out
