"""FR-07 -> dashboard: the `access_levels` table in the format agreed in dashboard/contract.py.

Input: one row per device and window with the Trust Score: device_mac, window_start and the score in `new_score`
(or `trust`). Optional columns: `anomaly_score` or `severity` (to tell normal windows), `reason` (the engine's reason) and
`learning` (True while the device builds its baseline).
Output: device_mac, window_start, trust_level, access_decision, enforced, and then the extra columns score, instant_level,
reason, detail, tags, learning. `trust_level` is the level that APPLIES (after hysteresis and latch), `instant_level` is
what the score alone would give.
"""
from __future__ import annotations

import pandas as pd

from trustadapt.trust_score.engine import ANOMALY_THRESHOLD

from . import settings
from .state import DevicePolicy

CONTRACT_COLUMNS = ["device_mac", "window_start", "trust_level", "access_decision", "enforced"]
EXTRA_COLUMNS = ["score", "instant_level", "reason", "detail", "tags", "learning"]


def _scores(df: pd.DataFrame) -> pd.Series:
    for col in ("new_score", "trust"):
        if col in df.columns:
            return df[col].astype(float)
    raise ValueError("the table needs a score column: new_score (or trust)")


def _normal(df: pd.DataFrame, score: pd.Series) -> pd.Series:
    """True for windows without an anomaly: from the severity if present, else the engine's reason, else 'score did not fall'."""
    for col in ("anomaly_score", "severity"):
        if col in df.columns:
            return df[col].astype(float) <= ANOMALY_THRESHOLD
    if "reason" in df.columns:
        return df["reason"] == "normal_behavior_recovery"
    return score.diff().fillna(0) >= 0


def access_levels_table(scores: pd.DataFrame) -> pd.DataFrame:
    """Apply the policy to every device's score history."""
    missing = [c for c in ("device_mac", "window_start") if c not in scores.columns]
    if missing:
        raise ValueError(f"missing columns: {missing}")
    df = scores.sort_values(["device_mac", "window_start"], kind="stable").reset_index(drop=True)
    score = _scores(df)
    if score.isna().any():
        raise ValueError("score column contains missing values")
    normal = _normal(df, score)
    learning = df["learning"].astype(bool) if "learning" in df.columns else pd.Series(False, index=df.index)

    rows = []
    for mac, idx in df.groupby("device_mac", sort=False).groups.items():
        policy = DevicePolicy(str(mac))
        for i in idx:
            d = policy.update(float(score[i]), bool(normal[i]), bool(learning[i]))
            rows.append({"device_mac": mac, "window_start": df.at[i, "window_start"], "trust_level": d.level.name,
                         "access_decision": d.level.access, "enforced": int(settings.ENFORCE),
                         "score": float(score[i]), "instant_level": d.instant.name, "reason": d.reason,
                         "detail": d.detail, "tags": ", ".join(d.tags), "learning": bool(learning[i])})
    out = pd.DataFrame(rows, columns=CONTRACT_COLUMNS + EXTRA_COLUMNS)
    return out
