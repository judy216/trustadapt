"""Plug points for the other components.

Week 10: trust_scores() is wired to the real detector + TrustScoreEngine (scoring.py).
Week 11: access_levels() is wired to the FR-07 policy (policy/table.py).
Week 12: explanations() is wired to the FR-09 explanations (explain/explanation.py, built in scoring.py).
Other functions return None until the owning student delivers an output; the pages already show a
"pending" state for None, so wiring in the real output later changes only this file.
Agree the formats below with the team (see docs/WEEK9_NOTES.md, "Interfaces to agree").
"""
from __future__ import annotations

import pandas as pd

from .data import Dataset
from trustadapt.policy import access_levels_table

from .scoring import get_scores


def trust_scores(ds: Dataset) -> pd.DataFrame | None:
    """FR-05/FR-06 (anomaly/detector.py + trust_score/engine.py). Week 11: one row per TrustScoreEngine.update()
    record + window_start: device_mac, window_start, new_score (0-100), anomaly_score, trust_level, contributions.
    Returns None only when no device could be scored yet (all LEARNING or without a baseline)."""
    t = get_scores(ds).table
    return t if t["new_score"].notna().any() else None


def access_levels(ds: Dataset) -> pd.DataFrame | None:
    """FR-07/FR-08. Week 11: wired to policy.access_levels_table() (Student 3, #23).

    One row per scored window: device_mac, window_start, trust_level, access_decision, enforced (0/1), then score,
    instant_level, reason, detail, tags, learning. `trust_level` is the level that APPLIES after the policy rules
    (hysteresis on the way up, Quarantined re-verification, Blocked latched until release); `instant_level` is what
    the score alone gives. Windows without a score (LEARNING / no baseline) are left out, as in trust_scores().
    Returns None when no device has a score yet.
    """
    t = trust_scores(ds)
    if t is None:
        return None
    scored = t.dropna(subset=["new_score"])
    return access_levels_table(scored[["device_mac", "window_start", "new_score", "anomaly_score"]])


def explanations(ds: Dataset, device_mac: str, window_start: float):
    """FR-09 (Week 12): the Explanation of one scored window (explain/explanation.py), or None when the window has
    no score (LEARNING / no baseline / not in this capture).

    Explanation.headline and .reasons are the plain-language text; .table() has, for all 12 features: value, normal
    mean and std, z, shap_value, shap_share, points. Points add up to the engine penalty of the window.
    """
    return get_scores(ds).explanation(device_mac, window_start)
