"""Core dashboard UI logic (FR-10, Student 4, Week 11).

Everything the pages need to decide *what* to show: trust level colours, one status card per device,
network health counts, the event log (trust level changes + model anomalies) and filters.
Pure pandas, no Streamlit import, so it is unit-tested in tests/test_dashboard_ui.py.
The pages in views/ only lay these tables out.
"""
from __future__ import annotations

import pandas as pd

from trustadapt.dashboard.data import Dataset, alerts, device_status
from trustadapt.dashboard.scoring import START_SCORE, get_scores
from trustadapt.trust_score.engine import TRUST_LEVELS

TREND_WINDOWS = 6            # trend = score change over the last 6 windows (1 minute)

# Level -> (Streamlit colour name, hex for charts, Material icon). Order = worst last.
LEVEL_STYLE = {
    "Trusted": ("green", "#2e7d32", ":material/verified_user:"),
    "Suspicious": ("orange", "#ef8f00", ":material/warning:"),
    "Quarantined": ("red", "#d84315", ":material/shield_lock:"),
    "Blocked": ("red", "#8e0000", ":material/block:"),
    "Learning": ("gray", "#8a8f98", ":material/school:"),
    "No baseline": ("gray", "#8a8f98", ":material/help:"),
}
LEVELS = [lvl for _, _, lvl, _ in TRUST_LEVELS]                  # Trusted .. Blocked, from engine.py
ACCESS = {lvl: access for _, _, lvl, access in TRUST_LEVELS}
RANGES = {lvl: f"{lo}-{hi}" for lo, hi, lvl, _ in TRUST_LEVELS}
START_LEVEL = next(lvl for lo, hi, lvl, _ in TRUST_LEVELS if lo <= START_SCORE <= hi)   # every device starts here


def level_badge(level: str) -> str:
    """Markdown badge, e.g. ':green[:material/verified_user: **Trusted**]'."""
    colour, _, icon = LEVEL_STYLE.get(level, ("gray", "", ":material/help:"))
    return f":{colour}[{icon} **{level}**]"


def level_legend() -> pd.DataFrame:
    """One row per level: range, access (both from TRUST_LEVELS in engine.py) and colour."""
    return pd.DataFrame([{"level": lvl, "score": RANGES[lvl], "access": ACCESS[lvl],
                          "colour": LEVEL_STYLE[lvl][1]} for lvl in LEVELS])


def device_cards(ds: Dataset) -> pd.DataFrame:
    """One row per device for the status cards: current score, level, access, trend and last anomaly.

    Devices without a score (LEARNING / NO BASELINE) keep score = NaN and level 'Learning' / 'No baseline'.
    Sorted worst first (lowest score), unscored devices last, so the device that needs attention is on top.
    """
    t = get_scores(ds).table.sort_values("window_start")
    rule = alerts(ds)
    rows = []
    for mac, g in ds.features.groupby("device_mac", sort=True):
        s = t[t["device_mac"] == mac]
        scored = s.dropna(subset=["new_score"])
        an = s[s["anomalous"]]
        card = {
            "device_mac": mac,
            "device_name": g["device_name"].iloc[0],
            "device_type": g["device_type"].iloc[0],
            "status": device_status(ds, mac),
            "score": float("nan"), "level": s["trust_level"].iloc[-1] if len(s) else "No baseline",
            "access": "", "trend": float("nan"),
            "anomalies": int(len(an)),
            "alert_windows": int((rule["device_mac"] == mac).sum()),
            "last_anomaly": an["time"].iloc[-1] if len(an) else pd.NaT,
            "last_why": an["why"].iloc[-1] if len(an) else "",
            "last_seen": g["time"].max(),
        }
        if len(scored):
            cur = scored.iloc[-1]
            card.update(score=float(cur["new_score"]), level=cur["trust_level"], access=cur["access_decision"])
            if len(scored) > TREND_WINDOWS:
                card["trend"] = float(cur["new_score"] - scored["new_score"].iloc[-1 - TREND_WINDOWS])
        rows.append(card)
    out = pd.DataFrame(rows)
    # FR-07 (Week 11): show the level that APPLIES after the policy rules (e.g. Blocked stays latched), not only the
    # level the score alone gives. Devices without a score keep their Learning / No baseline label.
    from .integrations import access_levels      # local import: integrations imports scoring, like this module
    acc = access_levels(ds)
    if acc is not None and len(out):
        last = acc.sort_values("window_start").groupby("device_mac").tail(1).set_index("device_mac")
        has = out["device_mac"].isin(last.index) & out["score"].notna()
        out.loc[has, "level"] = out.loc[has, "device_mac"].map(last["trust_level"])
        out.loc[has, "access"] = out.loc[has, "device_mac"].map(last["access_decision"])
    return out.sort_values(["score", "device_name"], na_position="last").reset_index(drop=True)


def network_health(cards: pd.DataFrame) -> dict:
    """Devices per level (all four levels present, 0 if none) + 'Learning' for unscored devices."""
    counts = {lvl: int((cards["level"] == lvl).sum()) for lvl in LEVELS}
    counts["Learning"] = int(cards["score"].isna().sum())
    return counts


def headline(cards: pd.DataFrame) -> tuple[str, str]:
    """(level, sentence) for the banner at the top of Overview: the worst level present wins."""
    worst = next((lvl for lvl in reversed(LEVELS) if (cards["level"] == lvl).any()), None)
    if worst is None:
        return "Learning", "No device has a Trust Score yet (still learning its baseline)."
    names = ", ".join(cards.loc[cards["level"] == worst, "device_name"])
    # Week 13 (P1): a refused baseline is not "no action needed" - the device may have been attacked while learning.
    refused = ", ".join(cards.loc[cards["level"] == "No baseline", "device_name"])
    note = (f" {refused}: no baseline, learning was refused (unusual traffic while learning); an administrator must "
            f"check the device and re-run learning.") if refused else ""
    if worst == "Trusted":
        return worst, ("All scored devices are Trusted." + note) if note else "All scored devices are Trusted. No action needed."
    return worst, f"{names}: {worst}. {ACCESS[worst]}.{note}"


def level_changes(table: pd.DataFrame) -> pd.DataFrame:
    """Every time a device moves to another trust level. The first scored window is compared with the start
    level (score 100 = Trusted), so a drop in the very first window is listed too."""
    t = table.dropna(subset=["new_score"]).sort_values(["device_mac", "window_start"])
    prev = t.groupby("device_mac")["trust_level"].shift().fillna(START_LEVEL)
    ch = t[t["trust_level"] != prev].copy()
    ch["from_level"] = prev[ch.index].astype(str)
    ch["event"] = "Level change"
    ch["detail"] = [f"{a} -> {b}" for a, b in zip(ch["from_level"], ch["trust_level"])]
    return ch


def events(ds: Dataset, devices: list[str] | None = None) -> pd.DataFrame:
    """Event log for the Overview and Alerts pages, newest first: level changes and model anomalies.

    Columns: time, device_name, event, detail, score, trust_level, access_decision, why.
    """
    t = get_scores(ds).table
    # Week 13: list the level that APPLIES (FR-07 policy: latch, hysteresis), the same level the cards show. Before,
    # the log listed the score's own level, so a latched device showed "Blocked -> Quarantined -> ... -> Trusted".
    from .integrations import access_levels      # local import, as in device_cards()
    acc = access_levels(ds)
    if acc is not None and len(acc):
        applied = acc[["device_mac", "window_start", "trust_level", "access_decision"]]
        t = t.drop(columns=["trust_level", "access_decision"]).merge(applied, on=["device_mac", "window_start"], how="left")
    if devices is not None:
        t = t[t["device_name"].isin(devices)]
    an = t[t["anomalous"].fillna(False).astype(bool)].copy()
    an["event"] = "Anomaly"
    an["detail"] = [f"severity {a:.2f} ({src})" for a, src in zip(an["anomaly_score"], an["source"])]
    cols = ["time", "window_start", "device_name", "event", "detail", "new_score", "trust_level",
            "access_decision", "why"]
    out = pd.concat([level_changes(t)[cols], an[cols]], ignore_index=True)
    # same window: show the level change above the anomaly that caused it
    out["order"] = (out["event"] == "Anomaly").astype(int)
    out = out.sort_values(["window_start", "order"], ascending=[False, True]).drop(columns=["order", "window_start"])
    return out.rename(columns={"new_score": "score"}).reset_index(drop=True)


def time_filter(df: pd.DataFrame, start, end, col: str = "time") -> pd.DataFrame:
    """Rows with start <= df[col] <= end (inclusive); None means open-ended."""
    m = pd.Series(True, index=df.index)
    if start is not None:
        m &= df[col] >= start
    if end is not None:
        m &= df[col] <= end
    return df[m]
