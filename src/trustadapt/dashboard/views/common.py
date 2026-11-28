"""Helpers shared by the pages."""
from __future__ import annotations

import altair as alt
import pandas as pd
import streamlit as st

from trustadapt.dashboard.data import Dataset


def require_dataset() -> Dataset:
    ds = st.session_state.get("ds")
    if ds is None:
        st.info("No data loaded. Choose a sample scenario or upload files in the sidebar.")
        st.stop()
    return ds


def device_picker(ds: Dataset, key: str = "device") -> str:
    f = ds.features
    macs = sorted(f["device_mac"].unique())
    names = dict(zip(f["device_mac"], f["device_name"]))
    return st.selectbox("Device", macs, format_func=lambda m: f"{names[m]}  ({m})", key=key)


def pending(component: str, owner: str) -> None:
    st.caption(f":material/hourglass_empty: {component} - pending ({owner})")


def score_chart(table: pd.DataFrame, height: int = 260) -> None:
    """Trust score over time, one line per device; red dots = windows the model called anomalous;
    dashed lines = level borders from TRUST_LEVELS (80 Trusted, 50 Suspicious, 20 Quarantined)."""
    t = table.dropna(subset=["new_score"]).copy()
    t["time"] = t["time"].dt.tz_localize(None)          # show Asia/Riyadh wall-clock time
    x = alt.X("time:T", title=None)
    y = alt.Y("new_score:Q", scale=alt.Scale(domain=[0, 100]), title="Trust score")
    tip = ["device_name", "time", "new_score", "trust_level", "why"]
    line = alt.Chart(t).mark_line().encode(x=x, y=y, color=alt.Color("device_name:N", title="Device"))
    dots = alt.Chart(t[t["anomalous"]]).mark_point(filled=True, size=50, color="#b23a3a").encode(x=x, y=y, tooltip=tip)
    rules = alt.Chart(pd.DataFrame({"y": [80, 50, 20]})).mark_rule(strokeDash=[4, 4], color="#8a8f98").encode(y="y:Q")
    st.altair_chart((line + dots + rules).properties(height=height))
