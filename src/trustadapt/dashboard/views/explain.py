import pandas as pd
import streamlit as st

from trustadapt.dashboard import integrations
from trustadapt.dashboard.contract import ML_FEATURES, label, std_floor
from trustadapt.dashboard import ui
from trustadapt.dashboard.views.common import device_picker, pending, require_dataset

ds = require_dataset()
st.header("Explanations")
pending("SHAP explanations (FR-09, Week 12)", "Student 3")
st.caption("Until SHAP is ready this page compares one window with the device baseline. "
           "It is a deviation view, not a model explanation.")

mac = device_picker(ds, key="explain_device")
g = ds.features[ds.features["device_mac"] == mac].reset_index(drop=True)
idx = st.select_slider("Window", options=list(g.index), value=int(g["packet_rate_10s"].idxmax()),
                       format_func=lambda i: g.loc[i, "time"].strftime("%H:%M:%S"))
row = g.loc[idx]

shap = integrations.explanations(ds, mac, float(row["window_start"]))
if shap is not None:
    st.dataframe(shap, hide_index=True)
    st.stop()

base = ds.baseline.get(mac)
if not base:
    st.warning("No baseline for this device - load a baseline JSON to compare.")
    st.stop()

mean, std = base.get("ml_mean", {}), base.get("ml_std", {})
sc = integrations.trust_scores(ds)
rec = None
if sc is not None:
    hit = sc[(sc["device_mac"] == mac) & (sc["window_start"] == row["window_start"])]
    rec = hit.iloc[0] if len(hit) and hit.iloc[0]["phase"] == "MONITORING" else None
penalty = rec["contributions"] if rec is not None else {}
if rec is not None:
    m1, m2, m3 = st.columns(3)
    m1.metric("Trust score after this window", f"{rec['new_score']:.0f}")
    m1.markdown(ui.level_badge(rec["trust_level"]))
    m2.metric("Anomaly severity", f"{rec['anomaly_score']:.2f}")
    m2.markdown(":red[**anomalous**]" if rec["anomalous"] else ":green[**normal**]")
    m3.metric("Points lost", f"{rec['penalty']:.1f}")

rows = []
for feat in ML_FEATURES:
    m, s = mean.get(feat), std.get(feat)
    s = max(s, std_floor(feat, m or 0.0)) if s is not None else None  # same floor as the detector profile (B8)
    z = (row[feat] - m) / s if m is not None and s else None
    rows.append({"feature": label(feat), "value": float(row[feat]), "baseline mean": m,
                 "baseline std (floored)": s, "z-score": z,
                 "points lost": float(penalty.get(feat, 0.0))})
table = pd.DataFrame(rows)
st.dataframe(
    table,
    hide_index=True,
    column_config={
        "value": st.column_config.NumberColumn(format="%.2f"),
        "baseline mean": st.column_config.NumberColumn(format="%.2f"),
        "baseline std (floored)": st.column_config.NumberColumn(format="%.2f"),
        "points lost": st.column_config.NumberColumn(format="%.1f", help="Trust Score points this feature cost in this window (engine contributions)"),
        "z-score": st.column_config.NumberColumn(format="%+.1f", help="(value - mean) / max(std, floor); floor = max(per-feature floor, 5% of |mean|), as in the detector"),
    },
)
