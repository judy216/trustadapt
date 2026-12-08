"""Explanations page (FR-09 display, Student 4, Week 12).

Why did a device's trust score change in one 10 s window? The text, the reasons and the points come from
integrations.explanations() (explain/explanation.py); this page only lays them out:
  1. a plain-language summary (headline, up to 3 reasons, access),
  2. a bar chart of the points each feature cost (they add up to the score change),
  3. "How this was decided": which detector decided and the SHAP chart, for readers who want the model view,
  4. all 12 features in a table.
"""
import altair as alt
import pandas as pd
import streamlit as st

from trustadapt.dashboard import integrations, ui
from trustadapt.dashboard.views.common import device_picker, require_dataset
from trustadapt.explain.explanation import METHOD_SHAP, METHOD_ZSCORE

ds = require_dataset()
st.header("Explanations")
st.caption("Why a device's trust score changed in one 10-second window (FR-09).")

mac = device_picker(ds, key="explain_device")
name = ds.features.loc[ds.features["device_mac"] == mac, "device_name"].iloc[0]
sc = integrations.trust_scores(ds)
if sc is None:
    st.info("No device has a trust score yet (each device first learns its normal behaviour, about 8 minutes).")
    st.stop()
mine = sc[(sc["device_mac"] == mac) & (sc["phase"] == "MONITORING")].sort_values("window_start")
if mine.empty:
    state = sc.loc[sc["device_mac"] == mac, "trust_level"]
    st.info(f"{name} has no trust score in this capture ({state.iloc[0] if len(state) else 'no data'}), "
            "so there is nothing to explain yet.")
    st.stop()

# ---------------------------------------------------------------- window picker
lost = mine[mine["anomalous"]]
only = st.toggle(f"Only windows where the score dropped ({len(lost)})", value=len(lost) > 0,
                 disabled=len(lost) == 0, key=f"explain_only_{mac}")
opts = lost if only and len(lost) else mine
clock = dict(zip(opts["window_start"], opts["time"]))
drop = dict(zip(opts["window_start"], opts["penalty"]))
default = float(opts.loc[opts["penalty"].idxmax(), "window_start"]) if opts["penalty"].max() > 0 \
    else float(opts["window_start"].iloc[-1])
ws = st.select_slider("Window", options=list(clock), value=default, key=f"explain_window_{mac}",
                      format_func=lambda w: f"{clock[w]:%H:%M:%S}" + (f" (-{drop[w]:.1f})" if drop[w] > 0 else ""))
e = integrations.explanations(ds, mac, ws)
if e is None:                                   # cannot happen for a MONITORING row; kept as a guard
    st.warning("No explanation for this window.")
    st.stop()

# ---------------------------------------------------------------- 1. summary
applied = None
acc = integrations.access_levels(ds)
if acc is not None:
    hit = acc[(acc["device_mac"] == mac) & (acc["window_start"] == ws)]
    applied = hit.iloc[0] if len(hit) else None
level = applied["trust_level"] if applied is not None else e.trust_level

with st.container(border=True):
    st.markdown(ui.level_badge(level))
    st.markdown(e.headline)
    if e.reasons:
        st.markdown("\n".join(f"- {r.sentence}" for r in e.reasons))
    if applied is not None and applied["trust_level"] != e.trust_level:
        st.markdown(f":red[**Policy:** {applied['trust_level']} — {applied['detail']}.]")
    if e.anomalous or (applied is not None and applied["trust_level"] != e.trust_level):
        st.caption(f"Access now: {applied['access_decision'] if applied is not None else e.access}")

m1, m2, m3 = st.columns(3)
m1.metric("Trust score", f"{e.new_score:.0f}", delta=f"{e.new_score - e.old_score:+.1f}" if e.new_score != e.old_score
          else None, help="Score after this window; the change is shown below it.")
m2.metric("Points lost", f"{e.penalty:.1f}", help="Penalty of this window. The bars below add up to it.")
m3.metric("Detected by", {METHOD_SHAP: "Unusual pattern", METHOD_ZSCORE: "Value out of range"}.get(e.method, "-"),
          help="Unusual pattern: the model (Isolation Forest) found an unusual combination of values.\n\n"
               "Value out of range: one value was far outside this device's normal range (z-score check).")

# ---------------------------------------------------------------- 2. points chart
if e.points:
    st.subheader("What cost the points")
    t = e.table()
    pts = t[t["points"] > 0].copy()
    pts["normal"] = [f"{m:,.1f}" for m in pts["normal_mean"]]
    colour = ui.LEVEL_STYLE.get(level, ui.LEVEL_STYLE["Suspicious"])[1]
    bars = alt.Chart(pts).mark_bar(color=colour).encode(
        x=alt.X("points:Q", title="Trust score points lost"),
        y=alt.Y("name:N", sort="-x", title=None, axis=alt.Axis(labelLimit=260)),
        tooltip=[alt.Tooltip("name:N", title="Feature"), alt.Tooltip("shown:N", title="This window"),
                 alt.Tooltip("normal:N", title="Normal (mean)"), alt.Tooltip("points:Q", title="Points", format=".2f")])
    labels = bars.mark_text(align="left", dx=3, color="#444").encode(text=alt.Text("points:Q", format=".1f"))
    st.altair_chart((bars + labels).properties(height=max(60, 34 * len(pts))))
    st.caption(f"The bars add up to {sum(e.points.values()):.1f} points, the penalty of this window.")
else:
    st.success("No points lost in this window: every value was close to this device's normal behaviour.")

# ---------------------------------------------------------------- 3. how it was decided
with st.expander("How this was decided"):
    if e.method == METHOD_SHAP:
        st.markdown("The **Isolation Forest** model found this window unusual. **SHAP** shows how much each feature "
                    "pushed the model toward *unusual* (red) or *normal* (grey); the points were split by the red part.")
    elif e.method == METHOD_ZSCORE:
        st.markdown("One or more values were **far outside** this device's normal range (z-score check). The points "
                    "were split by how far each value was from normal. SHAP is shown for reference only: the model "
                    "cannot see features that never changed while it learned (flags, failed connections).")
    else:
        st.markdown("No detector flagged this window, so the score recovered. SHAP is shown for reference.")
    sh = e.table()[["name", "shap_value"]].copy()
    sh["direction"] = ["toward unusual" if v < 0 else "toward normal" for v in sh["shap_value"]]
    sh = sh[sh["shap_value"].abs() > 1e-9]
    if len(sh):
        st.altair_chart(alt.Chart(sh).mark_bar().encode(
            x=alt.X("shap_value:Q", title="SHAP value (path length; negative = toward unusual)"),
            y=alt.Y("name:N", sort="x", title=None, axis=alt.Axis(labelLimit=260, labelOverlap=False)),
            color=alt.Color("direction:N", scale=alt.Scale(domain=["toward unusual", "toward normal"],
                                                           range=["#b23a3a", "#9aa0a6"]), legend=None),
            tooltip=["name", alt.Tooltip("shap_value:Q", format="+.3f")]).properties(height=36 * len(sh) + 20))
    else:
        st.caption("SHAP is 0 for every feature in this window.")
    d = e.details
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Severity A", f"{e.severity:.2f}", help="Anomaly severity from the detector; above 0.30 = anomalous.")
    c2.metric("Largest |z|", f"{d['max_abs_z']:.1f}", help=f"Alarm above {d['z_threshold']:.1f}.")
    c3.metric("Model score", f"{d.get('if_score', float('nan')):.3f}",
              help=f"Isolation Forest decision_function; unusual below {d['if_threshold']:.3f}.")
    c4.metric("SHAP base value", f"{d['base_value']:.2f}", help="Expected path length of a normal window.")
    if d.get("fallback_to_zscore"):
        st.caption("The model decided, but SHAP blamed no feature, so the points use the z-score split.")

# ---------------------------------------------------------------- 4. all features
with st.expander("All 12 features"):
    st.dataframe(
        e.table()[["name", "shown", "normal_mean", "normal_std", "z", "shap_value", "shap_share", "points"]],
        hide_index=True,
        column_config={
            "name": "Feature", "shown": "This window",
            "normal_mean": st.column_config.NumberColumn("Normal (mean)", format="%.2f"),
            "normal_std": st.column_config.NumberColumn("Normal variation (std)", format="%.2f",
                                                        help="Floored as in the detector profile (B8)."),
            "z": st.column_config.NumberColumn("z-score", format="%+.1f"),
            "shap_value": st.column_config.NumberColumn("SHAP", format="%+.3f"),
            "shap_share": st.column_config.ProgressColumn("SHAP share", min_value=0, max_value=1, format="%.2f",
                                                          help="Share of the push toward unusual (negative SHAP only)."),
            "points": st.column_config.NumberColumn("Points lost", format="%.2f"),
        })
