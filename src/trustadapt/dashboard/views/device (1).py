import pandas as pd
import streamlit as st

from trustadapt.dashboard import integrations, ui
from trustadapt.dashboard.contract import ML_FEATURES, label
from trustadapt.dashboard.data import alerts, device_status
from trustadapt.dashboard.views.common import device_picker, require_dataset, score_chart

ds = require_dataset()
st.header("Device details")

mac = device_picker(ds)
g = ds.features[ds.features["device_mac"] == mac].set_index("time")
base = ds.baseline.get(mac, {})
last = g.iloc[-1]

scores = integrations.trust_scores(ds)
mine = scores[scores["device_mac"] == mac] if scores is not None else None
st.caption(f"Status: **{device_status(ds, mac)}** · Protocol (dominant flow): "
           f"**{last['app_protocol'] or '-'} / {last['protocol_type'] or '-'}**")
c1, c2, c3, c4 = st.columns(4)
c1.metric("Packet rate (last window)", f"{last['packet_rate_10s']:.1f} pkt/s",
          delta=(f"{last['packet_rate_10s'] - base['mean_packet_rate']:+.1f} vs baseline"
                 if "mean_packet_rate" in base else None),
          delta_color="inverse")
c2.metric("Alert windows", int((alerts(ds)["device_mac"] == mac).sum()))
c3.metric("Model anomalies", int(mine["anomalous"].sum()) if mine is not None else 0)
if mine is not None and mine["new_score"].notna().any():
    cur = mine.sort_values("window_start").iloc[-1]
    c4.metric("Trust score", f"{cur['new_score']:.0f}")
else:
    c4.metric("Trust score", "-", help="No baseline yet")

# FR-10 core UI (Week 11): current level, access and what happened to this device
card = ui.device_cards(ds).set_index("device_mac").loc[mac]
with st.container(border=True):
    left, right = st.columns([1, 2])
    left.markdown(ui.level_badge(card["level"]))
    if card["access"]:
        left.caption(f"Access: {card['access']}")
    if card["last_why"]:
        right.markdown(f"**Last anomaly** {card['last_anomaly']:%H:%M:%S}  \n{card['last_why']}")
    else:
        right.caption("No model anomaly for this device in this capture.")
dev_events = ui.events(ds, devices=[card["device_name"]])
if not dev_events.empty:
    with st.expander(f"Events for this device ({len(dev_events)})", expanded=True):
        st.dataframe(dev_events[["time", "event", "detail", "score", "trust_level", "why"]], hide_index=True,
                     column_config={"time": st.column_config.DatetimeColumn("Time", format="HH:mm:ss"),
                                    "event": "Event", "detail": "Detail",
                                    "score": st.column_config.NumberColumn("Score after", format="%.0f"),
                                    "trust_level": "Level", "why": st.column_config.TextColumn("Why (points lost)", width="large")})

if base:
    with st.expander("Baseline profile (FR-04)"):
        st.write(f"Windows used: {base.get('windows_used')} | complete: {base.get('complete')}")
        st.write("Port whitelist:", ", ".join(map(str, base.get("port_whitelist", []))) or "-")
        st.write("Known destinations:", ", ".join(base.get("known_destinations", [])) or "-")
else:
    st.caption("No baseline JSON loaded for this device - baseline lines are hidden.")

if mine is not None and mine["new_score"].notna().any():
    st.subheader("Trust score over time")
    score_chart(mine, height=220)

st.subheader("Behaviour over time")
chosen = st.multiselect("Features", list(ML_FEATURES), default=["packet_rate_10s", "bytes_sent_rate"],
                        format_func=label)
for feat in chosen:
    chart = pd.DataFrame({"value": g[feat]})
    mean = base.get("ml_mean", {}).get(feat)
    if mean is not None:
        chart["baseline mean"] = mean
    st.markdown(f"**{label(feat)}**")
    st.line_chart(chart, height=200, x_label="")

with st.expander("Raw feature rows"):
    st.dataframe(g.drop(columns=["device_name", "device_type"]))
