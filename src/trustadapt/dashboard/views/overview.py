import streamlit as st

from trustadapt.dashboard import integrations
from trustadapt.dashboard.data import alerts, device_summary
from trustadapt.dashboard.views.common import pending, require_dataset, score_chart

ds = require_dataset()
st.header("Overview")
st.caption(f"Source: {ds.source}")

summary = device_summary(ds)
al = alerts(ds)
f = ds.features
scores = integrations.trust_scores(ds)

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Devices", len(summary))
c2.metric("Monitoring", int((summary["status"] == "MONITORING").sum()),
          help="Devices with a complete baseline (FR-04). Others are still LEARNING.")
c3.metric("Alert windows", len(al), help="Rule-based: 10 s windows with a spike, unusual-port or failed-connection flag")
c4.metric("Model anomalies", int(scores["anomalous"].sum()) if scores is not None else "-",
          help="Windows with severity above 0.3 from the anomaly detector (FR-05)")
c5.metric("Time covered", f"{(f['window_start'].max() - f['window_start'].min() + 10) / 60:.0f} min")

if scores is None:
    st.info("No Trust Score yet: no device has a baseline (still LEARNING, or the baseline was refused - see Data health).")
else:
    last = scores.sort_values("window_start").groupby("device_mac").tail(1).set_index("device_mac")
    summary["trust_score"] = summary["device_mac"].map(last["new_score"])
    summary["trust_level"] = summary["device_mac"].map(last["trust_level"])
if integrations.access_levels(ds) is None:
    pending("Access level (FR-07)", "Student 3")

st.subheader("Devices")
cols = ["device_name", "device_type", "device_mac", "ip", "status"] + \
       (["trust_score", "trust_level"] if scores is not None else []) + \
       ["windows", "last_seen", "last_packet_rate", "baseline_packet_rate", "alert_windows"]
st.dataframe(
    summary[cols],
    hide_index=True,
    column_config={
        "device_name": "Device",
        "device_type": "Type",
        "device_mac": "MAC",
        "ip": "IP",
        "status": "Status",
        "trust_score": st.column_config.ProgressColumn("Trust score", min_value=0, max_value=100, format="%.0f",
                                                       help="Current score of the Trust Score engine (FR-06), 0-100"),
        "trust_level": st.column_config.TextColumn("Level", help="Trusted 80-100, Suspicious 50-79, Quarantined 20-49, Blocked 0-19"),
        "windows": st.column_config.NumberColumn("Windows", help="10 s windows in this capture"),
        "last_seen": st.column_config.DatetimeColumn("Last traffic", format="HH:mm:ss"),
        "last_packet_rate": st.column_config.NumberColumn("Packet rate now", format="%.1f pkt/s"),
        "baseline_packet_rate": st.column_config.NumberColumn("Baseline rate", format="%.1f pkt/s"),
        "alert_windows": st.column_config.NumberColumn("Alerts"),
    },
)

if scores is not None:
    st.subheader("Trust score over time")
    score_chart(scores)

st.subheader("Packet rate - all devices")
wide = f.pivot_table(index="time", columns="device_name", values="packet_rate_10s")
st.line_chart(wide, y_label="pkt/s", x_label="")
