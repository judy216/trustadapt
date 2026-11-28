import streamlit as st

from trustadapt.dashboard import integrations
from trustadapt.dashboard.data import alerts
from trustadapt.dashboard.views.common import require_dataset

ds = require_dataset()
st.header("Alerts")

names = sorted(ds.features["device_name"].unique())
pick = st.multiselect("Devices", names, default=names)
model_tab, rule_tab = st.tabs(["Model anomalies (FR-05)", "Rule-based (flags)"])

with model_tab:
    st.caption("Windows the anomaly detector (Isolation Forest + z-scores) rates above severity 0.3. "
               "'Why' lists the features that lost the most Trust Score points.")
    sc = integrations.trust_scores(ds)
    if sc is None:
        st.info("No device has a baseline yet, so there is no model output.")
    else:
        m = sc[sc["anomalous"] & sc["device_name"].isin(pick)].sort_values("time", ascending=False)
        if m.empty:
            st.success("No model anomalies for the selected devices.")
        else:
            st.metric("Anomalous windows", len(m))
            st.bar_chart(m.groupby("device_name").size().rename("anomalous windows"), horizontal=True, height=180)
            st.dataframe(
                m[["time", "device_name", "anomaly_score", "source", "why", "new_score", "trust_level", "access_decision"]],
                hide_index=True,
                column_config={
                    "time": st.column_config.DatetimeColumn("Time", format="HH:mm:ss"),
                    "device_name": "Device",
                    "anomaly_score": st.column_config.ProgressColumn("Severity", min_value=0, max_value=1, format="%.2f"),
                    "source": st.column_config.TextColumn("Detected by", help="iforest = unusual combination; zscore = one feature far outside its range"),
                    "why": st.column_config.TextColumn("Why (points lost)", width="large"),
                    "new_score": st.column_config.NumberColumn("Score after", format="%.0f"),
                    "trust_level": "Level",
                    "access_decision": st.column_config.TextColumn("Access (engine)", width="medium"),
                },
            )

with rule_tab:
    st.caption("From the flags in the feature CSV (spike, unusual port, failed connections). Independent of the model.")
    with_new_dst = st.toggle("Include new destinations", value=False,
                             help="Off by default: without a baseline the first window counts every "
                                  "destination as new.")
    al = alerts(ds, include_new_destinations=with_new_dst)
    al = al[al["device_name"].isin(pick)]
    if al.empty:
        st.success("No alerts for the selected devices.")
    else:
        st.metric("Alert windows", len(al))
        st.bar_chart(al.groupby("device_name").size().rename("alert windows"), horizontal=True, height=180)
        st.dataframe(
            al,
            hide_index=True,
            column_config={
                "time": st.column_config.DatetimeColumn("Time", format="HH:mm:ss"),
                "device_name": "Device",
                "device_mac": "MAC",
                "severity": st.column_config.ProgressColumn("Severity", min_value=0, max_value=6, format="%d"),
                "reasons": st.column_config.TextColumn("Why", width="large"),
                "packet_rate_10s": st.column_config.NumberColumn("pkt/s", format="%.1f"),
                "bytes_sent_rate": st.column_config.NumberColumn("B/s sent", format="%.0f"),
                "port_dst": "Dst port",
                "ip_dst": "Dst IP",
            },
        )
