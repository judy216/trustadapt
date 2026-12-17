import streamlit as st

from trustadapt.dashboard import integrations, ui
from trustadapt.dashboard.data import alerts
from trustadapt.dashboard.views.common import require_dataset

ds = require_dataset()
st.header("Alerts")

names = sorted(ds.features["device_name"].unique())
pick = st.multiselect("Devices", names, default=names)
# Options are plain window numbers (seconds); tz-aware timestamps as options were shown in the wrong order.
clock = {int(w): t for w, t in zip(ds.features["window_start"], ds.features["time"])}
wins = sorted(clock)
w0, w1 = st.select_slider("Time range", options=wins, value=(wins[0], wins[-1]),
                          format_func=lambda w: f"{clock[w]:%H:%M:%S}")
start, end = clock[w0], clock[w1]
events_tab, model_tab, rule_tab = st.tabs(["Events", "Model anomalies (FR-05)", "Rule-based (flags)"])

with events_tab:
    st.caption("Trust level changes and model anomalies, newest first. A level change is listed above the "
               "anomaly that caused it.")
    ev = ui.time_filter(ui.events(ds, devices=pick), start, end)
    if ev.empty:
        st.success("No events for the selected devices and time range.")
    else:
        c1, c2 = st.columns(2)
        c1.metric("Level changes", int((ev["event"] == "Level change").sum()))
        c2.metric("Model anomalies", int((ev["event"] == "Anomaly").sum()))
        st.dataframe(ev, hide_index=True, column_config={
            "time": st.column_config.DatetimeColumn("Time", format="HH:mm:ss"), "device_name": "Device",
            "event": "Event", "detail": "Detail", "score": st.column_config.NumberColumn("Score after", format="%.0f"),
            "trust_level": "Level", "access_decision": st.column_config.TextColumn("Access (engine)", width="medium"),
            "why": st.column_config.TextColumn("Why (points lost)", width="large")})
        st.download_button("Download events (CSV)", ev.to_csv(index=False).encode(), "trustadapt_events.csv",

        audit_df = ev[ev["event"] == "Level change"].copy()
        with st.expander(f"Audit log (level changes) ({len(audit_df)})", expanded=False):
            st.caption("FR-08 enforcement runs in dry-run by default; demo uses this audit log + test_enforcement.py.")
            if audit_df.empty:
                st.info("No level changes recorded in the selected range.")
            else:
                st.dataframe(audit_df, hide_index=True, use_container_width=True)
                st.download_button("Download audit log (CSV)", audit_df.to_csv(index=False).encode(), "trustadapt_audit_log.csv", "text/csv")
                           "text/csv", icon=":material/download:")

with model_tab:
    st.caption("Windows the anomaly detector (Isolation Forest + z-scores) rates above severity 0.3. "
               "'Why' lists the features that lost the most Trust Score points.")
    sc = integrations.trust_scores(ds)
    if sc is None:
        st.info("No device has a baseline yet, so there is no model output.")
    else:
        m = ui.time_filter(sc[sc["anomalous"] & sc["device_name"].isin(pick)], start, end)
        m = m.sort_values("time", ascending=False)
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
    al = ui.time_filter(al[al["device_name"].isin(pick)], start, end)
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
