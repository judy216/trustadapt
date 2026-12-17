"""Overview (FR-10 core UI, Week 11): network status, one card per device, events, score over time."""
import pandas as pd
import streamlit as st

from trustadapt.dashboard import integrations, ui
from trustadapt.dashboard.data import device_summary
from trustadapt.dashboard.views.common import require_dataset, score_chart

ds = require_dataset()
st.header("Overview")
st.caption(f"Source: {ds.source}")

cards = ui.device_cards(ds)
scores = integrations.trust_scores(ds)

# ---- 1. Banner: the worst level present decides the colour
level, sentence = ui.headline(cards)
banner = {"Trusted": st.success, "Suspicious": st.warning, "Learning": st.info}.get(level, st.error)
if level == "Trusted" and (cards["level"] == "No baseline").any():   # a refused baseline needs an administrator
    banner = st.warning
banner(sentence, icon=ui.LEVEL_STYLE[level][2])

# ---- 2. Devices per level
health = ui.network_health(cards)
cols = st.columns(len(health))
for col, (lvl, n) in zip(cols, health.items()):
    col.metric(lvl, n, help=f"Score {ui.RANGES[lvl]}: {ui.ACCESS[lvl]}" if lvl in ui.ACCESS
               else "Devices still learning their baseline (no Trust Score yet)")

# ---- 3. One card per device, worst first
st.subheader("Devices")
per_row = 3
for i in range(0, len(cards), per_row):
    for col, (_, c) in zip(st.columns(per_row), cards.iloc[i:i + per_row].iterrows()):
        with col.container(border=True):
            st.markdown(f"**{c['device_name']}** · {c['device_type']}  \n`{c['device_mac']}`")
            st.markdown(ui.level_badge(c["level"]))
            if pd.notna(c["score"]):
                st.metric("Trust score", f"{c['score']:.0f}",
                          delta=None if pd.isna(c["trend"]) or abs(c["trend"]) < 0.05
                          else f"{c['trend']:+.1f} in the last minute")
                st.progress(int(round(c["score"])) / 100)
                st.caption(f"Access: {c['access']}")
                if c["level"] == "Blocked" and float(c["score"]) >= 50:
                    st.warning("Awaiting release — score recovered while Blocked (F1 latch)")
            else:
                st.metric("Trust score", "-")
                if c["level"] == "No baseline":                       # Week 13 (P1): learning was refused, not unfinished
                    st.caption("No baseline: learning was refused because of unusual traffic while learning. "
                               "An administrator must check the device and re-run learning.")
                else:
                    st.caption(f"{c['status']}: no score until the baseline (50 windows) is complete.")
            st.caption(f"Model anomalies: {c['anomalies']} · rule alerts: {c['alert_windows']}")
            if c["last_why"]:
                st.caption(f"Last anomaly {c['last_anomaly']:%H:%M:%S}: {c['last_why']}")

if integrations.access_levels(ds) is not None:
    st.caption("Access levels follow the FR-07 policy (Blocked stays until an administrator releases the device). "
               "Network enforcement (FR-08) runs in dry-run: each change is logged with its nftables commands, "
               "no rule is installed.")

# ---- 4. Score over time + latest events
if scores is not None:
    left, right = st.columns([3, 2])
    with left:
        st.subheader("Trust score over time")
        score_chart(scores)
    with right:
        st.subheader("Latest events")
        ev = ui.events(ds)
        if ev.empty:
            st.success("No level changes and no model anomalies.")
        else:
            st.dataframe(ev.head(8)[["time", "device_name", "event", "detail"]], hide_index=True,
                         column_config={"time": st.column_config.DatetimeColumn("Time", format="HH:mm:ss"),
                                        "device_name": "Device", "event": "Event", "detail": "Detail"})
            st.caption("All events: Alerts page, tab Events.")
else:
    st.info("No Trust Score yet: no device has a baseline (still LEARNING, or the baseline was refused - see Data health).")

# ---- 5. Details kept from Week 9/10
with st.expander("Device table"):
    summary = device_summary(ds).merge(cards[["device_mac", "score", "level"]], on="device_mac")
    st.dataframe(
        summary[["device_name", "device_type", "device_mac", "ip", "status", "score", "level", "windows",
                 "last_seen", "last_packet_rate", "baseline_packet_rate", "alert_windows"]],
        hide_index=True,
        column_config={
            "device_name": "Device", "device_type": "Type", "device_mac": "MAC", "ip": "IP", "status": "Status",
            "score": st.column_config.ProgressColumn("Trust score", min_value=0, max_value=100, format="%.0f"),
            "level": "Level",
            "windows": st.column_config.NumberColumn("Windows", help="10 s windows in this capture"),
            "last_seen": st.column_config.DatetimeColumn("Last traffic", format="HH:mm:ss"),
            "last_packet_rate": st.column_config.NumberColumn("Packet rate now", format="%.1f pkt/s"),
            "baseline_packet_rate": st.column_config.NumberColumn("Baseline rate", format="%.1f pkt/s"),
            "alert_windows": st.column_config.NumberColumn("Alerts"),
        },
    )

with st.expander("Packet rate - all devices"):
    wide = ds.features.pivot_table(index="time", columns="device_name", values="packet_rate_10s")
    st.line_chart(wide, y_label="pkt/s", x_label="")
