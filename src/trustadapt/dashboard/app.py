"""TrustAdapt dashboard - entry point (Student 4; Week 9 skeleton, Week 11 core UI FR-10).

Run from the repo root:  streamlit run src/trustadapt/dashboard/app.py
The sidebar picks the data source; the loaded Dataset is shared with every page via st.session_state.
"""
from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

# Make `import trustadapt` work when run as `streamlit run src/trustadapt/dashboard/app.py` (no install needed)
SRC = str(Path(__file__).resolve().parents[2])
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from trustadapt.dashboard.data import (SAMPLE_SCENARIOS, DataError, build_dataset, load_real, load_sample,  # noqa: E402
                                       real_scenarios)
from trustadapt.dashboard.scoring import attach_scores  # noqa: E402
from trustadapt.dashboard.ui import level_legend  # noqa: E402

st.set_page_config(page_title="TrustAdapt", page_icon=":material/shield:", layout="wide")



@st.cache_data(show_spinner="Scoring windows (baseline, detector, Trust Score)...")
def _scenario(scenario: str):
    ds = load_sample(scenario) if scenario in SAMPLE_SCENARIOS else load_real(scenario)
    return attach_scores(ds)


@st.cache_data(show_spinner="Scoring windows (baseline, detector, Trust Score)...")
def _uploaded(features: bytes, baseline: bytes | None, devices: bytes | None, normal: bytes | None, name: str):
    import io
    wrap = lambda b: io.BytesIO(b) if b is not None else None  # noqa: E731
    return attach_scores(build_dataset(wrap(features), wrap(baseline), wrap(devices), source=f"Upload: {name}",
                                       baseline_features=wrap(normal)))


with st.sidebar:
    st.title("TrustAdapt")
    st.caption("IoT device behaviour monitoring")
    mode = st.radio("Data source", ["Sample data", "Upload files"], horizontal=True)
    ds = None
    try:
        if mode == "Sample data":
            scenario = st.selectbox("Scenario", list(SAMPLE_SCENARIOS) + list(real_scenarios()))
            ds = _scenario(scenario)
        else:
            f = st.file_uploader("Feature CSV (FR-03)", type="csv")
            b = st.file_uploader("Baseline JSON (optional)", type="json")
            d = st.file_uploader("devices.csv (optional)", type="csv")
            n = st.file_uploader("Normal capture CSV (optional)", type="csv",
                                 help="Baselines are learned from this file. Without it each device learns from its "
                                      "own first 50 windows and those windows are shown as LEARNING.")
            if f is not None:
                ds = _uploaded(f.getvalue(), b.getvalue() if b else None,
                               d.getvalue() if d else None, n.getvalue() if n else None, f.name)
            else:
                st.info("Upload a `*_features.csv` from the extraction pipeline.")
    except DataError as e:
        st.error(str(e))
    except Exception as e:  # malformed file: show it instead of a stack trace
        st.error(f"Could not read the files: {e}")

    # FR-10 (Week 11): reload new captures written to data/processed or the SQLite store by the pipeline
    if st.button("Reload data", icon=":material/refresh:", width="stretch",
                 help="Read the captures again (new windows from the monitoring pipeline) and re-score them."):
        st.cache_data.clear()
        st.rerun()
    with st.expander("Trust levels"):
        for _, row in level_legend().iterrows():
            st.markdown(f"<span style='color:{row['colour']}'>&#9632;</span> **{row['level']}** {row['score']}  \n"
                        f"<small>{row['access']}</small>", unsafe_allow_html=True)

st.session_state["ds"] = ds

pages = [
    st.Page("views/overview.py", title="Overview", icon=":material/dashboard:", default=True),
    st.Page("views/device.py", title="Device details", icon=":material/router:"),
    st.Page("views/alerts.py", title="Alerts", icon=":material/warning:"),
    st.Page("views/explain.py", title="Explanations", icon=":material/psychology:"),
    st.Page("views/data_health.py", title="Data health", icon=":material/fact_check:"),
]
st.navigation(pages).run()
