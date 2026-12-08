"""Dashboard x model wiring (Student 4, Week 10): baseline -> detector -> Trust Score -> pages.

Pure pandas for the scoring checks; Streamlit's AppTest runs each page once to catch crashes.
"""
import io
from pathlib import Path

import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

from trustadapt.dashboard import integrations
from trustadapt.dashboard.data import (SAMPLE_DIR, SAMPLE_NORMAL, SAMPLE_SCENARIOS, alerts, build_dataset,
                                       load_real, load_sample, real_scenarios)
from trustadapt.dashboard.scoring import attach_scores, get_scores

NORMAL, ATTACK = list(SAMPLE_SCENARIOS)
CAM = "02:42:0a:4d:00:11"
VIEWS = Path(__file__).resolve().parents[1] / "src/trustadapt/dashboard/views"
PAGES = ["overview", "device", "alerts", "explain", "data_health"]


@pytest.fixture(scope="module")
def normal():
    return attach_scores(load_sample(NORMAL))


@pytest.fixture(scope="module")
def attack():
    return attach_scores(load_sample(ATTACK))


def test_scores_cover_every_window_once(attack):
    t = get_scores(attack).table
    assert len(t) == len(attack.features)
    assert not t.duplicated(["device_mac", "window_start"]).any()
    assert t["new_score"].between(0, 100).all()
    assert set(t["phase"]) == {"MONITORING"}                   # baselines come from the normal capture


def test_normal_sample_every_device_ends_trusted(normal):
    last = get_scores(normal).table.groupby("device_mac").tail(1)
    assert (last["trust_level"] == "Trusted").all()


def test_attack_sample_cam01_degrades_others_stay_trusted(attack):
    t = get_scores(attack).table
    cam = t[t.device_mac == CAM]
    assert cam["new_score"].min() < 20                         # flood drives it to Blocked
    assert cam["anomalous"].sum() >= 18
    others = t[t.device_mac != CAM].groupby("device_mac").tail(1)
    assert (others["trust_level"] == "Trusted").all()


def test_model_finds_the_rule_based_attack_windows(attack):
    rule = alerts(attack)
    t = get_scores(attack).table
    hit = t.merge(rule[["device_mac", "time"]], on=["device_mac", "time"])
    assert hit["anomalous"].mean() >= 0.9


@pytest.mark.skipif(not real_scenarios(), reason="real captures not in this checkout")
def test_real_captures_match_week10_report():
    """docs/ANOMALY_WEEK10.md: 23/23 attack windows, 5/196 false alarms, normal devices end Trusted."""
    ds = attach_scores(load_real("Real lab - attack"))
    f, t = ds.features, ds.scores.table
    truth = ((f.traffic_spike_flag + f.unusual_port_flag + (f.failed_conn_count > 0)) > 0).to_numpy()
    m = t.merge(f[["device_mac", "window_start"]].assign(truth=truth), on=["device_mac", "window_start"])
    assert int((m.anomalous & m.truth).sum()) == int(m.truth.sum()) == 23
    assert int((m.anomalous & ~m.truth).sum()) <= 6
    last = t.groupby("device_mac").tail(1).set_index("device_mac")
    assert last.loc[CAM, "trust_level"] != "Trusted"
    assert (last.drop(CAM)["trust_level"] == "Trusted").all()


def test_short_upload_is_learning_not_scored():
    csv = (SAMPLE_DIR / SAMPLE_NORMAL).read_text().splitlines()
    ds = attach_scores(build_dataset(io.StringIO("\n".join(csv[:31]))))      # 10 windows x 3 devices
    assert set(get_scores(ds).table["phase"]) == {"LEARNING"}
    assert integrations.trust_scores(ds) is None


def test_upload_without_normal_capture_learns_from_own_first_50_windows():
    ds = attach_scores(build_dataset(SAMPLE_DIR / "synthetic_attack_features.csv"))
    res = get_scores(ds)
    assert CAM in res.refused and "refusing" in res.refused[CAM]    # attack inside its own first 50 windows
    t = res.table
    ok = t[t.device_mac != CAM].groupby("device_mac")["phase"].value_counts()
    assert (ok.xs("LEARNING", level="phase") == 50).all()
    assert (ok.xs("MONITORING", level="phase") == 22).all()
    assert set(t[t.device_mac == CAM]["phase"]) == {"NO BASELINE"}


def test_integration_contract(attack):
    t = integrations.trust_scores(attack)
    for col in ("device_mac", "window_start", "new_score", "anomaly_score", "trust_level", "contributions"):
        assert col in t.columns
    acc = integrations.access_levels(attack)                          # Week 11: wired to policy/ (FR-07, #23)
    for col in ("device_mac", "window_start", "trust_level", "access_decision", "enforced"):
        assert col in acc.columns
    # Week 12: FR-09 explanations, one per scored window; None for a window that is not in the capture
    t = t[(t.device_mac == CAM) & t.anomalous]
    e = integrations.explanations(attack, CAM, float(t["window_start"].iloc[0]))
    assert e is not None and e.anomalous and e.reasons
    assert integrations.explanations(attack, CAM, 0.0) is None


@pytest.mark.parametrize("page", PAGES)
def test_pages_render_with_scores(page, attack):
    at = AppTest.from_file(str(VIEWS / f"{page}.py"), default_timeout=60)
    at.session_state["ds"] = attack
    at.run()
    assert not at.exception, at.exception


@pytest.mark.parametrize("page", PAGES)
def test_pages_render_without_scores(page):
    csv = (SAMPLE_DIR / SAMPLE_NORMAL).read_text().splitlines()
    ds = attach_scores(build_dataset(io.StringIO("\n".join(csv[:31]))))
    at = AppTest.from_file(str(VIEWS / f"{page}.py"), default_timeout=60)
    at.session_state["ds"] = ds
    at.run()
    assert not at.exception, at.exception
