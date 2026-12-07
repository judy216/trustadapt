"""Core dashboard UI (FR-10, Student 4, Week 11): status cards, network health, event log, filters, B10.

The logic is pure pandas (dashboard/ui.py); the pages are rendered once each by Streamlit's AppTest
(skipped when Streamlit is not installed).
"""
from pathlib import Path

import pandas as pd
import pytest

from trustadapt.dashboard import integrations, ui
from trustadapt.dashboard.data import SAMPLE_SCENARIOS, build_dataset, load_real, load_sample, real_scenarios
from trustadapt.dashboard.scoring import attach_scores, get_scores, score_features
from trustadapt.trust_score.engine import TRUST_LEVELS

NORMAL, ATTACK = list(SAMPLE_SCENARIOS)
CAM = "02:42:0a:4d:00:11"
VIEWS = Path(__file__).resolve().parents[1] / "src/trustadapt/dashboard/views"
PAGES = ["overview", "device", "alerts", "explain", "data_health"]
REAL = {"Real lab - normal", "Real lab - attack"} <= set(real_scenarios())


@pytest.fixture(scope="module")
def normal():
    return attach_scores(load_sample(NORMAL))


@pytest.fixture(scope="module")
def attack():
    return attach_scores(load_sample(ATTACK))


def test_levels_come_from_engine():
    leg = ui.level_legend()
    assert list(leg["level"]) == [lvl for _, _, lvl, _ in TRUST_LEVELS]
    assert set(ui.LEVELS) <= set(ui.LEVEL_STYLE)
    assert ui.START_LEVEL == "Trusted"
    assert ui.level_badge("Blocked").startswith(":red[")


def test_cards_one_per_device_worst_first(attack):
    cards = ui.device_cards(attack)
    assert len(cards) == 3 and cards["device_mac"].is_unique
    assert cards.iloc[0]["device_mac"] == CAM                      # attacked camera on top
    # Week 11 (FR-07 wired): score 32 alone is Quarantined, but cam-01 fell to 0 earlier, and Blocked stays latched
    # until an administrator releases the device (policy rule F1), so the card shows Blocked.
    assert cards.iloc[0]["level"] == "Blocked" and cards.iloc[0]["score"] == pytest.approx(32)
    assert (cards.iloc[1:]["level"] == "Trusted").all()
    t = get_scores(attack).table
    last = t.sort_values("window_start").groupby("device_mac").tail(1).set_index("device_mac")
    acc = integrations.access_levels(attack).sort_values("window_start").groupby("device_mac").tail(1)
    acc = acc.set_index("device_mac")
    for _, c in cards.iterrows():          # score = last engine record; level / access = level applied by the policy
        assert c["score"] == pytest.approx(last.loc[c["device_mac"], "new_score"])
        assert c["level"] == acc.loc[c["device_mac"], "trust_level"]
        assert c["access"] == acc.loc[c["device_mac"], "access_decision"]


def test_network_health_and_headline(normal, attack):
    h = ui.network_health(ui.device_cards(normal))
    assert h == {"Trusted": 3, "Suspicious": 0, "Quarantined": 0, "Blocked": 0, "Learning": 0}
    assert ui.headline(ui.device_cards(normal))[0] == "Trusted"
    level, text = ui.headline(ui.device_cards(attack))
    assert level == "Blocked" and "cam-01" in text                 # latched (F1), see the test above


def test_level_changes_follow_the_score(attack):
    ch = ui.level_changes(get_scores(attack).table)
    cam = ch[ch["device_mac"] == CAM].sort_values("window_start")
    assert list(cam["detail"][:3]) == ["Trusted -> Suspicious", "Suspicious -> Quarantined", "Quarantined -> Blocked"]
    for _, r in ch.iterrows():                                       # the new level matches the score
        lo, hi = next((lo, hi) for lo, hi, lvl, _ in TRUST_LEVELS if lvl == r["trust_level"])
        assert lo <= r["new_score"] < hi + 1


def test_events_newest_first_and_complete(attack):
    ev = ui.events(attack)
    t = get_scores(attack).table
    assert (ev["event"] == "Anomaly").sum() == t["anomalous"].sum()
    assert ev["time"].is_monotonic_decreasing
    only_cam = ui.events(attack, devices=["cam-01"])
    assert set(only_cam["device_name"]) == {"cam-01"}


def test_learning_devices_have_no_score():
    ds = attach_scores(build_dataset(load_sample(NORMAL).features.groupby("device_mac").head(30)))
    cards = ui.device_cards(ds)
    assert cards["score"].isna().all() and (cards["level"] == "Learning").all()
    assert ui.network_health(cards)["Learning"] == 3
    assert ui.headline(cards)[0] == "Learning"
    assert ui.events(ds).empty


def test_time_filter_inclusive(attack):
    ev = ui.events(attack)
    t0, t1 = ev["time"].min(), ev["time"].max()
    assert len(ui.time_filter(ev, t0, t1)) == len(ev)
    assert len(ui.time_filter(ev, t1, t1)) == (ev["time"] == t1).sum()
    assert len(ui.time_filter(ev, None, None)) == len(ev)


@pytest.mark.skipif(not REAL, reason="real lab captures not in data/processed")
def test_b10_dashboard_scores_equal_evaluate():
    """B10: the dashboard and anomaly/evaluate.py give the same severity, score and level for every window."""
    from trustadapt.anomaly import evaluate
    n, a = load_real("Real lab - normal").features, load_real("Real lab - attack").features
    _, _, scored = evaluate.run(n, a)
    for scen, feats in (("normal", n), ("attack", a)):
        d = score_features(feats, n).table
        m = d.merge(scored[scen], on=["device_mac", "window_start"], suffixes=("", "_eval"))
        assert len(m) == len(feats)
        assert (m["new_score"] - m["trust"]).abs().max() < 1e-9
        assert (m["anomaly_score"] - m["severity"]).abs().max() < 1e-9
        assert (m["trust_level"] == m["trust_level_eval"]).all()


@pytest.mark.skipif(not REAL, reason="real lab captures not in data/processed")
def test_real_attack_cards():
    cards = ui.device_cards(attach_scores(load_real("Real lab - attack")))
    cam = cards.set_index("device_name").loc["cam-01"]
    assert cam["level"] == "Blocked" and cam["score"] == pytest.approx(4)
    assert (cards[cards["device_name"] != "cam-01"]["level"] == "Trusted").all()


@pytest.mark.parametrize("page", PAGES)
def test_pages_render(page, attack):
    AppTest = pytest.importorskip("streamlit.testing.v1").AppTest
    at = AppTest.from_file(str(VIEWS / f"{page}.py"), default_timeout=60)
    at.session_state["ds"] = attack
    at.run()
    assert not at.exception, at.exception
