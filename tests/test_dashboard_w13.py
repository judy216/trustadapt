"""Week 13 (Student 4): the dashboard on every FR-11 test capture. Run: pytest -q tests/test_dashboard_w13.py

Checks that the dashboard tells the same story as the evaluation: the same Trust Score in every window, the same final
access level per device, an explanation for every anomalous window, and every page rendering without an error.
"""
from pathlib import Path

import pytest

from trustadapt.dashboard import integrations, ui
from trustadapt.dashboard.data import W13_DIR, load_w13, real_scenarios, w13_scenarios
from trustadapt.dashboard.scoring import attach_scores, get_scores

pytestmark = pytest.mark.skipif(not (W13_DIR / "w13_N0_features.csv").exists(), reason="Week 13 data not present")

SIDS = ["N0", "N1", "A1", "A2", "A3", "A4", "A5", "R1", "P1"]
VIEWS = Path(__file__).resolve().parents[1] / "src/trustadapt/dashboard/views"
PAGES = ["overview", "device", "alerts", "explain", "data_health"]
EXPECTED = {   # final card level per device: attacked devices Blocked (latched), all others Trusted
    "N0": {}, "N1": {}, "A1": {"therm-01": "Blocked"}, "A2": {"sensor-01": "Blocked"}, "A3": {"cam-01": "Blocked"},
    "A4": {"cam-01": "Blocked"}, "A5": {"cam-01": "Blocked", "therm-01": "Blocked"}, "R1": {"cam-01": "Blocked"},
    "P1": {"sensor-01": "No baseline"},
}
_cache = {}


def ds(sid):
    if sid not in _cache:
        _cache[sid] = attach_scores(load_w13(sid))
    return _cache[sid]


def test_all_captures_are_listed():
    labels = w13_scenarios()
    assert sorted(labels.values()) == sorted(SIDS)
    assert set(labels) <= set(real_scenarios())


@pytest.mark.parametrize("sid", SIDS)
def test_cards_match_the_evaluation(sid):
    cards = ui.device_cards(ds(sid)).set_index("device_name")["level"].to_dict()
    for name in ("cam-01", "therm-01", "sensor-01"):
        assert cards[name] == EXPECTED[sid].get(name, "Trusted"), (sid, name, cards)


@pytest.mark.parametrize("sid", SIDS)
def test_scores_equal_evaluate_w13(sid):
    from trustadapt.anomaly.evaluate_w13 import evaluate
    ev = evaluate()["_windows"]
    ev = ev[ev.scenario == sid][["device_mac", "window_start", "trust"]]
    t = get_scores(ds(sid)).table.dropna(subset=["new_score"])
    m = t.merge(ev, on=["device_mac", "window_start"])
    assert len(m) == len(t) == len(ev)
    assert (m.new_score - m.trust).abs().max() < 1e-9


@pytest.mark.parametrize("sid", SIDS)
def test_every_anomaly_is_explained(sid):
    t = get_scores(ds(sid)).table
    for r in t[t.anomalous.fillna(False).astype(bool)].itertuples():
        e = integrations.explanations(ds(sid), r.device_mac, r.window_start)
        assert e is not None and e.headline and e.reasons, (sid, r.device_mac, r.window_start)


@pytest.mark.parametrize("sid", SIDS)
@pytest.mark.parametrize("page", PAGES)
def test_pages_render(page, sid):
    AppTest = pytest.importorskip("streamlit.testing.v1").AppTest
    at = AppTest.from_file(str(VIEWS / f"{page}.py"), default_timeout=90)
    at.session_state["ds"] = ds(sid)
    at.run()
    assert not at.exception, at.exception


def test_refused_baseline_is_not_reported_as_fine():
    level, text = ui.headline(ui.device_cards(ds("P1")))
    assert "No action needed" not in text and "sensor-01" in text and "re-run learning" in text
    assert ui.headline(ui.device_cards(ds("N1")))[1].endswith("No action needed.")


def test_event_log_shows_the_applied_level():
    """R1: the latch keeps cam-01 Blocked, so the log must not list it going back up (D5)."""
    ev = ui.events(ds("R1"), devices=["cam-01"])
    changes = ev[ev["event"] == "Level change"]["detail"].tolist()
    assert changes == ["Quarantined -> Blocked", "Suspicious -> Quarantined", "Trusted -> Suspicious"]
    assert (ev[ev["event"] == "Anomaly"]["trust_level"].iloc[:2] == "Blocked").all()   # newest anomalies: still Blocked
