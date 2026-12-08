"""Explanations on the dashboard (FR-09 display, Student 4, Week 12)."""
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from trustadapt.dashboard import integrations, ui
from trustadapt.dashboard.data import SAMPLE_SCENARIOS, load_sample
from trustadapt.dashboard.scoring import attach_scores, get_scores

CAM = "02:42:0a:4d:00:11"
VIEWS = Path(__file__).resolve().parents[1] / "src/trustadapt/dashboard/views"


@pytest.fixture(scope="module")
def attack():
    return attach_scores(load_sample(list(SAMPLE_SCENARIOS)[1]))


def test_every_scored_window_has_one_explanation(attack):
    t = get_scores(attack).table
    scored = t[t["phase"] == "MONITORING"]
    assert len(get_scores(attack).explanations) == len(scored)
    for _, r in scored.iterrows():
        e = integrations.explanations(attack, r["device_mac"], r["window_start"])
        assert e.new_score == r["new_score"] and e.trust_level == r["trust_level"]
        assert e.points == r["points"] and e.why() == r["why"]


def test_why_column_is_plain_language(attack):
    t = get_scores(attack).table
    why = t.loc[t["anomalous"], "why"]
    assert why.str.len().gt(0).all()
    for bad in ("pkt/s)", "(B/s)", "zscore", "SHAP"):            # Week 11 used 'Packet rate (pkt/s): -9.1'
        assert not why.str.contains(bad, regex=False).any(), bad


def test_scores_unchanged_by_explanations(attack):
    """Explanations only split the penalty; the score must equal old - penalty (clamped) or old + recovery."""
    t = get_scores(attack).table.dropna(subset=["new_score"])
    for _, r in t.iterrows():
        if r["anomalous"]:
            assert r["new_score"] == pytest.approx(max(0.0, r["old_score"] - r["penalty"]), abs=0.01)
            assert sum(r["points"].values()) == pytest.approx(r["penalty"], abs=0.05)
        else:
            assert r["points"] == {}


def test_event_log_carries_the_explanation(attack):
    ev = ui.events(attack)
    an = ev[ev["event"] == "Anomaly"]
    assert len(an) and an["why"].str.contains("normal").all()


def _page(ds):
    at = AppTest.from_file(str(VIEWS / "explain.py"), default_timeout=60)
    at.session_state["ds"] = ds
    return at


def test_page_shows_summary_for_worst_window(attack):
    at = _page(attack)
    at.run()
    at.selectbox(key="explain_device").set_value(CAM).run()
    assert not at.exception
    text = " ".join(m.value for m in at.markdown)
    assert "cam-01" in text and ("trust points" in text or "penalty" in text)
    assert any(m.label == "Points lost" for m in at.metric)
    assert at.toggle(key=f"explain_only_{CAM}").value is True


def test_page_for_device_without_drops(attack):
    at = _page(attack)
    therm = "02:42:0a:4d:00:12"
    at.run()
    at.selectbox(key="explain_device").set_value(therm).run()
    assert not at.exception
    at.toggle(key=f"explain_only_{therm}").set_value(False).run()
    assert not at.exception
