"""NFR-04 clarity review of the explanations (Week 12, Student 5): explain/clarity.py."""
import copy

import pytest

from trustadapt.dashboard.data import SAMPLE_SCENARIOS, load_sample
from trustadapt.dashboard.scoring import score_features
from trustadapt.explain.clarity import check_text, compare_weeks, review, week11_rules


@pytest.fixture(scope="module")
def res():
    ds = load_sample(list(SAMPLE_SCENARIOS)[1])
    return score_features(ds.features, ds.baseline_features)


def _anomalous(res):
    return next(e for e in res.explanations.values() if e.anomalous and len(e.reasons) >= 2)


def test_every_explanation_passes_every_rule(res):
    rv = review(res.explanations.values())
    assert (rv["pass_rate"] == 1.0).all(), rv[rv.pass_rate < 1].to_dict("records")
    assert set(rv["rule"]) == {f"C{i}" for i in range(1, 9)}
    assert rv.attrs["max_words_per_sentence"] <= 30


def test_week12_is_clearer_than_week11(res):
    cmp = compare_weeks(res.table, res.explanations).set_index("rule")
    assert cmp.loc["C4", "week11"] == 0.0 and cmp.loc["C4", "week12"] == 1.0     # compared with normal
    assert cmp.loc["C6", "week11"] == 0.0 and cmp.loc["C6", "week12"] == 1.0     # consequence stated


def test_week11_line_fails_the_rules():
    r = week11_rules({"std_packet_size": 3.1, "packet_rate_10s": 2.0})
    assert not r["C1"] and not r["C4"] and not r["C6"]


# ---------------------------------------------------------------- each rule can fail
def test_c1_jargon(res):
    e = copy.deepcopy(_anomalous(res))
    e.reasons[0].sentence = "The SHAP value of packet_rate_10s was -0.4."
    assert not check_text(e)["C1"]


def test_c2_c7_long_text(res):
    e = copy.deepcopy(_anomalous(res))
    e.headline = " ".join(["word"] * 95) + "."
    out = check_text(e)
    assert not out["C2"] and not out["C7"]


def test_c3_too_many_reasons(res):
    e = copy.deepcopy(_anomalous(res))
    e.reasons = e.reasons * 2
    assert not check_text(e)["C3"]


def test_c4_c8_reason_without_normal_or_unit(res):
    e = copy.deepcopy(_anomalous(res))
    e.reasons[0].sentence = "Packet rate was 89.4."
    out = check_text(e)
    assert not out["C4"] and not out["C8"]


def test_c5_raw_numbers(res):
    e = copy.deepcopy(_anomalous(res))
    e.reasons[0].sentence = "Data sent was 87912.45 B/s, far above its normal."
    assert not check_text(e)["C5"]


def test_c6_missing_consequence(res):
    e = copy.deepcopy(_anomalous(res))
    e.headline = f"{e.device_name} had an unusual window."
    assert not check_text(e)["C6"]
