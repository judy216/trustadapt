"""FR-09 explanations (Week 12, Student 3): explain/explanation.py."""
import numpy as np
import pandas as pd
import pytest

from trustadapt.baseline.baseline_profile import FEATURES
from trustadapt.explain.explanation import (METHOD_NONE, METHOD_SHAP, METHOD_ZSCORE, build_explanation, compare,
                                            explain_device, fmt, reason_sentence, split_points)
from trustadapt.explain.shap_explainer import DeviceShapExplainer
from trustadapt.trust_score.engine import TrustScoreEngine

from test_explain import ATTACK, MAC, NORMAL, make_baseline


@pytest.fixture(scope="module")
def profile():
    return make_baseline()


@pytest.fixture(scope="module")
def shap_exp(profile):
    return DeviceShapExplainer(profile)


def _record(profile, x, severity, start=100.0):
    eng = TrustScoreEngine(MAC, score=start)
    base = {f: (float(m), float(s)) for f, m, s in zip(FEATURES, profile.mean, profile.std)}
    return eng.update(dict(zip(FEATURES, map(float, x))), base, severity)


def _explain(profile, shap_exp, x, severity, source, start=100.0):
    rec = _record(profile, x, severity, start)
    return build_explanation(device_mac=MAC, device_name="cam-test", window_start=0.0, values=x, profile=profile,
                             shap_row=shap_exp.shap_values(x)[0], base_value=shap_exp.base_value, record=rec,
                             source=source), rec


# ---------------------------------------------------------------- points
@pytest.mark.parametrize("penalty", [30.0, 22.08, 5.42, 0.07, 11.36])
def test_split_points_adds_up_exactly(penalty):
    w = {"a": 0.4512, "b": 0.3011, "c": 0.1477, "d": 0.1, "e": 0.0}
    pts = split_points(penalty, w)
    assert round(sum(pts.values()), 2) == round(penalty, 2)
    assert "e" not in pts and all(v > 0 for v in pts.values())


def test_split_points_nothing_to_split():
    assert split_points(0.0, {"a": 1}) == {} and split_points(10.0, {"a": 0.0}) == {}


# ---------------------------------------------------------------- method follows the detector source
def test_iforest_window_uses_shap_and_points_add_up(profile, shap_exp):
    e, rec = _explain(profile, shap_exp, ATTACK, 0.6, "iforest")
    assert e.method == METHOD_SHAP and e.anomalous
    assert sum(e.points.values()) == pytest.approx(rec["penalty"], abs=0.005)
    # every feature that lost points pushed the model toward anomalous (negative SHAP)
    assert all(e.shap[f] < 0 for f in e.points)
    assert e.reasons[0].feature == max(e.points, key=e.points.get)


def test_zscore_window_uses_engine_split(profile, shap_exp):
    e, rec = _explain(profile, shap_exp, ATTACK, 0.6, "zscore")
    assert e.method == METHOD_ZSCORE
    assert e.points == rec["contributions"]


def test_constant_feature_is_explained_by_rule_not_shap(profile, shap_exp):
    """G1: failed_conn_count is always 0 in the baseline, so SHAP gives it 0; the z-split and the rule sentence
    still name it."""
    x = list(NORMAL)
    x[FEATURES.index("failed_conn_count")] = 592
    e, _ = _explain(profile, shap_exp, x, 1.0, "zscore")
    assert e.shap["failed_conn_count"] == 0.0
    assert e.reasons[0].feature == "failed_conn_count"
    assert e.reasons[0].sentence.startswith("592 connection attempts failed in the last 60 s (normally 0)")


def test_iforest_without_negative_shap_falls_back_to_zscore(profile, shap_exp):
    rec = _record(profile, ATTACK, 0.6)
    e = build_explanation(device_mac=MAC, device_name="cam-test", window_start=0.0, values=ATTACK, profile=profile,
                          shap_row=np.zeros(12), base_value=shap_exp.base_value, record=rec, source="iforest")
    assert e.method == METHOD_ZSCORE and e.details["fallback_to_zscore"] is True
    assert e.points == rec["contributions"]


def test_normal_window_has_no_points_and_says_recovery(profile, shap_exp):
    e, rec = _explain(profile, shap_exp, NORMAL, 0.0, "", start=90.0)
    assert e.method == METHOD_NONE and not e.anomalous and e.points == {} and e.reasons == []
    assert "went up by 2 points (to 92, Trusted)" in e.headline
    e100, _ = _explain(profile, shap_exp, NORMAL, 0.0, "", start=100.0)
    assert "stays at 100" in e100.headline


def test_headline_when_score_hits_zero(profile, shap_exp):
    e, rec = _explain(profile, shap_exp, ATTACK, 1.0, "zscore", start=6.0)
    assert rec["new_score"] == 0.0
    assert "30.0-point penalty" in e.headline and "cannot go below 0 (score 6 → 0, now Blocked)" in e.headline


# ---------------------------------------------------------------- text
def test_text_has_at_most_three_reasons_and_states_access(profile, shap_exp):
    e, rec = _explain(profile, shap_exp, ATTACK, 0.6, "zscore")
    assert 1 <= len(e.reasons) <= 3
    assert e.text().splitlines()[-1] == f"Access now: {rec['access_decision']}."
    assert e.why().count(";") == len(e.reasons) - 1


@pytest.mark.parametrize("feature,v,mean,expected", [
    ("bytes_sent_rate", 87_900, 2_140, "41x its normal 2.1 KB/s"),
    ("packet_rate_10s", 8.0, 6.2, "29% above its normal 6.2 packets/s"),
    ("packet_rate_10s", 1.9, 6.2, "69% below its normal 6.2 packets/s"),
    ("mean_inter_arrival", 0.1, 115, "far below its normal 115 ms"),
    ("failed_conn_count", 44, 0.0, "normally 0"),
    ("packet_rate_10s", 6.2, 6.2, "same as its normal 6.2 packets/s"),
])
def test_compare_wording(feature, v, mean, expected):
    assert compare(feature, v, mean) == expected


def test_number_format_is_readable():
    assert fmt("bytes_sent_rate", 256_000) == "256.0 KB/s"
    assert fmt("bytes_sent_rate", 640) == "640 B/s"
    assert fmt("failed_conn_count", 1184) == "1,184"
    assert fmt("activity_time", 5) == "5 s of 10"
    assert fmt("mean_inter_arrival", 1256.3) == "1,256 ms"
    assert fmt("traffic_spike_flag", 1) == "on"


def test_verb_agreement():
    v = dict(zip(FEATURES, NORMAL))
    assert reason_sentence("connection_count", {**v, "connection_count": 47}, 3.2).startswith("New connections were 47")
    assert reason_sentence("mean_inter_arrival", v, 115).startswith("Time between packets was")


def test_table_lists_all_features_blamed_first(profile, shap_exp):
    e, _ = _explain(profile, shap_exp, ATTACK, 0.6, "zscore")
    t = e.table()
    assert len(t) == 12 and set(t["feature"]) == set(FEATURES)
    assert t["points"].iloc[0] == max(e.points.values())


def test_explain_device_batch_equals_single(profile, shap_exp):
    rows = pd.DataFrame([dict(zip(FEATURES, NORMAL)), dict(zip(FEATURES, ATTACK))])
    rows["window_start"] = [0.0, 10.0]
    recs = [_record(profile, NORMAL, 0.0), _record(profile, ATTACK, 0.6)]
    batch = explain_device(profile, rows, recs, ["", "iforest"], "cam-test", explainer=shap_exp)
    single, _ = _explain(profile, shap_exp, ATTACK, 0.6, "iforest")
    assert batch[1].points == single.points
    assert batch[1].shap == pytest.approx(single.shap)


# ---------------------------------------------------------------- PR #26 review (D2, D3)
def test_d3_scanning_named_only_with_an_unusual_port():
    v = dict(zip(FEATURES, NORMAL))
    with_port = reason_sentence("failed_conn_count", {**v, "failed_conn_count": 44, "unusual_port_flag": 1}, 0.0)
    without = reason_sentence("failed_conn_count", {**v, "failed_conn_count": 44, "unusual_port_flag": 0}, 0.0)
    assert with_port.endswith("with an unusual port in the same window, this can indicate port scanning.")
    assert without.endswith("this can indicate port scanning or a service the device cannot reach.")
    assert "often a sign" not in with_port + without


def test_d2_dashboard_never_shows_the_engine_split():
    """One split per window on screen: the views show the explanation's points, never the engine's contributions."""
    from pathlib import Path
    views = Path(__file__).resolve().parents[1] / "src/trustadapt/dashboard/views"
    for f in views.glob("*.py"):
        assert "contributions" not in f.read_text(), f.name
