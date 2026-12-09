"""Week 12 validation of the explanations (explain/validate.py).

Student 1: feature values behind explanations (V1-V9).  Student 2: score-to-explanation mapping (M1-M10).
Each check is run on clean data (must PASS) and on deliberately broken explanations (must FAIL), so a check
that can never fail is caught.
"""
import copy
import json

import pandas as pd
import pytest

from trustadapt.dashboard.data import (SAMPLE_DIR, SAMPLE_BASELINE, SAMPLE_NORMAL, SAMPLE_SCENARIOS, load_sample,
                                       real_scenarios)
from trustadapt.dashboard.scoring import score_features
from trustadapt.explain.explanation import METHOD_SHAP, METHOD_ZSCORE
from trustadapt.explain.validate import check_feature_values, check_mapping, run_lab

ATTACK = list(SAMPLE_SCENARIOS)[1]
REAL = "Real lab - attack" in real_scenarios()


@pytest.fixture(scope="module")
def synth():
    ds = load_sample(ATTACK)
    res = score_features(ds.features, ds.baseline_features)
    raw = pd.read_csv(SAMPLE_DIR / SAMPLE_SCENARIOS[ATTACK])
    normal = pd.read_csv(SAMPLE_DIR / SAMPLE_NORMAL)
    base = json.load(open(SAMPLE_DIR / SAMPLE_BASELINE))
    return res, raw, normal, base


def _status(df, check):
    return df.set_index("check").loc[check, "status"]


def _values(synth, exps):
    res, raw, normal, base = synth
    return check_feature_values(exps, raw, normal, base)


def _mapping(synth, exps):
    res = synth[0]
    return check_mapping(exps, res.table, res.profiles)


def _first(exps, method=None):
    return next(i for i, e in enumerate(exps) if e.anomalous and (method is None or e.method == method))


# ---------------------------------------------------------------- clean data passes
def test_synthetic_all_checks_pass(synth):
    exps = list(synth[0].explanations.values())
    out = pd.concat([_values(synth, exps), _mapping(synth, exps)])
    assert set(out["status"]) <= {"PASS", "N/A"}, out[out.status == "FAIL"].to_dict("records")
    assert (out.set_index("check").loc[["V1", "V2", "V3", "V4", "M2", "M3", "M5", "M8", "M10"], "status"]
            == "PASS").all()


@pytest.mark.skipif(not REAL, reason="real lab captures not in data/processed")
def test_real_captures_all_checks_pass():
    runs = run_lab(verbose=False)
    for label, out in runs.items():
        assert not (out["status"] == "FAIL").any(), (label, out[out.status == "FAIL"].to_dict("records"))
    att = runs["Real lab - attack"].set_index("check")
    assert att.loc["V8", "status"] == "PASS" and att.loc["V8", "checked"] > 0     # flags backed by the ports file
    assert att.loc["M7", "checked"] > 0 and att.loc["M6", "checked"] > 0           # both methods exercised


# ---------------------------------------------------------------- broken explanations fail (Student 1)
def test_v1_catches_a_wrong_value(synth):
    exps = copy.deepcopy(list(synth[0].explanations.values()))
    exps[0].values["packet_rate_10s"] += 0.1
    assert _status(_values(synth, exps), "V1") == "FAIL"


def test_v2_v3_catch_a_wrong_normal(synth):
    exps = copy.deepcopy(list(synth[0].explanations.values()))
    exps[0].normal_mean["bytes_sent_rate"] *= 1.01
    exps[1].normal_std["bytes_sent_rate"] = 1.0                 # raw std without the floor (bug B8)
    out = _values(synth, exps)
    assert _status(out, "V2") == "FAIL" and _status(out, "V3") == "FAIL"


def test_v4_catches_a_wrong_z(synth):
    exps = copy.deepcopy(list(synth[0].explanations.values()))
    exps[0].z["activity_time"] *= 2
    assert _status(_values(synth, exps), "V4") == "FAIL"


def test_v5_catches_an_impossible_value(synth):
    res, raw, normal, base = synth
    bad = raw.copy()
    bad.loc[0, "activity_time"] = 12                            # more than 10 s in a 10 s window
    exps = list(res.explanations.values())
    assert _status(check_feature_values(exps, bad, normal, base), "V5") == "FAIL"


def test_v6_v7_catch_wrong_sentences(synth):
    exps = copy.deepcopy(list(synth[0].explanations.values()))
    i = _first(exps)
    r = exps[i].reasons[0]
    r.sentence = r.sentence.replace("x its normal", "% below its normal").replace("above", "below")
    exps[i].reasons[-1].sentence = "Something happened."
    out = _values(synth, exps)
    assert _status(out, "V6") == "FAIL" and _status(out, "V7") == "FAIL"


def test_v8_catches_a_flag_without_port_evidence(synth):
    res, raw, normal, base = synth
    exps = list(res.explanations.values())
    e = exps[0]
    bad = raw.copy()
    bad.loc[(bad.device_mac.str.lower() == e.device_mac) & (bad.window_start == e.window_start),
            "unusual_port_flag"] = 1
    ports = pd.DataFrame({"window_start": [e.window_start], "device_mac": [e.device_mac], "port_dst": [1883],
                          "outside_whitelist": [0]})
    exps2 = copy.deepcopy(exps)
    exps2[0].values["unusual_port_flag"] = 1.0
    assert _status(check_feature_values(exps2, bad, normal, base, ports), "V8") == "FAIL"


# ---------------------------------------------------------------- broken explanations fail (Student 2)
def test_m2_catches_points_that_do_not_add_up(synth):
    exps = copy.deepcopy(list(synth[0].explanations.values()))
    i = _first(exps)
    f = next(iter(exps[i].points))
    exps[i].points[f] += 1.0
    assert _status(_mapping(synth, exps), "M2") == "FAIL"


def test_m1_catches_a_missing_explanation(synth):
    exps = list(synth[0].explanations.values())[1:]
    assert _status(_mapping(synth, exps), "M1") == "FAIL"


def test_m5_m6_catch_the_wrong_method(synth):
    exps = copy.deepcopy(list(synth[0].explanations.values()))
    i = _first(exps, METHOD_ZSCORE)
    exps[i].method = METHOD_SHAP
    j = _first(exps[i + 1:], METHOD_ZSCORE) + i + 1
    k = next(iter(exps[j].points))
    exps[j].points = {**exps[j].points, k: exps[j].points[k] - 0.5, "activity_time": 0.5}
    out = _mapping(synth, exps)
    assert _status(out, "M5") == "FAIL" and _status(out, "M6") == "FAIL"


def test_m7_catches_shap_points_on_a_feature_shap_did_not_blame(synth):
    exps = copy.deepcopy(list(synth[0].explanations.values()))
    i = _first(exps, METHOD_SHAP)
    pos = next(f for f, v in exps[i].shap.items() if v >= 0)
    f0 = next(iter(exps[i].points))
    exps[i].points = {**exps[i].points, f0: exps[i].points[f0] - 0.3, pos: 0.3}
    assert _status(_mapping(synth, exps), "M7") == "FAIL"


def test_m8_catches_shap_that_does_not_add_up(synth):
    exps = copy.deepcopy(list(synth[0].explanations.values()))
    exps[0].shap["packet_rate_10s"] += 0.05
    assert _status(_mapping(synth, exps), "M8") == "FAIL"


def test_m9_m10_catch_wrong_order_and_headline(synth):
    exps = copy.deepcopy(list(synth[0].explanations.values()))
    i = _first(exps)
    exps[i].reasons = list(reversed(exps[i].reasons)) if len(exps[i].reasons) > 1 else exps[i].reasons * 4
    exps[i].headline = exps[i].headline.replace(exps[i].trust_level, "Trusted" if exps[i].trust_level != "Trusted"
                                                else "Blocked")
    out = _mapping(synth, exps)
    assert _status(out, "M9") == "FAIL" and _status(out, "M10") == "FAIL"


def test_v9_catches_a_spike_flag_that_does_not_match_the_threshold(synth):
    res, raw, normal, base = synth
    e = next(iter(res.explanations.values()))
    mac = next(k for k in base if k.lower() == e.device_mac)
    base2 = {**base, mac: {**base[mac], "spike_threshold": 0.0}}     # every window with traffic is now a spike
    assert _status(check_feature_values(list(res.explanations.values()), raw, normal, base2), "V9") == "FAIL"


def test_m3_catches_a_wrong_score_change(synth):
    res = synth[0]
    t = res.table.copy()
    i = t.index[t["anomalous"]][0]
    t.at[i, "new_score"] = t.at[i, "new_score"] + 5                  # score that does not follow the engine rule
    assert _status(check_mapping(list(res.explanations.values()), t, res.profiles), "M3") == "FAIL"


def test_m4_catches_reasons_on_a_normal_window(synth):
    exps = copy.deepcopy(list(synth[0].explanations.values()))
    i = next(i for i, e in enumerate(exps) if not e.anomalous)
    j = _first(exps)
    exps[i].reasons = exps[j].reasons
    assert _status(_mapping(synth, exps), "M4") == "FAIL"
