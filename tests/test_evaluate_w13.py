"""Week 13 (Student 2): metric helpers of evaluate_w13. Run: pytest -q tests/test_evaluate_w13.py"""
import math

import pandas as pd

from trustadapt.anomaly.evaluate_w13 import counts, per_attack, ratios

CAM = "02:42:0a:4d:00:11"


def _frame(labels, detected, trust=None):
    n = len(labels)
    return pd.DataFrame({"device_mac": CAM, "window_start": [1000.0 + 10 * i for i in range(n)],
                         "label": labels, "detected": detected, "scored": True,
                         "trust": trust or [100.0] * n})


def test_counts_leave_tail_out():
    sc = _frame(["normal", "attack", "attack", "tail", "normal"], [False, True, False, True, True])
    c = counts(sc)
    assert (c["TP"], c["FN"], c["FP"], c["TN"]) == (1, 1, 1, 1)
    assert c["tail windows"] == 1 and c["tail detected"] == 1


def test_ratios():
    r = ratios({"TP": 8, "FN": 2, "FP": 2, "TN": 88})
    assert r["precision"] == 0.8 and r["recall"] == 0.8 and math.isclose(r["F1"], 0.8)
    assert math.isclose(r["false alarm rate"], 2 / 90)
    assert math.isnan(ratios({"TP": 0, "FN": 0, "FP": 0, "TN": 5})["recall"])


def test_per_attack_delay_and_recovery():
    sc = _frame(["normal", "attack", "attack", "normal", "normal", "normal"],
                [False, False, True, False, False, False], trust=[100, 90, 40, 60, 85, 95])
    lab = [{"device": "cam-01", "device_mac": CAM, "attack": "flood", "rate": "1.0",
            "start_epoch": 1012.0, "end_epoch": 1025.0}]
    a = per_attack(sc, lab)[0]
    assert a["attack windows"] == 2 and a["detected windows"] == 1
    assert a["delay s"] == 18.0                 # first detection is the window 1020-1030
    assert a["lowest score"] == 40.0
    assert a["back to Trusted after s"] == 15.0  # window 1040 is the first one at 80 or more


def test_real_week13_results_are_reproduced():
    """The committed Week 13 data gives the numbers in docs/RESULTS_W13.md."""
    from trustadapt.anomaly.evaluate_w13 import evaluate
    o = evaluate()["overall (all except P1)"]
    assert (o["TP"], o["FN"], o["FP"]) == (49, 0, 10)
