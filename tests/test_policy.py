"""FR-07 access levels shown in the UI, the policy state machine and the dashboard table (Week 11)."""
import numpy as np
import pandas as pd
import pytest

from trustadapt.policy import (ACCESS_LEVELS, CONTRACT_COLUMNS, DevicePolicy, access_levels_table, legend_table,
                               level_for_score)
from trustadapt.policy import settings
from trustadapt.policy.levels import LEARNING, LEVEL_BY_NAME
from trustadapt.trust_score.engine import RECOVERY_RATE, TRUST_LEVELS, TrustScoreEngine

CAM = "02:42:0a:4d:00:11"


def feed(policy, scores, normal=True, learning=False):
    return [policy.update(s, normal=normal, learning=learning) for s in scores]


def levels(decisions):
    return [d.level.name for d in decisions]


# ---- the levels shown in the UI ---------------------------------------------------------------------------------
def test_levels_come_from_the_engine_table():
    assert [(lv.low, lv.high, lv.name, lv.access) for lv in ACCESS_LEVELS] == TRUST_LEVELS
    assert [lv.rank for lv in ACCESS_LEVELS] == [3, 2, 1, 0]


def test_every_score_maps_to_exactly_one_level_and_agrees_with_the_engine():
    for s in np.round(np.arange(0, 100.01, 0.1), 1):
        lv = level_for_score(float(s))
        assert sum(l.low <= s < l.high + 1 for l in ACCESS_LEVELS) == 1
        assert TrustScoreEngine("x", score=float(s)).trust_level() == (lv.name, lv.access)


def test_boundaries_clipping_and_missing_score():
    expected = {79.5: "Suspicious", 80: "Trusted", 49.5: "Quarantined", 50: "Suspicious", 19.5: "Blocked",
                20: "Quarantined", 0: "Blocked", 100: "Trusted", -5: "Blocked", 120: "Trusted"}
    for score, name in expected.items():
        assert level_for_score(score).name == name
    with pytest.raises(ValueError):
        level_for_score(float("nan"))


def test_ui_definitions_are_complete():
    assert {lv.action for lv in ACCESS_LEVELS} == {"allow_all", "restrict_essential", "isolate_segment", "block_all"}
    assert len({lv.color for lv in ACCESS_LEVELS}) == 4
    for lv in ACCESS_LEVELS:
        assert lv.color.startswith("#") and len(lv.color) == 7
        assert lv.meaning and lv.allowed and lv.blocked and lv.st_color and lv.icon
    assert [lv.name for lv in ACCESS_LEVELS if lv.latched] == ["Blocked"]
    assert LEARNING.name == "Learning"
    legend = legend_table()
    assert list(legend.columns) == ["Level", "Score", "Meaning", "Allowed", "Blocked"]
    assert list(legend.Level) == ["Trusted", "Suspicious", "Quarantined", "Blocked"]
    assert list(legend.Score) == ["80-100", "50-79", "20-49", "0-19"]


# ---- hysteresis (F2) ----------------------------------------------------------------------------------------------
def test_down_is_immediate_and_may_skip_levels():
    p = DevicePolicy()
    assert levels(feed(p, [95, 70])) == ["Trusted", "Suspicious"]
    p = DevicePolicy()
    assert levels(feed(p, [95, 42])) == ["Trusted", "Quarantined"]          # Trusted -> Quarantined in one window


def test_no_flapping_at_a_boundary():
    p = DevicePolicy()
    seq = [79, 81] * 10
    assert set(levels(feed(p, seq))) == {"Suspicious"}                       # 81 never reaches 85


def test_up_needs_three_windows_at_the_threshold():
    p = DevicePolicy()
    d = feed(p, [70, 85, 85, 85])
    assert levels(d) == ["Suspicious", "Suspicious", "Suspicious", "Trusted"]
    assert d[1].reason == "recovering" and d[1].detail == "1/3 windows at 85 or more"
    assert d[3].reason == "recovered" and d[3].changed


def test_one_bad_window_resets_the_count():
    p = DevicePolicy()
    d = feed(p, [70, 85, 85, 84, 85, 85, 85])
    assert levels(d)[:6] == ["Suspicious"] * 6 and levels(d)[6] == "Trusted"


# ---- re-verification (F3) and one level at a time ----------------------------------------------------------------
def test_quarantined_needs_30_normal_windows_then_goes_to_suspicious_not_trusted():
    p = DevicePolicy()
    feed(p, [95, 40], normal=False)
    d = feed(p, [100] * 29)
    assert set(levels(d)) == {"Quarantined"} and d[-1].detail == "29/30 normal windows"
    d30 = p.update(100)
    assert d30.level.name == "Suspicious" and d30.reason == "reverified"      # one level, even with score 100
    assert levels(feed(p, [100, 100, 100]))[-1] == "Trusted"                 # then the F2 rule


def test_an_anomalous_window_restarts_the_verification():
    p = DevicePolicy()
    feed(p, [95, 40], normal=False)
    feed(p, [60] * 20)
    p.update(60, normal=False)                                               # not normal: the run starts again
    d = feed(p, [60] * 29)
    assert set(levels(d)) == {"Quarantined"}
    assert p.update(60).level.name == "Suspicious"


# ---- latch (F1) and release ---------------------------------------------------------------------------------------
def test_blocked_stays_blocked_until_an_administrator_releases_it():
    p = DevicePolicy()
    feed(p, [95, 10], normal=False)
    d = feed(p, [100] * 200)                                                 # score fully recovered
    assert set(levels(d)) == {"Blocked"} and d[-1].awaiting_release and d[-1].reason == "latched"
    assert d[-1].instant.name == "Trusted"                                   # what the score alone would say
    assert p.release() == settings.RELEASE_SCORE == 50.0
    assert p.level.name == "Suspicious"
    assert p.update(50).level.name == "Suspicious"                           # not dropped again: the engine restarts at 50


def test_release_is_only_for_quarantined_or_blocked():
    p = DevicePolicy()
    p.update(95)
    with pytest.raises(ValueError):
        p.release()
    p.update(40, normal=False)
    assert p.release() == 50.0 and p.level.name == "Suspicious"             # an administrator may lift Quarantined too


def test_release_with_the_engine_recovers_normally():
    engine, p = TrustScoreEngine("x", score=0.0), DevicePolicy()
    p.update(0.0, normal=False)
    p.update(0.0, normal=False)
    assert p.level.name == "Blocked"
    engine.score = p.release()
    names = []
    for _ in range(40):                                                      # normal windows: +2 points each
        engine.score = min(100.0, engine.score + RECOVERY_RATE)
        names.append(p.update(engine.score).level.name)
    assert names[0] == "Suspicious" and names[-1] == "Trusted"
    assert names.index("Trusted") == 19                                      # 86 points is reached in window 18; Trusted after 3 windows (18, 19, 20)


# ---- learning (F4) ------------------------------------------------------------------------------------------------
def test_a_learning_device_is_suspicious_with_a_learning_tag():
    p = DevicePolicy()
    d = feed(p, [65, 100, 100], learning=True)
    assert levels(d) == ["Suspicious"] * 3 and all(x.tags == ("Learning",) for x in d)
    assert all(x.reason == "learning" for x in d)
    after = feed(p, [90, 90, 90])                                             # learning over: the normal rules apply
    assert levels(after) == ["Suspicious", "Suspicious", "Trusted"] and after[0].tags == ()


# ---- the table the dashboard reads --------------------------------------------------------------------------------
def _scores(values, mac=CAM, start=1_000_000.0):
    return pd.DataFrame({"device_mac": mac, "window_start": start + 10.0 * np.arange(len(values)), "new_score": values})


def test_table_has_the_contract_columns_and_the_engine_access_text():
    t = access_levels_table(_scores([95, 70, 40, 10, 100]))
    assert list(t.columns[:5]) == CONTRACT_COLUMNS == ["device_mac", "window_start", "trust_level", "access_decision", "enforced"]
    assert list(t.trust_level) == ["Trusted", "Suspicious", "Quarantined", "Blocked", "Blocked"]
    assert [LEVEL_BY_NAME[n].access for n in t.trust_level] == list(t.access_decision)
    assert (t.enforced == 0).all() and settings.ENFORCE is False             # no enforcement exists yet
    assert t.iloc[-1].instant_level == "Trusted" and t.iloc[-1].tags == "Awaiting release"


def test_table_handles_several_devices_unsorted_input_and_the_trust_alias():
    a, b = _scores([95, 40], "aa"), _scores([95, 95], "bb")
    t = access_levels_table(pd.concat([b, a]).rename(columns={"new_score": "trust"}).sample(frac=1, random_state=3))
    assert list(t.device_mac) == ["aa", "aa", "bb", "bb"] and list(t.trust_level) == ["Trusted", "Quarantined", "Trusted", "Trusted"]
    assert list(t.window_start[:2]) == sorted(t.window_start[:2])


def test_table_uses_severity_to_tell_normal_windows_and_the_learning_column():
    s = _scores([95, 40] + [100] * 30)
    s["severity"] = [1.0, 1.0] + [0.0] * 30
    assert access_levels_table(s).trust_level.iloc[-1] == "Suspicious"        # 30 normal windows in a row
    s["severity"] = [1.0, 1.0] + [0.0] * 29 + [0.9]
    assert access_levels_table(s).trust_level.iloc[-1] == "Quarantined"
    s["learning"] = [True] * 32
    t = access_levels_table(s)
    assert set(t.trust_level) == {"Suspicious"} and set(t.tags) == {"Learning"}


def test_table_rejects_bad_input():
    with pytest.raises(ValueError):
        access_levels_table(pd.DataFrame({"device_mac": ["a"], "window_start": [1.0]}))
    with pytest.raises(ValueError):
        access_levels_table(pd.DataFrame({"device_mac": ["a"], "new_score": [50.0]}))
    bad = _scores([50.0, float("nan")])
    with pytest.raises(ValueError):
        access_levels_table(bad)


# ---- on the real captures of 2026-11-19 ---------------------------------------------------------------------------
@pytest.fixture(scope="module")
def real():
    from trustadapt.anomaly.evaluate import ATTACK, NORMAL, run
    if not (NORMAL.exists() and ATTACK.exists()):
        pytest.skip("real captures not present")
    return run(pd.read_csv(NORMAL), pd.read_csv(ATTACK))[2]


def test_real_normal_capture_stays_trusted(real):
    t = access_levels_table(real["normal"])
    assert len(t) == 216 and set(t.trust_level) == {"Trusted"} and (t.reason != "dropped").all()


def test_real_attack_takes_the_camera_to_blocked_in_30_seconds_and_keeps_it_there(real):
    t = access_levels_table(real["attack"])
    cam = t[t.device_mac == CAM].reset_index(drop=True)
    b = cam.index[cam.trust_level == "Blocked"][0]
    assert list(cam.trust_level[b - 3:b + 1]) == ["Trusted", "Suspicious", "Quarantined", "Blocked"]   # 3 windows = 30 s
    assert set(cam.trust_level[b:]) == {"Blocked"}                            # latched until the end of the capture
    assert cam.tags.iloc[-1] == "Awaiting release"


def test_real_attack_capture_other_devices(real):
    t = access_levels_table(real["attack"])
    others = t[t.device_mac != CAM]
    assert len(others) == 146 and set(others.trust_level) == {"Trusted"}      # untouched devices never leave Trusted
