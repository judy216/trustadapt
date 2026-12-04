from trustadapt.trust_score.engine import TrustScoreEngine, ML_FEATURES
from trustadapt.trust_score.tuning import simulate


def _engine_scores(severities, start=100.0):
    eng = TrustScoreEngine("t", score=start)
    feats = {n: 3.0 for n in ML_FEATURES}
    base = {n: (0.0, 1.0) for n in ML_FEATURES}
    return [eng.update(feats, base, a)["new_score"] for a in severities]


def test_simulate_matches_engine():
    sev = [0, 0, 0.55, 0.65, 0.62, 0, 0, 0.9, 0.31, 0, 0, 0, 1.0, 0.3, 0.29]
    got = _engine_scores(sev)
    want = simulate(sev)
    assert all(abs(g - w) < 0.01 for g, w in zip(got, want))


def test_week8_example():
    assert round(simulate([0.55, 0.65, 0.62], start=85.0)[-1], 1) == 42.4


def test_lower_p_max_keeps_a_higher_score():
    sev = [0.5, 0.7, 0.6, 0.0, 0.8]
    assert simulate(sev, p_max=20.0)[-1] >= simulate(sev, p_max=30.0)[-1]
    