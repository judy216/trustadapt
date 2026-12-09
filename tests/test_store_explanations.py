"""FR-09 'saved' part (Week 12): explanations written to and read from the shared SQLite store."""
import pandas as pd
import pytest

from trustadapt.baseline.baseline_profile import FEATURES
from trustadapt.dashboard import integrations
from trustadapt.dashboard.data import SAMPLE_DIR, SAMPLE_NORMAL, SAMPLE_SCENARIOS, load_sample, real_scenarios
from trustadapt.dashboard.scoring import attach_scores, get_scores
from trustadapt.features.schema import FEATURE_COLUMNS
from trustadapt.store.explanations import main, read_explanations, write_explanations
from trustadapt.store.feature_vectors import read_feature_vectors, write_feature_vectors

ATTACK = list(SAMPLE_SCENARIOS)[1]


@pytest.fixture(scope="module")
def ds():
    return attach_scores(load_sample(ATTACK))


def test_every_score_change_is_saved_as_displayed(ds, tmp_path):
    """FR-09 acceptance: every score change has a saved and displayed text explanation, and they are the same."""
    db = tmp_path / "ta.db"
    exps = list(get_scores(ds).explanations.values())
    assert write_explanations(db, exps, "synthetic_attack") == len(exps)
    saved = read_explanations(db, capture="synthetic_attack")
    scored = get_scores(ds).table.query("phase == 'MONITORING'")
    assert len(saved) == len(scored)
    for r in saved.itertuples():
        shown = integrations.explanations(ds, r.device_mac, r.window_start)
        assert r.text == shown.text()                                   # saved text = displayed text
        assert r.new_score == shown.new_score and r.trust_level == shown.trust_level
        assert r.penalty_split == shown.points
        assert sum(r.penalty_split.values()) == pytest.approx(r.penalty, abs=0.05)
        assert list(r.shap_values) == list(FEATURES)
        assert r.timestamp.endswith("+00:00")


def test_rewrite_replaces_and_keeps_feature_vectors(ds, tmp_path):
    db = tmp_path / "ta.db"
    feats = pd.read_csv(SAMPLE_DIR / SAMPLE_NORMAL)[FEATURE_COLUMNS]
    write_feature_vectors(db, feats, "synthetic_normal")
    exps = list(get_scores(ds).explanations.values())
    write_explanations(db, exps, "synthetic_attack")
    write_explanations(db, exps, "synthetic_attack")                   # same windows again: no duplicates
    assert len(read_explanations(db)) == len(exps)
    assert len(read_feature_vectors(db, capture="synthetic_normal")) == len(feats)   # other table untouched
    one = read_explanations(db, device_mac="02:42:0A:4D:00:11")
    assert len(one) and set(one["device_mac"]) == {"02:42:0a:4d:00:11"}


def test_cli_saves_a_capture(tmp_path):
    db = tmp_path / "ta.db"
    assert main([str(SAMPLE_DIR / SAMPLE_SCENARIOS[ATTACK]), "--normal", str(SAMPLE_DIR / SAMPLE_NORMAL),
                 "--db", str(db)]) == 0
    saved = read_explanations(db)
    assert len(saved) == 216 and saved["capture"].iloc[0] == "synthetic_attack"
    assert saved["text"].str.contains("cam-01").any()                 # device names from devices.csv


@pytest.mark.skipif("Real lab - attack" not in real_scenarios(), reason="real lab captures not in data/processed")
def test_cli_real_attack_capture(tmp_path):
    from trustadapt.dashboard.data import _latest
    db = tmp_path / "ta.db"
    main([str(_latest("attack_*_features.csv")), "--normal", str(_latest("normal_*_features.csv")), "--db", str(db)])
    saved = read_explanations(db)
    assert len(saved) == 219
    lost = saved[saved["penalty"] > 0]
    assert len(lost) == 28 and lost["text"].str.contains("Access now:").all()
