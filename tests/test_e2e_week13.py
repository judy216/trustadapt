"""Week 13 end-to-end test on the FR-11 lab captures (Integration & Docs, Student 5).

The Week 11 chain, run on each of the nine Week 13 captures:

    pcap -> features (--drop-partial) -> SQLite store -> detector + Trust Score -> access policy -> enforcer (dry-run)
         -> dashboard cards -> explanations saved in the store and displayed

Ground truth is the real attack time (w13_labels.csv), so the check is: every attacked device ends Blocked and
latched, every other device stays Trusted, and the enforcer would move exactly the attacked MACs.
C0 rebuilds the features from the pcaps and needs data/raw/w13_*.pcap (skipped without them).
Run: pytest -q tests/test_e2e_week13.py
"""
import io
from pathlib import Path

import pandas as pd
import pytest

from trustadapt.dashboard import integrations, ui
from trustadapt.dashboard.data import W13_DIR, build_dataset, load_w13
from trustadapt.dashboard.scoring import attach_scores, get_scores
from trustadapt.enforcement.nft import Enforcer
from trustadapt.features.schema import FEATURE_COLUMNS
from trustadapt.scenarios import DEVICES, SCENARIOS, read_labels
from trustadapt.store.explanations import read_explanations, write_explanations
from trustadapt.store.feature_vectors import read_feature_vectors, write_feature_vectors

ROOT = Path(__file__).resolve().parents[1]
HAVE = (W13_DIR / "w13_N0_features.csv").exists()
pytestmark = pytest.mark.skipif(not HAVE, reason="Week 13 data not in data/processed/w13")
SIDS = [s.sid for s in SCENARIOS]


def _attacked(sid):
    return {r["device_mac"].lower() for r in read_labels(W13_DIR / "w13_labels.csv") if r["scenario"] == sid}


@pytest.fixture(scope="module")
def db(tmp_path_factory):
    path = tmp_path_factory.mktemp("w13") / "trustadapt.db"
    for sid in SIDS:
        write_feature_vectors(path, pd.read_csv(W13_DIR / f"w13_{sid}_features.csv", keep_default_na=False,
                                                na_values=[])[FEATURE_COLUMNS], f"w13_{sid}")
    return path


_ds = {}


def ds(sid):
    if sid not in _ds:
        _ds[sid] = attach_scores(load_w13(sid))
    return _ds[sid]


@pytest.mark.parametrize("sid", SIDS)
def test_c0_features_rebuild_from_the_pcap(sid, tmp_path):
    """The committed features come from the pcap and the current code (same check as features/reproduce.py)."""
    pcaps = sorted((ROOT / "data/raw").glob(f"w13_{sid}_*.pcap"))
    if not pcaps:
        pytest.skip("pcap not in data/raw (kept off GitHub)")
    from trustadapt.features.extract import build_features, extract_flows, load_devices
    import json
    s = next(x for x in SCENARIOS if x.sid == sid)
    base = None if s.own_baseline else json.loads((W13_DIR / "w13_N0_baseline.json").read_text())
    table, _ = build_features(extract_flows(pcaps[-1]), load_devices(ROOT / "lab/devices.csv"), base, drop_partial=True)
    old = pd.read_csv(W13_DIR / f"w13_{sid}_features.csv", keep_default_na=False, na_values=[])
    new = pd.read_csv(io.StringIO(table[FEATURE_COLUMNS].to_csv(index=False)), keep_default_na=False, na_values=[])
    pd.testing.assert_frame_equal(new, old[FEATURE_COLUMNS], check_dtype=False, rtol=1e-9)


@pytest.mark.parametrize("sid", SIDS)
def test_c1_store_path_equals_csv_path(sid, db):
    via = build_dataset(read_feature_vectors(db, capture=f"w13_{sid}"), None, None, source="store",
                        baseline_features=ds(sid).baseline_features)
    via.devices, via.baseline = ds(sid).devices, ds(sid).baseline
    cols = ["device_mac", "window_start", "new_score", "anomaly_score", "trust_level"]
    a = get_scores(ds(sid)).table[cols].sort_values(cols[:2]).reset_index(drop=True)
    b = get_scores(attach_scores(via)).table[cols].sort_values(cols[:2]).reset_index(drop=True)
    pd.testing.assert_frame_equal(a, b, check_dtype=False)


@pytest.mark.parametrize("sid", SIDS)
def test_c2_final_levels_follow_the_labels(sid):
    attacked = _attacked(sid)
    acc = integrations.access_levels(ds(sid))
    last = acc.sort_values("window_start").groupby("device_mac").tail(1).set_index("device_mac")
    scored = set(get_scores(ds(sid)).table.dropna(subset=["new_score"]).device_mac.str.lower())
    for mac, row in last.iterrows():
        if mac.lower() in attacked:
            assert row.trust_level == "Blocked" and row.reason == "latched", (sid, mac)
        else:
            assert row.trust_level == "Trusted", (sid, mac, row.trust_level)
    if sid == "P1":                                  # the attacked sensor has no baseline, so no level at all
        assert DEVICES["sensor-01"] not in scored


@pytest.mark.parametrize("sid", SIDS)
def test_c3_enforcer_moves_only_attacked_devices(sid):
    enf = Enforcer(apply=False)
    rows = enf.apply_table(integrations.access_levels(ds(sid)))
    moved = {r["device_mac"] for r in rows}
    assert moved == (_attacked(sid) & set(get_scores(ds(sid)).table.dropna(subset=["new_score"]).device_mac.str.lower()))
    assert all(r["enforced"] == 0 for r in rows)
    for mac in moved:
        assert enf.current[mac] == "Blocked" and "add element bridge trustadapt blocked" in [
            r for r in rows if r["device_mac"] == mac][-1]["nft"]


@pytest.mark.parametrize("sid", SIDS)
def test_c4_explanations_saved_and_displayed(sid, tmp_path):
    d = ds(sid)
    exps = list(get_scores(d).explanations.values())
    write_explanations(tmp_path / "x.db", exps, f"w13_{sid}")
    saved = read_explanations(tmp_path / "x.db", capture=f"w13_{sid}").set_index(["device_mac", "window_start"])
    s = d.scores.table
    assert len(saved) == int((s["phase"] == "MONITORING").sum())
    for r in s[s["anomalous"].fillna(False).astype(bool)].itertuples():
        e = integrations.explanations(d, r.device_mac, r.window_start)
        assert e is not None and e.reasons
        assert sum(e.points.values()) == pytest.approx(r.penalty, abs=0.05)
        assert saved.loc[(r.device_mac, r.window_start), "text"] == e.text()
