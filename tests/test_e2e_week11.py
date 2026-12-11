"""Week 11 end-to-end integration test (Integration & Docs, Student 5).

One chain through every module merged in Week 11, with no step skipped or mocked:

    pcap -> features (FR-03) -> shared SQLite store -> dashboard data feed
         -> detector + Trust Score (FR-05/06) -> access policy (FR-07) -> dashboard cards (FR-10)
         -> explanation (FR-09, Week 12) -> saved in the store and displayed (A9, B4)

Part A runs on synthetic pcaps generated here, so it works on every machine (no lab data needed).
Part B runs the same chain on the real lab captures in data/processed/ and is skipped if they are missing.
Run: pytest -q tests/test_e2e_week11.py
"""
import json

import pandas as pd
import pytest

from trustadapt.dashboard import integrations, ui
from trustadapt.dashboard.data import build_dataset, load_real, real_scenarios
from trustadapt.dashboard.scoring import attach_scores
from trustadapt.features import synth
from trustadapt.features.extract import build_features, extract_flows, load_devices
from trustadapt.features.schema import FEATURE_COLUMNS
from trustadapt.policy import CONTRACT_COLUMNS, LEVEL_BY_NAME
from trustadapt.store.explanations import read_explanations, write_explanations
from trustadapt.store.feature_vectors import list_captures, read_feature_vectors, write_feature_vectors

CAM = "02:42:0a:4d:00:11"                      # cam-01, the attacked device in both the synthetic and the real lab
REAL = "Real lab - attack" in real_scenarios()


def _truth(f: pd.DataFrame) -> pd.Series:
    """Windows the rule-based flags mark as attack (same rule as anomaly/evaluate.py)."""
    return (f["traffic_spike_flag"] + f["unusual_port_flag"] + (f["failed_conn_count"] > 0)) > 0


def _last(df: pd.DataFrame) -> pd.DataFrame:
    return df.sort_values("window_start").groupby("device_mac").tail(1).set_index("device_mac")


def _explained(ds, db, capture):
    """Week 12 (FR-09): every scored window has one explanation; the saved text equals the displayed text."""
    from trustadapt.dashboard.scoring import get_scores
    exps = list(get_scores(ds).explanations.values())
    write_explanations(db, exps, capture)
    saved = read_explanations(db, capture=capture).set_index(["device_mac", "window_start"])
    s = ds.scores.table
    an = s[s["anomalous"]]
    for r in an.itertuples():
        e = integrations.explanations(ds, r.device_mac, r.window_start)
        assert e is not None and e.reasons, (r.device_mac, r.window_start)
        assert sum(e.points.values()) == pytest.approx(r.penalty, abs=0.05)
        assert saved.loc[(r.device_mac, r.window_start), "text"] == e.text()
        assert e.text().splitlines()[-1].startswith("Access now:")
    return an, saved


# --------------------------------------------------------------------------- Part A: synthetic pcap, full chain
@pytest.fixture(scope="module")
def chain(tmp_path_factory):
    d = tmp_path_factory.mktemp("e2e")
    synth.write_devices_csv(d / "devices.csv")
    devices = load_devices(d / "devices.csv")

    # 1. pcap -> features (Student 1). Normal capture learns the baseline; attack capture is scored against it.
    n_tab, n_base = build_features(extract_flows(synth.generate("normal", d / "normal.pcap")), devices)
    a_tab, _ = build_features(extract_flows(synth.generate("attack", d / "attack.pcap")), devices, n_base)
    (d / "baseline.json").write_text(json.dumps(n_base))

    # 2. features -> shared SQLite store -> read back (data feed to the UI, #19)
    db = d / "trustadapt.db"
    write_feature_vectors(db, n_tab, "normal_e2e")
    write_feature_vectors(db, a_tab, "attack_e2e")
    n_db = read_feature_vectors(db, capture="normal_e2e")
    a_db = read_feature_vectors(db, capture="attack_e2e")

    # 3. store -> dashboard dataset -> detector + Trust Score -> access policy -> cards
    ds = attach_scores(build_dataset(a_db, d / "baseline.json", d / "devices.csv", source="e2e",
                                     baseline_features=n_db))
    return dict(db=db, n_tab=n_tab, a_tab=a_tab, n_db=n_db, a_db=a_db, ds=ds,
                scores=ds.scores.table, acc=integrations.access_levels(ds), cards=ui.device_cards(ds))


def test_a1_features_follow_the_schema(chain):
    for tab in (chain["n_tab"], chain["a_tab"]):
        assert list(tab.columns) == FEATURE_COLUMNS
        assert tab["device_mac"].nunique() == 3
        assert not tab.duplicated(["device_mac", "window_start"]).any()


def test_a2_store_round_trip_is_lossless(chain):
    """What the dashboard reads from SQLite is exactly what the pipeline wrote."""
    assert sorted(list_captures(chain["db"])) == ["attack_e2e", "normal_e2e"]   # both synthetic captures start at T0
    for written, read in ((chain["n_tab"], chain["n_db"]), (chain["a_tab"], chain["a_db"])):
        w = written.sort_values(["window_start", "device_mac"]).reset_index(drop=True)
        pd.testing.assert_frame_equal(w, read, check_dtype=False)


def test_a3_every_window_scored_exactly_once(chain):
    s, f = chain["scores"], chain["a_db"]
    assert len(s) == len(f)
    assert not s.duplicated(["device_mac", "window_start"]).any()
    assert s["new_score"].notna().all()                        # external baseline -> no LEARNING windows
    assert s["new_score"].between(0, 100).all()


def test_a4_attack_found_on_the_right_device(chain):
    s = chain["scores"].merge(chain["a_db"][["device_mac", "window_start"]].assign(truth=_truth(chain["a_db"])),
                              on=["device_mac", "window_start"])
    assert s["truth"].any()
    assert (s.loc[s["truth"], "device_mac"] == CAM).all()      # the generator attacks cam-01 only
    assert s.loc[s["truth"], "anomalous"].all()                # every attack window is detected
    assert s.loc[s["device_mac"] == CAM, "new_score"].min() < 20


def test_a5_access_table_matches_the_scores(chain):
    acc, s = chain["acc"], chain["scores"]
    assert list(acc.columns[:len(CONTRACT_COLUMNS)]) == CONTRACT_COLUMNS
    m = acc.merge(s[["device_mac", "window_start", "new_score"]], on=["device_mac", "window_start"])
    assert len(m) == len(acc) == len(s)                        # one access row per scored window
    assert (m["score"] == m["new_score"]).all()                # the policy sees the engine's score unchanged
    assert (acc["enforced"] == 0).all()                        # FR-08 not active yet


def test_a6_policy_never_grants_more_than_the_score(chain):
    """The applied level can be stricter than the score alone (hysteresis, latch), never more open."""
    acc = chain["acc"]
    applied = acc["trust_level"].map(lambda n: LEVEL_BY_NAME[n].rank)
    instant = acc["instant_level"].map(lambda n: LEVEL_BY_NAME[n].rank)
    assert (applied <= instant).all()


def test_a7_blocked_stays_latched(chain):
    """Rule F1: once cam-01 is Blocked it stays Blocked for the rest of the capture (no administrator release)."""
    cam = chain["acc"][chain["acc"]["device_mac"] == CAM].sort_values("window_start")
    first = cam.index[cam["trust_level"] == "Blocked"][0]
    after = cam.loc[first:]
    assert (after["trust_level"] == "Blocked").all()
    assert (after["instant_level"] != "Blocked").any()         # the score did recover: the latch is what holds it


def test_a8_cards_show_the_applied_level(chain):
    cards, last = chain["cards"].set_index("device_mac"), _last(chain["acc"])
    assert len(cards) == 3
    for mac, c in cards.iterrows():
        assert c["level"] == last.loc[mac, "trust_level"]
        assert c["access"] == last.loc[mac, "access_decision"]
    assert cards.loc[CAM, "level"] == "Blocked"
    assert (cards.drop(CAM)["level"] == "Trusted").all()
    level, text = ui.headline(chain["cards"])
    assert level == "Blocked" and "cam-01" in text


# --------------------------------------------------------------------------- Part B: real lab captures
def test_a9_every_anomaly_is_explained_saved_and_displayed(chain):
    """Week 12 extension (Student 5): the chain now ends with the FR-09 explanation, saved in the same store."""
    an, saved = _explained(chain["ds"], chain["db"], "attack_e2e")
    assert len(an) > 0 and len(saved) == int((chain["scores"]["phase"] == "MONITORING").sum())
    assert CAM in set(an["device_mac"])        # attacked camera explained; model false alarms (B9) are explained too


@pytest.fixture(scope="module")
def real(tmp_path_factory):
    db = tmp_path_factory.mktemp("real") / "trustadapt.db"
    n, a = load_real("Real lab - normal"), load_real("Real lab - attack")
    write_feature_vectors(db, n.features[FEATURE_COLUMNS], "normal_real")
    write_feature_vectors(db, a.features[FEATURE_COLUMNS], "attack_real")
    via_store = build_dataset(read_feature_vectors(db, capture="attack_real"), None, None, source="store",
                              baseline_features=read_feature_vectors(db, capture="normal_real"))
    via_store.devices, via_store.baseline = a.devices, a.baseline
    return dict(normal=attach_scores(n), attack=attach_scores(a), store=attach_scores(via_store))


@pytest.mark.skipif(not REAL, reason="real lab captures not in data/processed")
def test_b1_store_path_equals_csv_path(real):
    """Data feed: scoring the real attack capture from SQLite gives exactly the CSV result."""
    cols = ["device_mac", "window_start", "new_score", "anomaly_score", "trust_level"]
    csv = real["attack"].scores.table[cols].sort_values(cols[:2]).reset_index(drop=True)
    sql = real["store"].scores.table[cols].sort_values(cols[:2]).reset_index(drop=True)
    pd.testing.assert_frame_equal(csv, sql, check_dtype=False)


@pytest.mark.skipif(not REAL, reason="real lab captures not in data/processed")
def test_b2_real_attack_end_to_end(real):
    ds = real["attack"]
    s, acc = ds.scores.table, integrations.access_levels(ds)
    truth = ds.features[["device_mac", "window_start"]].assign(truth=_truth(ds.features))
    m = s.merge(truth, on=["device_mac", "window_start"])
    assert int(m["truth"].sum()) == 23 and m.loc[m["truth"], "anomalous"].all()      # 23/23 attack windows found
    assert _last(s).loc[CAM, "new_score"] == pytest.approx(4.0)                        # same as evaluate.py (B10)
    last = _last(acc)
    assert last.loc[CAM, "trust_level"] == "Blocked" and last.loc[CAM, "reason"] == "latched"
    assert (last.drop(CAM)["trust_level"] == "Trusted").all()
    cards = ui.device_cards(ds).set_index("device_mac")
    assert cards.loc[CAM, "level"] == "Blocked"
    assert (cards.drop(CAM)["level"] == "Trusted").all()


@pytest.mark.skipif(not REAL, reason="real lab captures not in data/processed")
def test_b3_real_normal_end_to_end(real):
    ds = real["normal"]
    s, acc = ds.scores.table, integrations.access_levels(ds)
    assert s["new_score"].min() >= 80                         # no device ever leaves Trusted on normal traffic
    assert (acc["trust_level"] == "Trusted").all()
    assert (ui.device_cards(ds)["level"] == "Trusted").all()
    assert ui.headline(ui.device_cards(ds))[0] == "Trusted"


@pytest.mark.skipif(not REAL, reason="real lab captures not in data/processed")
def test_b4_real_attack_explanations(real, tmp_path):
    """Week 12 extension: all 28 anomalous windows of the real attack capture are explained, saved and displayed;
    the flood names data sent first, and the scan names port scanning together with the unusual port (D3)."""
    ds = real["attack"]
    an, saved = _explained(ds, tmp_path / "x.db", "attack_real")
    assert len(an) == 28 and len(saved) == 219
    texts = saved["text"]
    assert texts.str.contains("Data sent was 87.9 KB/s, 41x its normal 2.1 KB/s.", regex=False).any()
    assert texts.str.contains("with an unusual port in the same window, this can indicate port scanning.",
                              regex=False).any()
