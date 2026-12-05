"""Week 11 data feed tests (Student 1). Run: pytest -q tests/test_data_feed.py"""
import pandas as pd

from trustadapt.features import synth
from trustadapt.features.extract import WINDOW_MS, build_features, extract_flows, full_windows_only, load_devices
from trustadapt.features.validate import cross_check

CAM = "02:42:0a:4d:00:11"
CAM_IP = "10.77.0.11"
T0 = synth.T0


def _pk(times_s):
    t = [x * 1000 for x in times_s]
    return pd.DataFrame({"fi": 0, "t": t, "size": 100, "dir": 0, "window": [int(x // WINDOW_MS) for x in t]})


def test_partial_first_and_last_windows_are_dropped():
    # capture starts at 103 s (inside window 100-110) and stops at 147 s (inside window 140-150)
    kept = full_windows_only(_pk([103, 109, 112, 125, 133, 141, 147]))
    assert sorted(kept["window"].unique()) == [11, 12, 13]


def test_first_window_is_kept_when_capture_starts_on_a_boundary():
    kept = full_windows_only(_pk([110, 115, 125, 131]))
    assert sorted(kept["window"].unique()) == [11, 12]      # last window (130-140) is still cut by the stop


def test_drop_partial_end_to_end_and_validate(tmp_path):
    synth.write_devices_csv(tmp_path / "devices.csv")
    devices = load_devices(tmp_path / "devices.csv")
    b = synth.Builder(7)
    b.normal()
    b.tcp(T0 - 4, CAM, synth.CLOUD_MAC, CAM_IP, "10.77.0.100", 80, up=[100], down=[100])   # capture starts mid-window
    b.write(tmp_path / "cut.pcap")
    flows = extract_flows(tmp_path / "cut.pcap")

    full, _ = build_features(flows, devices)
    trimmed, base = build_features(flows, devices, drop_partial=True)
    assert full["window_start"].min() == T0 - 10
    assert trimmed["window_start"].min() == T0                       # cut first window gone
    assert trimmed["window_start"].max() == full["window_start"].max() - 10   # cut last window gone
    # only cam-01 had a row in the cut first window; every device loses the cut last window
    assert len(trimmed) == len(full) - 1 - trimmed["device_mac"].nunique()
    assert base[CAM]["port_whitelist"]                               # LEARNING still produced a baseline

    errs, _ = cross_check(str(tmp_path / "cut.pcap"), trimmed)       # validate compares the same windows
    assert errs == []


# ---- shared store: capture column and dashboard feed ------------------------------------------------------
import sqlite3

from trustadapt.dashboard import data as dash
from trustadapt.features.schema import FEATURE_COLUMNS
from trustadapt.store.feature_vectors import list_captures, main as store_main, read_feature_vectors, write_feature_vectors

FIX = __import__("pathlib").Path(__file__).resolve().parent / "fixtures"


def _fixture(name):
    return pd.read_csv(FIX / name, keep_default_na=False, na_values=[])[FEATURE_COLUMNS]


def test_two_captures_stay_apart_in_the_store(tmp_path):
    db = tmp_path / "s.db"
    normal, attack = _fixture("synthetic_normal_features.csv"), _fixture("synthetic_attack_features.csv")
    write_feature_vectors(db, normal, "normal_x")
    write_feature_vectors(db, attack, "attack_x")
    write_feature_vectors(db, attack, "attack_x")                       # re-run: no duplicates
    assert set(list_captures(db)) == {"normal_x", "attack_x"}
    assert len(read_feature_vectors(db, capture="attack_x")) == len(attack)
    assert len(read_feature_vectors(db)) == len(normal) + len(attack)
    back = read_feature_vectors(db, capture="normal_x")
    assert list(back.columns) == FEATURE_COLUMNS                         # same layout as the CSV (data contract)
    last = back["window_start"].max()
    assert read_feature_vectors(db, capture="normal_x", since=last).empty  # live polling: nothing newer yet


def test_week10_table_is_upgraded(tmp_path):
    db = tmp_path / "old.db"
    cols = ", ".join(f"{c} TEXT" for c in FEATURE_COLUMNS)
    con = sqlite3.connect(db)
    con.execute(f"CREATE TABLE feature_vectors ({cols}, PRIMARY KEY (device_mac, window_start))")
    con.execute(f"INSERT INTO feature_vectors VALUES ({', '.join('?' * len(FEATURE_COLUMNS))})",
                [1.0, CAM] + ["0"] * (len(FEATURE_COLUMNS) - 2))
    con.commit()
    con.close()
    assert len(read_feature_vectors(db)) == 1                            # old row kept, capture = ""
    assert list_captures(db) == [""]


def test_dashboard_loads_a_capture_from_the_store(tmp_path, monkeypatch):
    db = tmp_path / "s.db"
    (tmp_path / "normal_1_features.csv").write_bytes((FIX / "synthetic_normal_features.csv").read_bytes())
    (tmp_path / "attack_1_features.csv").write_bytes((FIX / "synthetic_attack_features.csv").read_bytes())
    assert store_main([str(tmp_path / "normal_1_features.csv"), str(tmp_path / "attack_1_features.csv"), "--db", str(db)]) == 0
    monkeypatch.setattr(dash, "STORE_DB", db)
    labels = dash.real_scenarios()
    assert "Store - attack_1" in labels and "Store - normal_1" in labels
    ds = dash.load_real("Store - attack_1")
    assert len(ds.features) == len(_fixture("synthetic_attack_features.csv"))
    assert ds.baseline_features is not None and len(ds.baseline_features) == len(_fixture("synthetic_normal_features.csv"))


# ---- B8: the two baseline formats must give the same mean and the same floored std ----------------------
def test_pipeline_json_and_profile_agree_after_floor():
    """Pipeline JSON (ml_mean / ml_std, raw std) and BaselineProfile (mean / std arrays, floored std) describe the same
    50 windows. With the dashboard floor applied to ml_std, both must give identical numbers."""
    import json

    from trustadapt.baseline.baseline_profile import FEATURES, build_baseline
    from trustadapt.dashboard.contract import std_floor

    feats = _fixture("synthetic_normal_features.csv")
    base = json.loads((dash.SAMPLE_DIR / dash.SAMPLE_BASELINE).read_text())
    for mac, rows in feats.groupby("device_mac"):
        prof = build_baseline(mac, rows)
        js = base[mac]
        for i, f in enumerate(FEATURES):
            assert abs(js["ml_mean"][f] - prof.mean[i]) < 1e-9, f
            assert abs(max(js["ml_std"][f], std_floor(f, js["ml_mean"][f])) - prof.std[i]) < 1e-9, f


# ---- B4: regenerate data/processed from the pcaps and compare --------------------------------------------
def test_reproduce_pass_and_fail(tmp_path, monkeypatch):
    import subprocess
    import sys

    from trustadapt.features.reproduce import pcap_info, reproduce

    synth.write_devices_csv(tmp_path / "devices.csv")
    for kind in ("normal", "attack"):
        b = synth.Builder(1 if kind == "normal" else 2)
        b.normal()
        if kind == "attack":
            b.attack()
        b.write(tmp_path / f"{kind}_1.pcap")
    proc = tmp_path / "processed"
    proc.mkdir()
    dev = str(tmp_path / "devices.csv")
    run = [sys.executable, "-m", "trustadapt.features.extract"]
    subprocess.run(run + [str(tmp_path / "normal_1.pcap"), "-o", str(proc / "normal_1_features.csv"), "--devices", dev], check=True)
    subprocess.run(run + [str(tmp_path / "attack_1.pcap"), "-o", str(proc / "attack_1_features.csv"), "--devices", dev,
                          "--baseline-from", str(proc / "normal_1_baseline.json")], check=True)

    assert reproduce(tmp_path / "normal_1.pcap", tmp_path / "attack_1.pcap", proc, dev) == []
    assert pcap_info(tmp_path / "normal_1.pcap")["packets"] > 0

    f = proc / "attack_1_features.csv"                      # tamper with one committed value
    df = pd.read_csv(f, keep_default_na=False, na_values=[])
    df.loc[5, "packet_rate_10s"] += 1
    df.to_csv(f, index=False)
    errs = reproduce(tmp_path / "normal_1.pcap", tmp_path / "attack_1.pcap", proc, dev)
    assert len(errs) == 1 and "attack_1_features.csv" in errs[0]
