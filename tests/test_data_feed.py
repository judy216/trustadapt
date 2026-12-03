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
