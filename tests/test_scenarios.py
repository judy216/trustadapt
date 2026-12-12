"""Week 13 (Student 1): test scenarios (FR-11) and the ground-truth rule. Run: pytest -q tests/test_scenarios.py"""
import importlib.util
import subprocess
from pathlib import Path

from trustadapt.scenarios import (DEVICES, SCENARIOS, TAIL_S, WINDOW_S, Attack, Scenario, by_id, check_scenarios,
                                  read_labels, window_label)

ROOT = Path(__file__).resolve().parents[1]
CAM, SENSOR = DEVICES["cam-01"], DEVICES["sensor-01"]


def _runner():
    spec = importlib.util.spec_from_file_location("run_scenarios", ROOT / "lab" / "run_scenarios.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_plan_is_valid():
    assert check_scenarios() == []
    assert len({s.sid for s in SCENARIOS}) == len(SCENARIOS)
    assert by_id("N0").own_baseline and not by_id("N0").attacks
    attacked = {a.device for s in SCENARIOS for a in s.attacks}
    assert attacked == set(DEVICES)                      # every device is attacked in at least one scenario


def test_plan_errors_are_caught():
    bad = (Scenario("X", "too short", 200, "", (Attack(120, "cam-01", "flood", 60),)),
           Scenario("Y", "early", 600, "", (Attack(30, "cam-01", "scan", 30),)),
           Scenario("Z", "bad device", 600, "", (Attack(150, "cam-09", "flood", 60, rate=2),)))
    errs = " ".join(check_scenarios(bad))
    assert "less than 120 s" in errs and "before 120 s" in errs and "unknown device" in errs and "rate" in errs


LABELS = [
    {"device_mac": CAM, "attack": "flood", "start_epoch": 1000.4, "end_epoch": 1060.4},
    {"device_mac": SENSOR, "attack": "scan", "start_epoch": 2000.0, "end_epoch": 2030.0},
]


def test_window_overlapping_an_attack_is_attack():
    assert window_label(CAM, 990, LABELS) == "normal"        # 990-1000 ends before the flood starts (1000.4)
    assert window_label(CAM, 1000, LABELS) == "attack"       # partly covered windows count as attack
    assert window_label(CAM, 1060, LABELS) == "attack"       # ends at 1060.4, inside 1060-1070
    assert window_label(CAM, 1070, LABELS) == "normal"       # a flood has no tail


def test_other_devices_stay_normal():
    assert window_label(DEVICES["therm-01"], 1000, LABELS) == "normal"


def test_scan_tail_is_kept_apart():
    assert window_label(SENSOR, 2020, LABELS) == "attack"
    assert window_label(SENSOR, 2030, LABELS) == "tail"
    assert window_label(SENSOR, 2030 + TAIL_S - WINDOW_S, LABELS) == "tail"
    assert window_label(SENSOR, 2030 + TAIL_S, LABELS) == "normal"


def test_read_labels_and_list(tmp_path, capsys):
    f = tmp_path / "w13_labels.csv"
    f.write_text("scenario,pcap,device,device_mac,attack,rate,hosts,start_epoch,end_epoch\n"
                 f"A1,w13_A1.pcap,cam-01,{CAM},flood,1.0,8,1000.4,1060.4\n")
    assert read_labels(f)[0]["end_epoch"] == 1060.4
    assert _runner().main(["--list"]) == 0
    out = capsys.readouterr().out
    assert "R1" in out and "total about" in out


def test_runner_reads_attack_times(monkeypatch):
    run = _runner()
    monkeypatch.setattr(run, "sh", lambda cmd, **kw: subprocess.CompletedProcess(
        cmd, 0, "ATTACK_START 1000.250\nATTACK_END 1060.300\n", ""))
    out = []
    run.run_attack(Attack(120, "cam-01", "flood", 60), out)
    assert out[0][1:] == (1000.25, 1060.3)
    monkeypatch.setattr(run, "sh", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "", "old image"))
    out = []
    run.run_attack(Attack(120, "cam-01", "flood", 60), out)
    assert isinstance(out[0], str) and "rebuild" in out[0]
