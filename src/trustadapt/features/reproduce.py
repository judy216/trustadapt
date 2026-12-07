"""Check that the committed CSV / JSON files come from the pcaps and the current code (bug B4).

The pcaps are not in the repository (data/raw/ is ignored), so the team could not regenerate
data/processed/ and had to trust the author. This script re-runs the pipeline on the two pcaps into a
temporary folder, with the same settings as scripts/run_pipeline.sh, and compares every output file with
the committed one. It also prints the SHA-256 and packet count of each pcap, so CAPTURE_LOG.md can record
which exact file the data came from.

    python -m trustadapt.features.reproduce data/raw/normal_20261119_024550.pcap data/raw/attack_20261119_030826.pcap

Exit code 0 = every file matches (PASS), 1 = at least one difference (FAIL).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import pandas as pd
from scapy.all import PcapReader

RTOL = 1e-9          # floats written to CSV can differ in the last digit between platforms


def pcap_info(path: Path) -> dict:
    """SHA-256, size and packet count of one capture file."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    with PcapReader(str(path)) as rd:
        packets = sum(1 for _ in rd)
    return {"file": path.name, "sha256": h.hexdigest(), "bytes": path.stat().st_size, "packets": packets}


def _extract(pcap: Path, out_csv: Path, devices: str, baseline: Path | None) -> None:
    cmd = [sys.executable, "-m", "trustadapt.features.extract", str(pcap), "-o", str(out_csv), "--devices", devices]
    if baseline:
        cmd += ["--baseline-from", str(baseline)]
    subprocess.run(cmd, check=True)


def compare_csv(new: Path, old: Path) -> list[str]:
    if not old.exists():
        return [f"{old} is not committed"]
    a = pd.read_csv(new, keep_default_na=False, na_values=[])
    b = pd.read_csv(old, keep_default_na=False, na_values=[])
    if list(a.columns) != list(b.columns):
        return [f"{old.name}: columns differ"]
    if len(a) != len(b):
        return [f"{old.name}: {len(a)} rows regenerated, {len(b)} committed"]
    try:
        pd.testing.assert_frame_equal(a, b, check_dtype=False, rtol=RTOL, atol=0)
    except AssertionError as e:
        return [f"{old.name}: {str(e).splitlines()[0]} {' '.join(str(e).split()[-12:])}"]
    return []


def _json_equal(a, b) -> bool:
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return abs(a - b) <= RTOL * max(1.0, abs(a), abs(b))
    return a == b


def compare_json(new: Path, old: Path) -> list[str]:
    if not old.exists():
        return [f"{old} is not committed"]
    a, b = json.loads(new.read_text()), json.loads(old.read_text())
    bad = [mac for mac in sorted(set(a) | set(b)) if not _json_equal(a.get(mac), b.get(mac))]
    return [f"{old.name}: baseline differs for {', '.join(bad)}"] if bad else []


def reproduce(normal: Path, attack: Path, processed: Path, devices: str) -> list[str]:
    """Re-run the pipeline and return the list of differences (empty = PASS)."""
    errors: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        n_csv, a_csv = tmp / f"{normal.stem}_features.csv", tmp / f"{attack.stem}_features.csv"
        _extract(normal, n_csv, devices, None)
        # the attack capture uses the committed baseline, exactly as run_pipeline.sh was run
        _extract(attack, a_csv, devices, processed / f"{normal.stem}_baseline.json")
        for stem in (normal.stem, attack.stem):
            for suffix in ("_features.csv", "_ports.csv"):
                errors += compare_csv(tmp / f"{stem}{suffix}", processed / f"{stem}{suffix}")
        errors += compare_json(tmp / f"{normal.stem}_baseline.json", processed / f"{normal.stem}_baseline.json")
    return errors


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Re-run the pipeline on the pcaps and compare with data/processed/ (B4)")
    ap.add_argument("normal", type=Path, help="normal capture (.pcap)")
    ap.add_argument("attack", type=Path, help="attack capture (.pcap)")
    ap.add_argument("--processed", type=Path, default=Path("data/processed"), help="committed outputs to compare with")
    ap.add_argument("--devices", default="lab/devices.csv")
    a = ap.parse_args(argv)

    print("pcap files (copy into CAPTURE_LOG.md):")
    for p in (a.normal, a.attack):
        i = pcap_info(p)
        print(f"  {i['file']}: {i['packets']} packets, {i['bytes']:,} bytes, sha256 {i['sha256']}")
    errors = reproduce(a.normal, a.attack, a.processed, a.devices)
    if errors:
        print("FAIL - regenerated files differ from the committed ones:")
        for e in errors:
            print("  -", e)
        return 1
    print("PASS - features, ports and baseline files match the committed ones exactly")
    return 0


if __name__ == "__main__":
    sys.exit(main())
