"""Data access for the dashboard: load + check Student 1's outputs, derive what the pages show.

Pure pandas, no Streamlit import, so every function here is unit-tested in tests/test_data.py.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO

import pandas as pd

from .contract import BASELINE_WINDOWS, DISPLAY_TZ, FEATURE_COLUMNS

# Small synthetic files from the features module (data/ is git-ignored, so they live next to the code)
SAMPLE_DIR = Path(__file__).resolve().parent / "samples"
DEVICES_CSV = SAMPLE_DIR / "devices.csv"
SAMPLE_SCENARIOS = {
    "Synthetic - normal": "synthetic_normal_features.csv",
    "Synthetic - attack (flood / scan / exfil on cam-01)": "synthetic_attack_features.csv",
}
SAMPLE_BASELINE = "synthetic_normal_baseline.json"
SAMPLE_NORMAL = "synthetic_normal_features.csv"      # baseline source for both sample scenarios

# Real lab captures (Student 1): newest data/processed/normal_*/attack_* files, if present in this checkout
ROOT = Path(__file__).resolve().parents[3]
REAL_DIR = ROOT / "data" / "processed"
REAL_DEVICES_CSV = ROOT / "lab" / "devices.csv"
# Shared SQLite store written by the pipeline (run_pipeline.sh with TA_DB=...). TA_DB overrides the default path.
STORE_DB = Path(os.environ.get("TA_DB", ROOT / "data" / "trustadapt.db"))
STORE_PREFIX = "Store - "


class DataError(ValueError):
    """Input does not follow the FR-03 contract; message is shown to the user."""


@dataclass
class Dataset:
    features: pd.DataFrame                      # FR-03 rows + `time`, `device_name`, `device_type`
    baseline: dict = field(default_factory=dict)  # per-MAC baseline JSON (may be empty)
    devices: pd.DataFrame = field(default_factory=pd.DataFrame)
    source: str = ""
    baseline_features: pd.DataFrame | None = None   # normal capture the baselines are learned from (None: own first 50 windows)
    scores: object = None                            # scoring.ScoreResult, filled by scoring.attach_scores


# --------------------------------------------------------------------------- loading
def load_features(src: str | Path | IO | pd.DataFrame) -> pd.DataFrame:
    df = src.copy() if isinstance(src, pd.DataFrame) else pd.read_csv(src)
    missing = [c for c in FEATURE_COLUMNS if c not in df.columns]
    if missing:
        raise DataError(f"Feature CSV is missing columns: {', '.join(missing)}")
    df = df[FEATURE_COLUMNS].copy()
    if df.empty:
        raise DataError("Feature CSV has no rows.")
    for c in ("device_mac", "ip_src", "ip_dst", "protocol_type", "app_protocol"):
        df[c] = df[c].fillna("").astype(str)
    df["device_mac"] = df["device_mac"].str.lower()
    df["time"] = pd.to_datetime(df["window_start"], unit="s", utc=True).dt.tz_convert(DISPLAY_TZ)
    return df.sort_values(["device_mac", "window_start"]).reset_index(drop=True)


def load_baseline(src: str | Path | IO | None) -> dict:
    if src is None:
        return {}
    raw = json.load(open(src) if isinstance(src, (str, Path)) else src)
    if not isinstance(raw, dict):
        raise DataError("Baseline JSON must be an object keyed by device MAC.")
    return {str(k).lower(): v for k, v in raw.items()}


def load_devices(src: str | Path | IO | None) -> pd.DataFrame:
    if src is None:
        return pd.DataFrame(columns=["mac", "name", "type"])
    d = pd.read_csv(src)
    if not {"mac", "name"} <= set(d.columns):
        raise DataError("devices.csv needs at least the columns mac,name")
    d["mac"] = d["mac"].str.lower()
    if "type" not in d.columns:
        d["type"] = ""
    return d[["mac", "name", "type"]]


def build_dataset(features, baseline=None, devices=None, source: str = "", baseline_features=None) -> Dataset:
    f = load_features(features)
    dev = load_devices(devices)
    names = dict(zip(dev["mac"], dev["name"]))
    types = dict(zip(dev["mac"], dev["type"]))
    f["device_name"] = f["device_mac"].map(names).fillna(f["device_mac"])
    f["device_type"] = f["device_mac"].map(types).fillna("unknown")
    bf = load_features(baseline_features) if baseline_features is not None else None
    return Dataset(features=f, baseline=load_baseline(baseline), devices=dev, source=source, baseline_features=bf)


def load_sample(scenario: str) -> Dataset:
    return build_dataset(
        SAMPLE_DIR / SAMPLE_SCENARIOS[scenario],
        SAMPLE_DIR / SAMPLE_BASELINE,
        DEVICES_CSV,
        source=scenario,
        baseline_features=SAMPLE_DIR / SAMPLE_NORMAL,
    )


def _latest(pattern: str) -> Path | None:
    files = sorted(REAL_DIR.glob(pattern))
    return files[-1] if files else None


def store_captures() -> list[str]:
    """Captures in the shared SQLite store (empty when the file does not exist)."""
    from trustadapt.store.feature_vectors import list_captures
    return [c for c in list_captures(STORE_DB) if c]


def real_scenarios() -> dict[str, str]:
    """{sidebar label: 'normal' | 'attack' | capture name} for the real captures in data/processed/ and the store."""
    normal, attack = _latest("normal_*_features.csv"), _latest("attack_*_features.csv")
    out = {}
    if normal:
        out["Real lab - normal"] = "normal"
        if attack:
            out["Real lab - attack"] = "attack"
    for cap in store_captures():
        out[STORE_PREFIX + cap] = cap
    out.update(w13_scenarios())
    return out


def load_store(capture: str) -> Dataset:
    """One capture from the shared store. Baselines: the newest normal capture in the store and its baseline JSON."""
    from trustadapt.store.feature_vectors import read_feature_vectors
    feats = read_feature_vectors(STORE_DB, capture=capture)
    if feats.empty:
        raise DataError(f"Capture {capture} has no rows in {STORE_DB}.")
    normals = [c for c in store_captures() if c.startswith("normal_")]
    normal = normals[-1] if normals else None
    base_json = REAL_DIR / f"{normal}_baseline.json" if normal else None
    return build_dataset(feats, base_json if base_json and base_json.exists() else None,
                         REAL_DEVICES_CSV if REAL_DEVICES_CSV.exists() else DEVICES_CSV,
                         source=f"{STORE_PREFIX}{capture} ({STORE_DB.name})",
                         baseline_features=read_feature_vectors(STORE_DB, capture=normal) if normal else None)


W13_DIR = REAL_DIR / "w13"
W13_PREFIX = "Week 13 - "


def w13_scenarios() -> dict[str, str]:
    """{sidebar label: scenario id} for the Week 13 FR-11 captures present in data/processed/w13/."""
    from trustadapt.scenarios import SCENARIOS
    return {f"{W13_PREFIX}{s.sid} {s.title}": s.sid for s in SCENARIOS if (W13_DIR / f"w13_{s.sid}_features.csv").exists()}


def load_w13(sid: str) -> Dataset:
    """One Week 13 capture, scored like anomaly/evaluate_w13.py: against the N0 baseline, or its own first 50 windows
    for N0 and P1 (shown as LEARNING)."""
    from trustadapt.scenarios import BASELINE_CAPTURE, by_id
    feats = W13_DIR / f"w13_{sid}_features.csv"
    if not feats.exists():
        raise DataError(f"No Week 13 capture {sid} in {W13_DIR}.")
    own = by_id(sid).own_baseline
    base = BASELINE_CAPTURE if not own else sid
    return build_dataset(feats, W13_DIR / f"w13_{base}_baseline.json",
                         REAL_DEVICES_CSV if REAL_DEVICES_CSV.exists() else DEVICES_CSV,
                         source=f"{W13_PREFIX}{sid} ({feats.name})",
                         baseline_features=None if own else W13_DIR / f"w13_{BASELINE_CAPTURE}_features.csv")


def load_real(scenario: str) -> Dataset:
    if scenario.startswith(W13_PREFIX):
        return load_w13(w13_scenarios()[scenario])
    if scenario.startswith(STORE_PREFIX):
        return load_store(scenario.removeprefix(STORE_PREFIX))
    normal = _latest("normal_*_features.csv")
    feats = normal if real_scenarios()[scenario] == "normal" else _latest("attack_*_features.csv")
    return build_dataset(feats, _latest("normal_*_baseline.json"),
                         REAL_DEVICES_CSV if REAL_DEVICES_CSV.exists() else DEVICES_CSV,
                         source=f"{scenario} ({feats.name})", baseline_features=normal)


# --------------------------------------------------------------------------- derived views
def device_status(ds: Dataset, mac: str) -> str:
    """LEARNING until 50 windows are seen, unless an external baseline exists (Student 1 convention)."""
    b = ds.baseline.get(mac)
    if b and b.get("complete"):
        return "MONITORING"
    n = int((ds.features["device_mac"] == mac).sum())
    return "MONITORING" if n >= BASELINE_WINDOWS else "LEARNING"


def alert_reasons(row: pd.Series) -> list[str]:
    r = []
    if row["traffic_spike_flag"] == 1:
        r.append(f"Traffic spike ({row['packet_rate_10s']:.1f} pkt/s)")
    if row["unusual_port_flag"] == 1:
        r.append(f"Unusual port (dominant dst port {int(row['port_dst'])})")
    if row["failed_conn_count"] > 0:
        r.append(f"{int(row['failed_conn_count'])} failed connections in 60 s")
    if row["new_destination_count"] > 0:
        r.append(f"{int(row['new_destination_count'])} new destinations")
    return r


def alerts(ds: Dataset, include_new_destinations: bool = False) -> pd.DataFrame:
    """Rule-based alerts from Student 1's flags. Replaced/extended by FR-05 model output later."""
    f = ds.features
    mask = (f["traffic_spike_flag"] == 1) | (f["unusual_port_flag"] == 1) | (f["failed_conn_count"] > 0)
    if include_new_destinations:
        # In a fresh capture without a baseline the first window counts every destination as new.
        mask |= f["new_destination_count"] > 0
    a = f.loc[mask].copy()
    a["reasons"] = a.apply(lambda r: "; ".join(alert_reasons(r)), axis=1)
    a["severity"] = (
        2 * (a["traffic_spike_flag"] == 1).astype(int)
        + 2 * (a["failed_conn_count"] > 0).astype(int)
        + (a["unusual_port_flag"] == 1).astype(int)
        + (a["new_destination_count"] > 0).astype(int)
    )
    cols = ["time", "device_name", "device_mac", "severity", "reasons",
            "packet_rate_10s", "bytes_sent_rate", "port_dst", "ip_dst"]
    return a[cols].sort_values("time", ascending=False).reset_index(drop=True)


def device_summary(ds: Dataset) -> pd.DataFrame:
    f = ds.features
    al = alerts(ds)
    rows = []
    for mac, g in f.groupby("device_mac", sort=True):
        last = g.iloc[-1]
        base = ds.baseline.get(mac, {})
        rows.append({
            "device_mac": mac,
            "device_name": last["device_name"],
            "device_type": last["device_type"],
            "ip": next((ip for ip in g["ip_src"][::-1] if ip), ""),
            "status": device_status(ds, mac),
            "windows": len(g),
            "last_seen": g.loc[g["packet_rate_10s"] > 0, "time"].max(),
            "last_packet_rate": float(last["packet_rate_10s"]),
            "baseline_packet_rate": base.get("mean_packet_rate"),
            "alert_windows": int((al["device_mac"] == mac).sum()),
        })
    return pd.DataFrame(rows)
