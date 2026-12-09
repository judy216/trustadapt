"""Save and read the FR-09 explanations in the shared SQLite store (table `explanations`).

FR-09 acceptance: "Every score change has a saved and displayed text explanation". The dashboard displays the
explanations (views/explain.py); this module saves them. Columns follow the report's data-store table
(explanations: device_mac, timestamp, penalty split, SHAP values, text), plus the score change the text explains.
One row per capture x device x window; writing a window again replaces its row (same rule as feature_vectors).

Save the explanations of a capture, scored against a normal capture:
    python -m trustadapt.store.explanations data/processed/attack_20261119_030826_features.csv \
        --normal data/processed/normal_20261119_024550_features.csv --db data/trustadapt.db
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path
from typing import Iterable

import pandas as pd

from trustadapt.store.feature_vectors import DEFAULT_DB, _connect as _connect_store, capture_name

TABLE = "explanations"
COLUMNS = ["capture", "device_mac", "window_start", "timestamp", "old_score", "new_score", "trust_level",
           "access_decision", "penalty", "method", "penalty_split", "shap_values", "text"]
_DDL = (f"CREATE TABLE IF NOT EXISTS {TABLE} (capture TEXT NOT NULL DEFAULT '', device_mac TEXT NOT NULL, "
        "window_start REAL NOT NULL, timestamp TEXT NOT NULL, old_score REAL, new_score REAL, trust_level TEXT, "
        "access_decision TEXT, penalty REAL, method TEXT, penalty_split TEXT, shap_values TEXT, text TEXT NOT NULL, "
        "PRIMARY KEY (capture, device_mac, window_start))")


def _connect(db_path: str | Path):
    con = _connect_store(db_path)          # same file, WAL mode, feature_vectors table kept as it is
    with con:
        con.execute(_DDL)
    return con


def _row(e, capture: str) -> list:
    ts = dt.datetime.fromtimestamp(e.window_start, dt.timezone.utc).isoformat(timespec="seconds")
    return [capture, e.device_mac.lower(), float(e.window_start), ts, e.old_score, e.new_score, e.trust_level,
            e.access, e.penalty, e.method, json.dumps(e.points, sort_keys=True),
            json.dumps({k: round(v, 6) for k, v in e.shap.items()}), e.text()]


def write_explanations(db_path: str | Path, explanations: Iterable, capture: str = "") -> int:
    """Insert or replace one row per Explanation (explain/explanation.py). Returns the number of rows written."""
    records = [_row(e, capture) for e in explanations]
    marks = ", ".join("?" * len(COLUMNS))
    con = _connect(db_path)
    try:
        with con:                                     # one transaction: all rows or none
            con.executemany(f"INSERT OR REPLACE INTO {TABLE} ({', '.join(COLUMNS)}) VALUES ({marks})", records)
    finally:
        con.close()
    return len(records)


def read_explanations(db_path: str | Path, device_mac: str | None = None, capture: str | None = None) -> pd.DataFrame:
    """Saved explanations in time order; penalty_split and shap_values are returned as dicts."""
    where, args = [], []
    if device_mac:
        where.append("device_mac = ?")
        args.append(device_mac.lower())
    if capture is not None:
        where.append("capture = ?")
        args.append(capture)
    sql = f"SELECT {', '.join(COLUMNS)} FROM {TABLE}" + (" WHERE " + " AND ".join(where) if where else "")
    con = _connect(db_path)
    try:
        out = pd.read_sql_query(sql + " ORDER BY window_start, device_mac", con, params=args)
    finally:
        con.close()
    for c in ("penalty_split", "shap_values"):
        out[c] = out[c].map(json.loads)
    return out


def save_capture(features_csv, normal_csv, db_path, devices_csv=None) -> int:
    """Score a capture against a normal capture (same chain as the dashboard) and save every explanation."""
    from trustadapt.dashboard.data import build_dataset
    from trustadapt.dashboard.scoring import score_features

    ds = build_dataset(features_csv, None, devices_csv, baseline_features=normal_csv)
    res = score_features(ds.features, ds.baseline_features)
    return write_explanations(db_path, res.explanations.values(), capture_name(features_csv))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Score a capture and save its FR-09 explanations in the SQLite store")
    ap.add_argument("csv", help="features CSV of the capture to explain")
    ap.add_argument("--normal", required=True, help="features CSV of the normal capture the baselines are learned from")
    ap.add_argument("--devices", default=None, help="devices.csv (mac,name,type) for the device names in the text")
    ap.add_argument("--db", default=str(DEFAULT_DB), help=f"SQLite file (default {DEFAULT_DB})")
    a = ap.parse_args(argv)
    from trustadapt.dashboard.data import DEVICES_CSV, REAL_DEVICES_CSV      # same device names as the dashboard
    devices = a.devices or (REAL_DEVICES_CSV if REAL_DEVICES_CSV.exists() else DEVICES_CSV)
    n = save_capture(a.csv, a.normal, a.db, devices)
    print(f"{capture_name(a.csv)}: {n} explanations -> {a.db}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
