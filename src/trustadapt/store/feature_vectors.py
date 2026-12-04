"""Write and read the FR-03 feature vectors in the shared SQLite store (table `feature_vectors`).

Lives in the `store` module because every module reads and writes the same SQLite file (WAL mode, so the pipeline
can write while the dashboard reads). One row per capture x device x window; writing the same window again
replaces the row, so re-running the pipeline never creates duplicates.

Week 11: the table has a `capture` column (for example "normal_20261119_024550"). Without it a normal and an attack
capture written to the same file were mixed and the dashboard could not tell them apart. A Week 10 table without
the column is upgraded on first use; its rows keep capture = "".

Load existing CSVs into the store:
    python -m trustadapt.store.feature_vectors data/processed/*_features.csv --db data/trustadapt.db
"""
from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path

import pandas as pd

from trustadapt.features.schema import FEATURE_COLUMNS

TABLE = "feature_vectors"
DEFAULT_DB = Path("data") / "trustadapt.db"

_TYPES = {
    "window_start": "REAL NOT NULL", "device_mac": "TEXT NOT NULL", "ip_src": "TEXT", "ip_dst": "TEXT",
    "port_src": "INTEGER", "port_dst": "INTEGER", "protocol_type": "TEXT", "app_protocol": "TEXT",
    "packet_rate_10s": "REAL", "bytes_sent_rate": "REAL", "connection_count": "INTEGER",
    "new_destination_count": "INTEGER", "activity_time": "REAL", "mean_packet_size": "REAL",
    "std_packet_size": "REAL", "mean_inter_arrival": "REAL", "std_inter_arrival": "REAL",
    "traffic_spike_flag": "INTEGER", "unusual_port_flag": "INTEGER", "failed_conn_count": "INTEGER",
}
_DDL = (f"CREATE TABLE IF NOT EXISTS {TABLE} (capture TEXT NOT NULL DEFAULT '', "
        + ", ".join(f"{c} {_TYPES[c]}" for c in FEATURE_COLUMNS)
        + ", PRIMARY KEY (capture, device_mac, window_start))")


def capture_name(path: str | Path) -> str:
    """'data/processed/normal_20261119_024550_features.csv' -> 'normal_20261119_024550'."""
    return Path(path).stem.removesuffix("_features")


def _upgrade_week10_table(con: sqlite3.Connection) -> None:
    cols = [r[1] for r in con.execute(f"PRAGMA table_info({TABLE})")]
    if cols and "capture" not in cols:            # Week 10 layout: same columns, no capture, PK (device_mac, window_start)
        con.execute(f"ALTER TABLE {TABLE} RENAME TO {TABLE}_week10")
        con.execute(_DDL)
        names = ", ".join(FEATURE_COLUMNS)
        con.execute(f"INSERT INTO {TABLE} (capture, {names}) SELECT '', {names} FROM {TABLE}_week10")
        con.execute(f"DROP TABLE {TABLE}_week10")


def _connect(db_path: str | Path) -> sqlite3.Connection:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(db_path))
    con.execute("PRAGMA journal_mode=WAL")           # the pipeline writes while the dashboard reads
    with con:
        _upgrade_week10_table(con)
        con.execute(_DDL)
    return con


def write_feature_vectors(db_path: str | Path, table: pd.DataFrame, capture: str = "") -> int:
    """Insert or replace every row of the feature table under `capture`. Returns the number of rows written."""
    if list(table.columns) != FEATURE_COLUMNS:
        raise ValueError("table columns differ from the schema (FEATURE_COLUMNS)")
    records = [[capture] + row for row in table.astype(object).where(table.notna(), None).values.tolist()]
    cols = ["capture"] + FEATURE_COLUMNS
    marks = ", ".join("?" * len(cols))
    con = _connect(db_path)
    try:
        with con:                                     # one transaction: all rows or none
            con.executemany(f"INSERT OR REPLACE INTO {TABLE} ({', '.join(cols)}) VALUES ({marks})", records)
    finally:
        con.close()
    return len(records)


def read_feature_vectors(db_path: str | Path, device_mac: str | None = None, capture: str | None = None,
                         since: float | None = None) -> pd.DataFrame:
    """Read vectors back in time order, with exactly the FEATURE_COLUMNS (the same layout as the features CSV).

    device_mac: one device only. capture: one capture only (None = all rows). since: only windows with
    window_start > since, so a live dashboard can ask for new rows only.
    """
    where, args = [], []
    if device_mac:
        where.append("device_mac = ?")
        args.append(device_mac.lower())
    if capture is not None:
        where.append("capture = ?")
        args.append(capture)
    if since is not None:
        where.append("window_start > ?")
        args.append(float(since))
    sql = f"SELECT {', '.join(FEATURE_COLUMNS)} FROM {TABLE}"
    if where:
        sql += " WHERE " + " AND ".join(where)
    con = _connect(db_path)
    try:
        return pd.read_sql_query(sql + " ORDER BY window_start, device_mac", con, params=args)
    finally:
        con.close()


def list_captures(db_path: str | Path) -> list[str]:
    """Capture names in the store, oldest first by their first window."""
    if not Path(db_path).exists():
        return []
    con = _connect(db_path)
    try:
        rows = con.execute(f"SELECT capture FROM {TABLE} GROUP BY capture ORDER BY MIN(window_start)").fetchall()
    finally:
        con.close()
    return [r[0] for r in rows]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Load feature CSVs into the shared SQLite store")
    ap.add_argument("csv", nargs="+", help="features CSV files (the capture name is taken from the file name)")
    ap.add_argument("--db", default=str(DEFAULT_DB), help=f"SQLite file (default {DEFAULT_DB})")
    a = ap.parse_args(argv)
    for path in a.csv:
        table = pd.read_csv(path, keep_default_na=False, na_values=[])[FEATURE_COLUMNS]
        n = write_feature_vectors(a.db, table, capture_name(path))
        print(f"{capture_name(path)}: {n} rows -> {a.db}")
    print("captures in store:", ", ".join(list_captures(a.db)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
