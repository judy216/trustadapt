"""Dashboard view of the FR-03 data contract.

Column names, ML order and std floors come from the team's own modules (features.schema, trust_score.engine,
baseline.baseline_profile),
so the dashboard always matches them; this file only adds the UI labels and units.
"""
from __future__ import annotations

from dataclasses import fields

from trustadapt.features.schema import IoTDeviceFeatureVector
from trustadapt.baseline.baseline_profile import ABS_FLOOR, REL_FLOOR
from trustadapt.trust_score.engine import FLAG_FIELDS, TRUST_LEVELS  # noqa: F401

FEATURE_COLUMNS = [f.name for f in fields(IoTDeviceFeatureVector)]   # window_start + 19 fields
ML_FEATURES = IoTDeviceFeatureVector.ML_FEATURES
WINDOW_S = 10
BASELINE_WINDOWS = 50        # FR-04 learning period
DISPLAY_TZ = "Asia/Riyadh"


def std_floor(feature: str, mean: float = 0.0) -> float:
    """Same floor as BaselineProfile (Week 10): max(ABS_FLOOR[feature], REL_FLOOR x |mean|).

    The pipeline baseline JSON stores the raw std (ml_std); the detector's profile stores the floored std. Passing the
    baseline mean gives the profile's value, so the z-scores on the Explanations page match the detector (bug B8).
    Without a mean only the absolute floor is applied (the Week 10 behaviour).
    """
    return max(ABS_FLOOR[feature], REL_FLOOR * abs(float(mean)))


# Human-readable labels + units shown in the UI (definitions: Student 1 DATA_DICTIONARY.md)
FEATURE_LABELS = {
    "packet_rate_10s": ("Packet rate", "pkt/s"),
    "bytes_sent_rate": ("Bytes sent rate", "B/s"),
    "connection_count": ("New connections", "per 10 s"),
    "new_destination_count": ("New destinations", "per 10 s"),
    "activity_time": ("Active time", "s of 10"),
    "mean_packet_size": ("Mean packet size", "bytes"),
    "std_packet_size": ("Packet size std", "bytes"),
    "mean_inter_arrival": ("Mean inter-arrival", "ms"),
    "std_inter_arrival": ("Inter-arrival std", "ms"),
    "traffic_spike_flag": ("Traffic spike", "0/1"),
    "unusual_port_flag": ("Unusual port", "0/1"),
    "failed_conn_count": ("Failed connections", "last 60 s"),
}


def label(feature: str) -> str:
    name, unit = FEATURE_LABELS.get(feature, (feature, ""))
    return f"{name} ({unit})" if unit else name
