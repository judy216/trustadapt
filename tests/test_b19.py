import numpy as np

from trustadapt.anomaly.detector import DeviceAnomalyDetector
from trustadapt.anomaly.evaluate_w14 import make_explain
from trustadapt.baseline.baseline_profile import FEATURES


class _Model:
    @staticmethod
    def decision_function(x):
        return np.array([0.0])            # above if_threshold: Isolation Forest sees nothing unusual


class _Profile:
    if_threshold, if_spread, z_threshold = -0.1, 0.05, 4.0
    model = _Model

    def __init__(self, z):
        self._z = np.array(z, dtype=float)

    def z_scores(self, x):
        return self._z


def _severity(z, directions):
    det = DeviceAnomalyDetector("mac", profile=_Profile(z))
    return make_explain(directions)(det, [0.0] * len(FEATURES))["severity"]


def _z(**kw):
    z = [0.0] * len(FEATURES)
    for name, value in kw.items():
        z[FEATURES.index(name)] = value
    return z


def test_quiet_window_is_not_anomalous_when_volume_counts_up_only():
    z = _z(packet_rate_10s=-6.0)
    assert _severity(z, {}) > 0.3                                  # two-sided: a quiet window is flagged
    assert _severity(z, {"packet_rate_10s": 1}) == 0.0             # up only: nothing to blame


def test_busy_window_is_still_anomalous_when_volume_counts_up_only():
    z = _z(packet_rate_10s=6.0)
    assert _severity(z, {"packet_rate_10s": 1}) > 0.3


def test_inter_arrival_counts_down_only():
    assert _severity(_z(mean_inter_arrival=6.0), {"mean_inter_arrival": -1}) == 0.0      # slower than normal
    assert _severity(_z(mean_inter_arrival=-6.0), {"mean_inter_arrival": -1}) > 0.3      # much faster
    