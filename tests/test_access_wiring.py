"""Week 11 integration: the dashboard shows the FR-07 access levels from policy/ (#23)."""
import pytest

from trustadapt.dashboard import integrations, ui
from trustadapt.dashboard.data import build_dataset, load_real, load_sample
from trustadapt.dashboard.scoring import attach_scores
from trustadapt.policy import CONTRACT_COLUMNS, access_levels_table

CAM = "02:42:0a:4d:00:11"


@pytest.fixture(scope="module")
def real_attack():
    return attach_scores(load_real("Real lab - attack"))


@pytest.fixture(scope="module")
def real_normal():
    return attach_scores(load_real("Real lab - normal"))


def test_access_levels_is_wired(real_attack):
    acc = integrations.access_levels(real_attack)
    assert acc is not None
    assert list(acc.columns[:len(CONTRACT_COLUMNS)]) == CONTRACT_COLUMNS
    scored = integrations.trust_scores(real_attack).dropna(subset=["new_score"])
    assert len(acc) == len(scored)                     # one row per scored window, none lost or added
    assert (acc["enforced"] == 0).all()                # FR-08 not active yet


def test_real_attack_end_to_end(real_attack):
    """pcap features -> detector -> Trust Score -> policy -> status card: cam-01 Blocked (latched), others Trusted."""
    last = integrations.access_levels(real_attack).sort_values("window_start").groupby("device_mac").tail(1)
    last = last.set_index("device_mac")
    assert last.loc[CAM, "trust_level"] == "Blocked"
    assert last.loc[CAM, "reason"] == "latched"
    assert (last.drop(CAM)["trust_level"] == "Trusted").all()
    cards = ui.device_cards(real_attack).set_index("device_mac")
    assert cards.loc[CAM, "level"] == "Blocked"
    assert cards.loc[CAM, "access"] == last.loc[CAM, "access_decision"]
    assert (cards.drop(CAM)["level"] == "Trusted").all()


def test_real_normal_all_trusted(real_normal):
    acc = integrations.access_levels(real_normal)
    last = acc.sort_values("window_start").groupby("device_mac").tail(1)
    assert (last["trust_level"] == "Trusted").all()
    assert (ui.device_cards(real_normal)["level"] == "Trusted").all()


def test_cards_use_the_applied_level_not_the_instant_one(monkeypatch, real_attack):
    """If the policy keeps a device Blocked while the score has recovered, the card must say Blocked."""
    acc = integrations.access_levels(real_attack).copy()
    i = acc[acc["device_mac"] == CAM].index.max()
    acc.loc[i, ["trust_level", "instant_level"]] = ["Blocked", "Trusted"]
    monkeypatch.setattr(integrations, "access_levels", lambda ds: acc)
    cards = ui.device_cards(real_attack).set_index("device_mac")
    assert cards.loc[CAM, "level"] == "Blocked"


def test_no_scores_gives_none():
    """Devices still LEARNING (no baseline yet): nothing to show, no error, cards keep the Learning label."""
    ds = attach_scores(build_dataset(load_sample("Synthetic - normal").features.groupby("device_mac").head(30)))
    assert integrations.access_levels(ds) is None
    assert (ui.device_cards(ds)["level"] == "Learning").all()
