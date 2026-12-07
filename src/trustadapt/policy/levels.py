"""FR-07 access levels as they are shown in the UI.

One definition used by the policy, the dashboard and the enforcement. The score ranges and the access sentence come from
`trust_score.engine.TRUST_LEVELS` (the single source of truth); this module only adds what the UI needs: colour, icon,
a plain-language meaning, what is allowed and blocked, and the network action name used by FR-08.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

import pandas as pd

from trustadapt.trust_score.engine import TRUST_LEVELS


@dataclass(frozen=True)
class AccessLevel:
    name: str          # "Trusted" - the value stored in trust_level
    rank: int          # 3 = most access (Trusted) ... 0 = least (Blocked)
    low: int           # score range, inclusive whole numbers, from the engine
    high: int
    access: str        # the engine's access sentence; stored in access_decision
    action: str        # network action name for FR-08
    color: str         # hex colour for charts and tables
    st_color: str      # Streamlit badge colour name
    icon: str          # Streamlit material icon
    meaning: str       # one plain sentence for a non-specialist (NFR-04, NFR-09)
    allowed: str
    blocked: str
    latched: bool = False   # True: only an administrator can lift it

    @property
    def score_range(self) -> str:
        return f"{self.low}-{self.high}"


@dataclass(frozen=True)
class StateTag:
    """A state shown next to a level, not a level of its own."""
    name: str
    st_color: str
    icon: str
    meaning: str


LEARNING = StateTag("Learning", "blue", ":material/school:",
                    "New device: its normal behaviour is still being learned (about 8 minutes). It is treated as Suspicious "
                    "until the baseline is complete.")
AWAITING_RELEASE = StateTag("Awaiting release", "red", ":material/lock:",
                            "Blocked devices stay blocked, even when their behaviour looks normal again, until an "
                            "administrator releases them.")

# What the UI says about each level (policy of docs/ACCESS_ENFORCEMENT_REVIEW.md, section 4).
_UI = {
    "Trusted": dict(
        rank=3, action="allow_all", color="#2E7D32", st_color="green", icon=":material/check_circle:",
        meaning="Behaves like its own normal. No restrictions.",
        allowed="Everything in the lab network", blocked="Nothing"),
    "Suspicious": dict(
        rank=2, action="restrict_essential", color="#F9A825", st_color="yellow", icon=":material/warning:",
        meaning="Behaviour changed, or the device is new. It keeps only the services it normally uses.",
        allowed="Only the services in the device's own baseline: in the lab MQTT to the broker and, for cam-01 and "
                "therm-01, HTTP to the cloud server",
        blocked="Everything else: new hosts, other ports, other devices"),
    "Quarantined": dict(
        rank=1, action="isolate_segment", color="#EF6C00", st_color="orange", icon=":material/block:",
        meaning="Clearly abnormal. The device is isolated and must show normal behaviour again before it recovers.",
        allowed="Nothing except ARP, so that monitoring can still see it",
        blocked="All IP traffic, including the broker and the cloud server"),
    "Blocked": dict(
        rank=0, action="block_all", color="#C62828", st_color="red", icon=":material/gpp_bad:",
        meaning="Severely abnormal. The device is cut off until an administrator releases it.",
        allowed="Nothing", blocked="All traffic to and from the device", latched=True),
}


def _build() -> tuple[AccessLevel, ...]:
    engine_names = [name for _, _, name, _ in TRUST_LEVELS]
    if set(engine_names) != set(_UI):
        raise RuntimeError(f"engine levels {engine_names} and the UI definitions {sorted(_UI)} no longer match")
    return tuple(AccessLevel(name=name, low=low, high=high, access=access, **_UI[name])
                 for low, high, name, access in TRUST_LEVELS)


ACCESS_LEVELS: tuple[AccessLevel, ...] = _build()         # Trusted first, Blocked last (engine order)
LEVEL_BY_NAME = {lv.name: lv for lv in ACCESS_LEVELS}
LEVEL_BY_RANK = {lv.rank: lv for lv in ACCESS_LEVELS}


def level_for_score(score: float) -> AccessLevel:
    """The level a score belongs to. Same rule as the engine (high is inclusive for whole numbers, so 79.5 is Suspicious);
    scores outside 0-100 are clipped; NaN is an error."""
    if score is None or (isinstance(score, float) and math.isnan(score)):
        raise ValueError("score is missing (NaN)")
    s = min(100.0, max(0.0, float(score)))
    for lv in ACCESS_LEVELS:
        if lv.low <= s < lv.high + 1:
            return lv
    raise RuntimeError(f"no level covers score {score}")      # cannot happen while the ranges cover 0-100


def legend_table() -> pd.DataFrame:
    """The table shown in the dashboard's access-level legend."""
    return pd.DataFrame(
        [{"Level": lv.name, "Score": lv.score_range, "Meaning": lv.meaning, "Allowed": lv.allowed, "Blocked": lv.blocked}
         for lv in ACCESS_LEVELS])
