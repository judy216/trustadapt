"""FR-07 policy state machine: turns a stream of Trust Scores into the access level of ONE device.

Rules (proposals F1-F4 of docs/ACCESS_ENFORCEMENT_REVIEW.md; numbers in settings.py):
  * Down is immediate and may skip levels (Trusted -> Quarantined in one window).
  * Up is one level at a time, and only after the score has been UP_MARGIN points above the lower bound of the higher level
    for UP_WINDOWS windows in a row (no flapping at a boundary).
  * Quarantined -> Suspicious needs REVERIFY_WINDOWS normal windows in a row instead (re-verification).
  * Blocked is latched: it stays Blocked until release(), whatever the score does.
  * While the device is learning its baseline it is Suspicious (F4).
The class only decides the level. It never changes the score: after release() the caller must set the Trust Score engine's
score to the value release() returns.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .levels import AWAITING_RELEASE, LEARNING, LEVEL_BY_NAME, LEVEL_BY_RANK, AccessLevel, level_for_score
from .settings import RELEASE_SCORE, REVERIFY_WINDOWS, UP_MARGIN, UP_WINDOWS


@dataclass(frozen=True)
class PolicyDecision:
    level: AccessLevel                 # the level that applies now
    instant: AccessLevel               # the level the score alone would give
    changed: bool                      # the level differs from the previous window
    reason: str                        # learning | first_window | dropped | latched | recovering | recovered | reverifying | reverified | stable | released
    detail: str = ""                   # for the UI, e.g. "2/3 windows above 85"
    tags: tuple[str, ...] = field(default_factory=tuple)   # state tags: "Learning", "Awaiting release"

    @property
    def awaiting_release(self) -> bool:
        return AWAITING_RELEASE.name in self.tags


class DevicePolicy:
    def __init__(self, device_mac: str = ""):
        self.device_mac = device_mac
        self.level: AccessLevel | None = None       # None until the first update
        self._up = 0                                # windows in a row above the up-threshold
        self._normal_run = 0                        # normal windows in a row (used while Quarantined)

    def update(self, score: float, normal: bool = True, learning: bool = False, refused: bool = False, no_data: bool = False) -> PolicyDecision:
        """One 10 s window. `normal` = the window had no anomaly (severity at most the anomaly threshold)."""
        previous = self.level
        if no_data and previous is not None:
            return self._decision(previous, previous, "no_data", detail="empty window under enforcement; keeping last level")

        instant = level_for_score(score)
        self._normal_run = self._normal_run + 1 if normal else 0

        if refused:
            self.level, self._up = LEVEL_BY_NAME["Suspicious"], 0
            return self._decision(instant, previous, "learning", detail="baseline refused; held at Suspicious (suspicious_mqtt) until admin re-runs learning", tags=(LEARNING.name,))

        if learning:                                                    # F4: new device
            self.level, self._up = LEVEL_BY_NAME["Suspicious"], 0
            return self._decision(instant, previous, "learning", tags=(LEARNING.name,))

        if previous is None:                                            # first window of a running device
            self.level = instant
            return self._decision(instant, previous, "first_window")

        if previous.latched:                                            # F1: Blocked stays Blocked
            return self._decision(instant, previous, "latched", detail="blocked until an administrator releases the device")

        if instant.rank < previous.rank:                                # down: at once, may skip levels
            self.level, self._up = instant, 0
            return self._decision(instant, previous, "dropped")

        target = LEVEL_BY_RANK.get(previous.rank + 1)                   # up: one level at a time
        if target is None:                                              # already Trusted
            return self._decision(instant, previous, "stable")

        if previous.name == "Quarantined":                              # F3: re-verification
            if self._normal_run >= REVERIFY_WINDOWS and score >= target.low:
                self.level, self._up = target, 0
                return self._decision(instant, previous, "reverified")
            return self._decision(instant, previous, "reverifying",
                                  detail=f"{min(self._normal_run, REVERIFY_WINDOWS)}/{REVERIFY_WINDOWS} normal windows")

        need = target.low + UP_MARGIN                                   # F2: hysteresis
        self._up = self._up + 1 if score >= need else 0
        if self._up >= UP_WINDOWS:
            self.level, self._up = target, 0
            return self._decision(instant, previous, "recovered")
        if self._up:
            return self._decision(instant, previous, "recovering", detail=f"{self._up}/{UP_WINDOWS} windows at {need:g} or more")
        return self._decision(instant, previous, "stable")

    def release(self) -> float:
        """Administrator action (FR-13): lift a Quarantined or Blocked device to Suspicious.

        Returns RELEASE_SCORE; the caller must set the Trust Score engine's score to it, otherwise the next low score drops
        the device again at once."""
        if self.level is None or self.level.name not in ("Quarantined", "Blocked"):
            raise ValueError("only a Quarantined or Blocked device can be released")
        self.level, self._up, self._normal_run = LEVEL_BY_NAME["Suspicious"], 0, 0
        return RELEASE_SCORE

    def _decision(self, instant, previous, reason, detail="", tags=()) -> PolicyDecision:
        if self.level.latched:
            tags = tuple(tags) + (AWAITING_RELEASE.name,)
        return PolicyDecision(level=self.level, instant=instant, changed=previous is not None and previous is not self.level,
                              reason=reason, detail=detail, tags=tuple(tags))
