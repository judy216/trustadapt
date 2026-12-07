"""FR-07 policy settings. Every number the access policy depends on is here, so the team can change it in one place.

UP_MARGIN, UP_WINDOWS and REVERIFY_WINDOWS are the proposals F2 and F3 of docs/ACCESS_ENFORCEMENT_REVIEW.md. They are still
waiting for the team to mark them Agreed or Changed; changing a value here changes the policy and the tests that name it.
"""

# F2 hysteresis: a device goes DOWN a level at once, but goes UP only when its score is at least UP_MARGIN points above the
# lower bound of the higher level (Suspicious -> Trusted at 80 + 5 = 85) for UP_WINDOWS windows in a row (3 x 10 s).
UP_MARGIN = 5.0
UP_WINDOWS = 3

# F3 re-verification: a Quarantined device must show this many normal windows in a row (30 x 10 s = 5 minutes) before it
# moves to Suspicious.
REVERIFY_WINDOWS = 30

# F1 latch: Blocked stays Blocked until an administrator releases the device. A released (or manually released
# Quarantined) device restarts at this score, which is the Suspicious level; the Trust Score engine must be set to it too.
RELEASE_SCORE = 50.0

# No enforcement module exists yet (FR-08 is built after this task), so no rule is ever installed and the dashboard column
# `enforced` is 0 for every decision. Set to True only when enforcement really applies the decisions.
ENFORCE = False
