"""NFR-04 explanation clarity review (Week 12, Student 5 - Integration & Docs).

The rules a non-specialist administrator needs, checked automatically on every explanation (text shown on the
dashboard: headline, reasons, access line, and the one-line `why` of the tables):

    C1  No model terms (SHAP, z-score, Isolation Forest, std, severity, ...) in the user text
    C2  Short sentences: at most MAX_WORDS words each
    C3  At most 3 reasons
    C4  Every reason compares the value with the device's normal (or names the limit it crossed)
    C5  Numbers a person can read: at most 1 decimal, no scientific notation, thousands separated
    C6  The consequence is stated: points lost, the new score and level, and the access for a drop
    C7  The whole text fits one glance: at most MAX_TEXT_WORDS words
    C8  Every number in a reason carries a unit or a comparison (no bare numbers)

The same rules are applied to the Week 11 `why` text, so the review measures the change.
Model details stay available in the "How this was decided" section of the page; they are not user text.
Run: python -m trustadapt.explain.clarity
"""
from __future__ import annotations

import re
from typing import Iterable, List

import pandas as pd

JARGON = ("shap", "z-score", "zscore", "z =", "isolation forest", "iforest", "decision function",
          "decision_function", "path length", "std", "standard deviation", "severity", "anomaly score",
          "baseline", "feature", "penalty split", "contribution")
MAX_WORDS = 30
MAX_TEXT_WORDS = 90
UNITS = ("packets/s", "KB/s", "B/s", "bytes", "ms", "s of 10", "per 10 s", "normal", "in the last 60 s",
         "new destination", "connection attempts", "limit")


def sentences(text: str) -> List[str]:
    parts = []
    for line in text.splitlines():
        line = line.lstrip("- ").strip()
        parts += [s.strip() for s in re.split(r"(?<=[.;])\s+(?=[A-Z0-9])", line) if s.strip()]
    return parts


def _words(s: str) -> int:
    return len(re.findall(r"[A-Za-z0-9][\w,.%/→-]*", s))


def readable_numbers(text: str) -> bool:
    return not re.search(r"\d\.\d{2,}|\de[+-]?\d|(?<![\d,])\d{5,}", text)


def check_text(e) -> dict:
    """{rule: bool} for one Explanation."""
    text, why = e.text(), e.why()
    user = (text + "\n" + why).lower()
    sents = sentences(text)
    reasons = [r.sentence for r in e.reasons]
    out = {
        "C1": not any(j in user for j in JARGON),
        "C2": all(_words(s) <= MAX_WORDS for s in sents),
        "C3": len(e.reasons) <= 3,
        "C4": all(("normal" in s) or ("limit" in s) for s in reasons),
        "C5": readable_numbers(text) and readable_numbers(why),
        "C6": (f"{e.new_score:.0f}" in e.headline and e.trust_level in e.headline
               and (not e.anomalous or (f"{e.penalty:.1f}" in e.headline and "Access now:" in text))),
        "C7": _words(text) <= MAX_TEXT_WORDS,
        "C8": all(any(u in s for u in UNITS) for s in reasons),
    }
    return out


def review(explanations: Iterable) -> pd.DataFrame:
    """One row per rule: windows checked, passed, pass rate, first failing example."""
    rows, ex = {}, {}
    exps = list(explanations)
    for e in exps:
        for rule, ok in check_text(e).items():
            r = rows.setdefault(rule, [0, 0])
            r[0] += 1
            r[1] += ok
            if not ok and rule not in ex:
                ex[rule] = e.text().replace("\n", " | ")
    words = [_words(s) for e in exps for s in sentences(e.text())]
    out = pd.DataFrame([{"rule": k, "checked": v[0], "passed": v[1], "pass_rate": v[1] / v[0] if v[0] else 1.0,
                         "example": ex.get(k, "")} for k, v in sorted(rows.items(), key=lambda kv: int(kv[0][1:]))])
    out.attrs["mean_words_per_sentence"] = sum(words) / len(words) if words else 0.0
    out.attrs["max_words_per_sentence"] = max(words) if words else 0
    return out


# --------------------------------------------------------------------------- Week 11 text, for comparison
def week11_why(contributions: dict) -> str:
    """The `why` line the dashboard showed in Week 11 (scoring._why before Week 12), rebuilt for the comparison."""
    from trustadapt.dashboard.contract import label
    top = sorted(contributions.items(), key=lambda kv: -kv[1])
    return "; ".join(f"{label(f)}: -{pts:.1f}" for f, pts in top[:3])


def week11_rules(contributions: dict) -> dict:
    """The rules that can be applied to a Week 11 line (it had no headline, so C6/C7 are judged on the line)."""
    from trustadapt.dashboard.contract import FEATURE_LABELS
    why = week11_why(contributions)
    items = [s for s in why.split("; ") if s]
    w11_units = tuple(f"({unit})" for _, unit in FEATURE_LABELS.values() if unit)   # fair: the units Week 11 used
    return {
        "C1": not any(j in why.lower() for j in JARGON),
        "C3": len(items) <= 3,
        "C4": all("normal" in s for s in items),
        "C5": readable_numbers(why),
        "C6": False,            # no score, level or access in the Week 11 line
        "C8": all(any(u in s for u in w11_units) for s in items),
    }


def compare_weeks(score_table: pd.DataFrame, explanations: dict) -> pd.DataFrame:
    """Pass rate per rule on the anomalous windows: Week 11 line vs Week 12 explanation."""
    an = score_table[score_table["anomalous"]]
    w11, w12 = {}, {}
    for r in an.itertuples():
        for k, v in week11_rules(r.contributions).items():
            w11.setdefault(k, []).append(v)
        for k, v in check_text(explanations[(r.device_mac, r.window_start)]).items():
            w12.setdefault(k, []).append(v)
    return pd.DataFrame([{"rule": k, "week11": (sum(w11[k]) / len(w11[k])) if k in w11 else None,
                          "week12": sum(w12[k]) / len(w12[k])} for k in sorted(w12, key=lambda s: int(s[1:]))])


if __name__ == "__main__":
    from trustadapt.dashboard.data import SAMPLE_SCENARIOS, load_real, load_sample, real_scenarios
    from trustadapt.dashboard.scoring import score_features

    for label in [s for s in real_scenarios() if s.startswith("Real lab")] + list(SAMPLE_SCENARIOS):
        ds = load_sample(label) if label in SAMPLE_SCENARIOS else load_real(label)
        res = score_features(ds.features, ds.baseline_features)
        rv = review(res.explanations.values())
        print(f"\n== {label}: {len(res.explanations)} windows, words/sentence mean "
              f"{rv.attrs['mean_words_per_sentence']:.1f}, max {rv.attrs['max_words_per_sentence']}")
        print(rv[["rule", "checked", "passed", "pass_rate"]].to_string(index=False))
        if res.table["anomalous"].any():
            print(compare_weeks(res.table, res.explanations).to_string(index=False))
