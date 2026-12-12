# Week 13 integration check – Student 5

Every Week 13 capture passed both checks planned for "after every new capture": the explanation validation
(all checks PASS on all nine captures) and the end-to-end test (45 of 45).

## Explanation validation (`python -m trustadapt.explain.validate`)

Now also runs on every capture in `data/processed/w13/` (`run_w13()`), after the real and synthetic captures.

| Check | What | Checked on 9 captures | Failed |
|---|---|---|---|
| V1–V4 | Values, normal mean, floored std and z equal the raw CSV and the baseline (12 features) | 15,780 each | 0 |
| V5, V9 | Values physically possible; traffic-spike flag matches the threshold | 1,315 each | 0 |
| V6, V7 | Reason sentences print the right values and direction | 198 / 197 | 0 |
| V8 | Unusual-port flag backed by the ports file | 49 | 0 |
| M1–M4, M8, M10 | One explanation per scored window; points add up to the penalty; score arithmetic; SHAP adds up | 1,315 each (M1: 18) | 0 |
| M5–M7, M9 | Method follows the detector (z-split 62 windows, SHAP 10 windows) | 72 anomalous windows | 0 |

## End-to-end test (`pytest -q tests/test_e2e_week13.py`)

The Week 11 chain on each of the nine captures (9 × 5 = 45 tests):

| Test | Checks | Result |
|---|---|---|
| C0 | Features rebuilt from each pcap with `--drop-partial` equal the committed CSV (needs the pcaps in `data/raw/`) | 9/9 |
| C1 | Scoring from the SQLite store gives exactly the CSV result | 9/9 |
| C2 | Attacked devices end Blocked and latched, every other device Trusted (from the real attack times) | 9/9 |
| C3 | The enforcer (dry-run) moves exactly the attacked MACs, ending in the `blocked` set | 9/9 |
| C4 | Every anomalous window is explained, saved in the store and displayed with the same text | 9/9 |

## Whole test suite

All tests on Linux: 356 passed, 1 expected failure (the NFStream port-reuse limit, B21). On Windows,
tests that need nft or Linux network namespaces are skipped.

## Bug log after Week 13

Closed: B3, B11, B16, B17, B18. New and open: B19 (one-sided z), B20 (access level of a device with no baseline).
Known limit: B21. Still open from earlier weeks: B7, B13, B14, B15.
