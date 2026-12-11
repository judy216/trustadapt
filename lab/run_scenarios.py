"""Run the Week 13 test scenarios (FR-11) in the lab and write exact attack labels.

Run from the repository root, in WSL or Linux, with Docker running:
    python3 lab/run_scenarios.py --list          # show the plan and the total time
    python3 lab/run_scenarios.py all             # every scenario, one after another (about 1 h 40 min)
    python3 lab/run_scenarios.py N0 A1           # only some scenarios

For each scenario it records one pcap with scripts/capture.sh settings (lab bridge only, 128-byte headers, no
payloads) and starts every attack at its planned second. The device prints ATTACK_START / ATTACK_END with the
epoch time from inside the container, and those times go to data/raw/w13_labels.csv (one row per attack).
Output: data/raw/w13_<scenario>_<date_time>.pcap and data/raw/w13_labels.csv. Nothing leaves the lab network.
"""
from __future__ import annotations

import argparse
import csv
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from trustadapt.scenarios import DEVICES, LABEL_COLUMNS, SCENARIOS, by_id, check_scenarios  # noqa: E402

LAB = ROOT / "lab"
RAW = ROOT / "data" / "raw"
LABELS = RAW / "w13_labels.csv"
WARMUP_S = 60          # devices run normally for a minute before the first capture
GAP_S = 20             # pause between two captures


def sh(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=LAB, text=True, capture_output=True, **kw)


def start_lab() -> None:
    print("[lab] building and starting the lab (docker compose up -d --build) ...")
    r = sh(["docker", "compose", "up", "-d", "--build"])
    if r.returncode != 0:
        sys.exit(f"[lab] docker compose failed:\n{r.stderr}")
    running = sh(["docker", "compose", "ps", "--services", "--status", "running"]).stdout.split()
    missing = [d for d in DEVICES if d not in running]
    if missing:
        sys.exit(f"[lab] not running: {', '.join(missing)}")
    print(f"[lab] running. Warm-up {WARMUP_S} s ...")
    time.sleep(WARMUP_S)


def capture(pcap: Path, seconds: int) -> subprocess.Popen:
    """Same settings as scripts/capture.sh, in the background."""
    return subprocess.Popen(
        ["docker", "run", "--rm", "--net=host", "--cap-add=NET_ADMIN", "--cap-add=NET_RAW",
         "-v", f"{RAW}:/out", "nicolaka/netshoot", "sh", "-c",
         f"tcpdump -i trustadapt0 -n -s 128 -G {seconds} -W 1 -w /out/{pcap.name} && chmod a+r /out/{pcap.name}"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)


def run_attack(a, out: list) -> None:
    cmd = ["docker", "compose", "exec", "-T", a.device, "python", "device.py", "--attack", a.kind,
           "--seconds", str(a.seconds), "--rate", str(a.rate)]
    if a.kind == "exfil":
        cmd += ["--hosts", str(a.hosts)]
    r = sh(cmd)
    times = dict(line.split() for line in r.stdout.splitlines() if line.startswith("ATTACK_"))
    if "ATTACK_START" not in times or "ATTACK_END" not in times:
        out.append(f"{a.kind} on {a.device} printed no times (rebuild the lab image?): {r.stderr.strip()[:200]}")
        return
    out.append((a, float(times["ATTACK_START"]), float(times["ATTACK_END"])))


def run_scenario(s) -> None:
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    pcap = RAW / f"w13_{s.sid}_{stamp}.pcap"
    print(f"[{s.sid}] {s.title}: {s.duration_s} s -> data/raw/{pcap.name}")
    cap = capture(pcap, s.duration_s)
    t0 = time.monotonic()
    results, threads = [], []
    for a in sorted(s.attacks, key=lambda a: a.at_s):
        time.sleep(max(0.0, t0 + a.at_s - time.monotonic()))
        print(f"[{s.sid}]   {a.at_s:>4} s  {a.kind} on {a.device} for {a.seconds} s (rate {a.rate})")
        th = threading.Thread(target=run_attack, args=(a, results))
        th.start()
        threads.append(th)
    for th in threads:
        th.join()
    err = cap.communicate()[1]
    if cap.returncode != 0 or not pcap.exists():
        sys.exit(f"[{s.sid}] capture failed: {err.strip()[:300]}")
    problems = [r for r in results if isinstance(r, str)]
    if problems:
        sys.exit(f"[{s.sid}] " + "; ".join(problems))
    new = not LABELS.exists()
    with open(LABELS, "a", newline="") as fh:
        w = csv.writer(fh)
        if new:
            w.writerow(LABEL_COLUMNS)
        for a, t_start, t_end in results:
            w.writerow([s.sid, pcap.name, a.device, DEVICES[a.device], a.kind, a.rate, a.hosts,
                        f"{t_start:.3f}", f"{t_end:.3f}"])
    print(f"[{s.sid}] done: {pcap.stat().st_size / 1e6:.1f} MB, {len(results)} attack(s) labelled")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Week 13 test scenarios (FR-11)")
    ap.add_argument("scenarios", nargs="*", help="scenario ids, or 'all'")
    ap.add_argument("--list", action="store_true", help="show the plan and exit")
    a = ap.parse_args(argv)
    errors = check_scenarios()
    if errors:
        sys.exit("plan errors: " + "; ".join(errors))
    if a.list or not a.scenarios:
        total = sum(s.duration_s for s in SCENARIOS) + GAP_S * len(SCENARIOS) + WARMUP_S
        for s in SCENARIOS:
            att = ", ".join(f"{x.kind} {x.device} @{x.at_s}s/{x.seconds}s r{x.rate}" for x in s.attacks) or "no attack"
            print(f"{s.sid:3} {s.duration_s:>5} s  {s.title:28} {att}")
        print(f"total about {total // 60} min")
        return 0
    chosen = list(SCENARIOS) if a.scenarios == ["all"] else [by_id(x) for x in a.scenarios]
    RAW.mkdir(parents=True, exist_ok=True)
    start_lab()
    for i, s in enumerate(chosen):
        if i:
            time.sleep(GAP_S)
        run_scenario(s)
    print(f"All done. Send the pcaps and {LABELS.relative_to(ROOT)}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
