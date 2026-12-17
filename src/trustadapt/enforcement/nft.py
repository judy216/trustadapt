"""FR-08 enforcement: turns the FR-07 access levels into nftables rules on the lab bridge, with an audit log (FR-14).

Design: docs/ACCESS_ENFORCEMENT_REVIEW.md Section 6.
  * One `bridge` table on trustadapt0 with a MAC set per restricted level; a Trusted device is in no set.
  * A level change moves the MAC from one set to another in ONE `nft -f` transaction (all or nothing), no rule rebuild.
  * Dry-run by default (policy.settings.ENFORCE = False, finding F6): every change is written to the audit log with the
    exact nft commands it would run, but nothing is installed.
  * Fail-safe: the enforcer only acts on level changes. Missing data never moves a device, and stopping the program leaves
    the installed sets as they are (a Blocked device stays blocked).

    python -m trustadapt.enforcement.nft --ruleset                 # print the table (check with: nft -c -f -)
    python -m trustadapt.enforcement.nft --scenario A1             # dry-run on a Week 13 capture, audit log to stdout
"""
from __future__ import annotations

import argparse
import csv
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

from trustadapt.policy import settings

TABLE = "trustadapt"
BRIDGE = "trustadapt0"
BROKER = ("10.77.0.2", 1883)          # MQTT, used by every device
CLOUD = ("10.77.0.100", 80)           # HTTP, used by cam-01 and therm-01
SETS = ("suspicious", "suspicious_mqtt", "quarantined", "blocked")
DEFAULT_WHITELIST = {                 # port_whitelist of the baselines (2026-11-19 and Week 13 N0)
    "02:42:0a:4d:00:11": (80, 1883),
    "02:42:0a:4d:00:12": (80, 1883),
    "02:42:0a:4d:00:13": (1883,),
}
AUDIT_COLUMNS = ["time", "device_mac", "window_start", "old_level", "new_level", "score", "reason", "enforced", "nft"]


def ruleset() -> str:
    """The whole table. Loading it flushes and recreates the table, so it is safe to run twice."""
    b_ip, b_port = BROKER
    c_ip, c_port = CLOUD
    return f"""table bridge {TABLE} {{
}}
flush table bridge {TABLE}
table bridge {TABLE} {{
  set suspicious      {{ type ether_addr; comment "Suspicious, MQTT + HTTP devices"; }}
  set suspicious_mqtt {{ type ether_addr; comment "Suspicious, MQTT-only devices"; }}
  set quarantined     {{ type ether_addr; comment "Quarantined: ARP only"; }}
  set blocked         {{ type ether_addr; comment "Blocked: nothing, until an administrator releases it"; }}
  chain forward {{
    type filter hook forward priority 0; policy accept;
    ether saddr @blocked drop
    ether daddr @blocked drop
    ether saddr @quarantined ether type ip drop
    ether saddr @suspicious ip daddr {b_ip} tcp dport {b_port} accept
    ether saddr @suspicious ip daddr {c_ip} tcp dport {c_port} accept
    ether saddr @suspicious ether type ip drop
    ether saddr @suspicious_mqtt ip daddr {b_ip} tcp dport {b_port} accept
    ether saddr @suspicious_mqtt ether type ip drop
  }}
}}
"""


def set_for(level: str, whitelist: Iterable[int] = ()) -> str | None:
    """The MAC set of a level; None for Trusted. Suspicious uses the device's own baseline ports (Section 4)."""
    if level == "Trusted":
        return None
    if level == "Suspicious":
        return "suspicious" if CLOUD[1] in set(whitelist) else "suspicious_mqtt"
    if level == "Quarantined":
        return "quarantined"
    if level == "Blocked":
        return "blocked"
    raise ValueError(f"unknown level {level!r}")


def transition(mac: str, old_set: str | None, new_set: str | None) -> list[str]:
    """nft commands that move one MAC between sets (run together in one `nft -f` file = one transaction)."""
    mac = mac.lower()
    cmds = []
    if old_set and old_set != new_set:
        cmds.append(f"delete element bridge {TABLE} {old_set} {{ {mac} }}")
    if new_set and new_set != old_set:
        cmds.append(f"add element bridge {TABLE} {new_set} {{ {mac} }}")
    return cmds


def run_nft(script: str) -> None:
    subprocess.run(["nft", "-f", "-"], input=script, text=True, check=True, capture_output=True)


@dataclass
class Enforcer:
    """Applies level changes. apply=False (dry-run) only writes the audit log."""
    apply: bool = settings.ENFORCE
    whitelist: dict = field(default_factory=lambda: dict(DEFAULT_WHITELIST))
    audit_path: Path | None = None
    runner: Callable[[str], None] = run_nft
    current: dict = field(default_factory=dict)       # mac -> level name now in force
    log: list = field(default_factory=list)

    def install(self) -> None:
        if self.apply:
            self.runner(ruleset())

    def update(self, device_mac: str, level: str, score: float = float("nan"), reason: str = "",
               window_start: float | None = None) -> dict | None:
        """Call once per device and window with the level that APPLIES (policy trust_level). Returns the audit row of a
        change, None when nothing changed."""
        mac = device_mac.lower()
        old = self.current.get(mac, "Trusted")         # a device never seen is in no set
        if level == old:
            return None
        cmds = transition(mac, set_for(old, self.whitelist.get(mac, ())), set_for(level, self.whitelist.get(mac, ())))
        if self.apply and cmds:
            self.runner("\n".join(cmds) + "\n")       # raises on failure: the level is not recorded as changed
        self.current[mac] = level
        row = {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"), "device_mac": mac,
               "window_start": window_start, "old_level": old, "new_level": level, "score": round(float(score), 2),
               "reason": reason, "enforced": int(self.apply), "nft": " ; ".join(cmds)}
        self.log.append(row)
        if self.audit_path:
            new = not self.audit_path.exists()
            with open(self.audit_path, "a", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=AUDIT_COLUMNS)
                if new:
                    w.writeheader()
                w.writerow(row)
        return row

    def apply_table(self, levels) -> list[dict]:
        """Feed a whole access_levels_table() in time order; returns the audit rows of the changes."""
        rows = []
        for r in levels.sort_values(["window_start", "device_mac"], kind="stable").itertuples():
            out = self.update(r.device_mac, r.trust_level, getattr(r, "score", float("nan")),
                              getattr(r, "reason", ""), r.window_start)
            if out:
                rows.append(out)
        return rows

    def release(self, device_mac: str) -> dict | None:
        """Administrator release (F1): the caller has already called DevicePolicy.release(); the device is Suspicious."""
        return self.update(device_mac, "Suspicious", reason="released")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="FR-08 nftables enforcement (dry-run unless --apply)")
    ap.add_argument("--ruleset", action="store_true", help="print the nftables table and exit")
    ap.add_argument("--scenario", help="Week 13 scenario id: replay its access levels through the enforcer")
    ap.add_argument("--apply", action="store_true", help="really run nft (Linux, root, lab bridge present)")
    ap.add_argument("--audit", type=Path, default=None, help="CSV audit log to append to")
    ap.add_argument("--release", metavar="MAC", default=None, help="Administrator release (F1): move MAC to Suspicious")
    a = ap.parse_args(argv)
    if a.release:
        enf = Enforcer(apply=a.apply, audit_path=a.audit)
        row = enf.release(a.release)
        w = csv.DictWriter(sys.stdout, fieldnames=AUDIT_COLUMNS)
        w.writeheader()
        if row:
            w.writerow(row)
        return 0
    if a.ruleset or not a.scenario:
        print(ruleset())
        return 0
    from trustadapt.policy.check_w13 import scenario_levels
    enf = Enforcer(apply=a.apply, audit_path=a.audit)
    enf.install()
    rows = enf.apply_table(scenario_levels(a.scenario))
    w = csv.DictWriter(sys.stdout, fieldnames=AUDIT_COLUMNS)
    w.writeheader()
    w.writerows(rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
