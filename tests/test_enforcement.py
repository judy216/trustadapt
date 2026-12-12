"""Week 13 (Student 3): FR-08 enforcement and the access decisions on the Week 13 scenarios.
Run: pytest -q tests/test_enforcement.py   (the network test needs Linux root, ip, nft and unshare; skipped otherwise)"""
import os
import shutil
import subprocess
import textwrap

import pandas as pd
import pytest

from trustadapt.enforcement.nft import Enforcer, ruleset, set_for, transition

CAM, SENSOR = "02:42:0a:4d:00:11", "02:42:0a:4d:00:13"


def test_sets_follow_the_baseline_ports():
    assert set_for("Trusted") is None
    assert set_for("Suspicious", (80, 1883)) == "suspicious"
    assert set_for("Suspicious", (1883,)) == "suspicious_mqtt"
    assert set_for("Quarantined") == "quarantined" and set_for("Blocked") == "blocked"
    with pytest.raises(ValueError):
        set_for("Unknown")


def test_transition_moves_one_mac():
    assert transition(CAM, None, "suspicious") == [f"add element bridge trustadapt suspicious {{ {CAM} }}"]
    assert transition(CAM, "suspicious", "blocked") == [
        f"delete element bridge trustadapt suspicious {{ {CAM} }}", f"add element bridge trustadapt blocked {{ {CAM} }}"]
    assert transition(CAM, "blocked", None) == [f"delete element bridge trustadapt blocked {{ {CAM} }}"]
    assert transition(CAM, "blocked", "blocked") == []


@pytest.mark.skipif(not shutil.which("nft"), reason="nft not installed")
def test_ruleset_is_valid_nftables():
    r = subprocess.run(["nft", "-c", "-f", "-"], input=ruleset(), text=True, capture_output=True)
    assert r.returncode == 0, r.stderr


def test_dry_run_logs_changes_only(tmp_path):
    calls = []
    enf = Enforcer(apply=False, audit_path=tmp_path / "audit.csv", runner=calls.append)
    enf.install()
    assert enf.update(CAM, "Trusted") is None                     # no change from the start state
    row = enf.update(CAM, "Suspicious", 70, "dropped", 1000.0)
    assert row["enforced"] == 0 and "suspicious" in row["nft"]
    assert enf.update(CAM, "Suspicious", 72) is None
    enf.update(SENSOR, "Suspicious", 65)
    assert "suspicious_mqtt" in enf.log[-1]["nft"]                # MQTT-only device
    assert calls == []                                             # dry-run never runs nft
    audit = pd.read_csv(tmp_path / "audit.csv")
    assert list(audit.new_level) == ["Suspicious", "Suspicious"] and len(audit) == 2


def test_apply_runs_one_transaction_per_change():
    calls = []
    enf = Enforcer(apply=True, runner=calls.append)
    enf.install()
    enf.update(CAM, "Suspicious")
    enf.update(CAM, "Blocked")
    enf.release(CAM)
    assert calls[0].startswith("table bridge trustadapt")         # the ruleset
    assert calls[2].count("\n") == 2                               # delete + add in one script
    assert "add element bridge trustadapt suspicious" in calls[3]  # released -> Suspicious


def test_failed_nft_does_not_record_the_change():
    def boom(_):
        raise subprocess.CalledProcessError(1, "nft")
    enf = Enforcer(apply=True, runner=boom)
    with pytest.raises(subprocess.CalledProcessError):
        enf.update(CAM, "Blocked")
    assert enf.current.get(CAM.lower(), "Trusted") == "Trusted" and enf.log == []


def test_week13_access_decisions():
    """Every attacked device is restricted in its first attack window, Blocked within 30 s and kept Blocked by the latch;
    no device without an attack ever leaves Trusted (docs/ACCESS_W13.md)."""
    from trustadapt.policy.check_w13 import attack_timeline, healthy_devices
    t = attack_timeline().dropna(subset=["Blocked after s"])
    assert len(t) == 7
    assert (t["Suspicious after s"] <= 10).all() and (t["Blocked after s"] <= 30).all()
    assert (t["final level"] == "Blocked").all() and t["awaiting release"].all()
    h = healthy_devices()
    assert not h["left Trusted"].any() and h["lowest score"].min() > 80


def _netns_ok():
    if os.name != "posix" or os.geteuid() != 0:
        return False
    if not all(shutil.which(x) for x in ("ip", "nft", "unshare")):
        return False
    return subprocess.run(["unshare", "-mn", "true"], capture_output=True).returncode == 0


@pytest.mark.skipif(not _netns_ok(), reason="needs Linux root with ip, nft and unshare")
def test_rules_really_filter_traffic(tmp_path):
    """Two network namespaces on a bridge named trustadapt0: the enforcer's rules allow and drop real TCP traffic."""
    rules = tmp_path / "rules.nft"
    rules.write_text(ruleset())
    probe = textwrap.dedent("""
        import socket, sys
        s = socket.socket(); s.settimeout(1)
        try:
            s.connect(("10.77.0.2", int(sys.argv[1]))); print("open")
        except OSError:
            print("blocked")
    """)
    (tmp_path / "probe.py").write_text(probe)
    script = textwrap.dedent(f"""
        set -e
        mkdir -p /run/netns; mount -t tmpfs tmpfs /run/netns
        ip link add trustadapt0 type bridge; ip link set trustadapt0 up
        for n in dev srv; do
          ip netns add $n; ip link add v-$n type veth peer name e-$n
          ip link set v-$n master trustadapt0 up; ip link set e-$n netns $n
        done
        ip netns exec dev ip link set e-dev address {CAM}
        ip netns exec dev ip addr add 10.77.0.11/24 dev e-dev; ip netns exec dev ip link set e-dev up
        ip netns exec srv ip addr add 10.77.0.2/24 dev e-srv; ip netns exec srv ip link set e-srv up
        ip netns exec srv python3 -c "
        import socket, threading, time
        for p in (1883, 8080):
            s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('10.77.0.2', p)); s.listen()
            threading.Thread(target=lambda s=s: [s.accept() for _ in iter(int, 1)], daemon=True).start()
        time.sleep(20)" &
        sleep 1
        p() {{ ip netns exec dev python3 {tmp_path}/probe.py $1; }}
        echo "trusted $(p 1883) $(p 8080)"
        nft -f {rules}
        nft add element bridge trustadapt suspicious '{{ {CAM} }}'
        echo "suspicious $(p 1883) $(p 8080)"
        nft -f - <<EOF2
        delete element bridge trustadapt suspicious {{ {CAM} }}
        add element bridge trustadapt blocked {{ {CAM} }}
        EOF2
        echo "blocked $(p 1883) $(p 8080)"
        nft delete element bridge trustadapt blocked '{{ {CAM} }}'
        echo "released $(p 1883) $(p 8080)"
    """)
    out = subprocess.run(["unshare", "-mn", "bash", "-c", script], capture_output=True, text=True, timeout=60)
    lines = dict(line.split(" ", 1) for line in out.stdout.splitlines() if line.split(" ")[0] in
                 ("trusted", "suspicious", "blocked", "released"))
    assert lines == {"trusted": "open open", "suspicious": "open blocked", "blocked": "blocked blocked",
                     "released": "open open"}, out.stdout + out.stderr
