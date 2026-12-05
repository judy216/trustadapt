"""Week 11 (Student 1): how the pipeline counts TCP connections that end with FIN, RST, no answer or retries.

One pcap, one scenario every 70 s on cam-01 (so the rolling 60 s failed count of one never reaches the next).
Run: pytest -q tests/test_tcp_endings.py
"""
import pytest
from scapy.all import Ether, IP, TCP, Raw
from trustadapt.features import synth
from trustadapt.features.extract import extract_flows, prepare_flows

CAM, SRV = synth.DEVICES["cam-01"][0], synth.CLOUD_MAC
CIP, SIP = synth.DEVICES["cam-01"][1], "10.77.0.100"
T0 = synth.T0

def c2s(f, cp, **kw): return Ether(src=CAM, dst=SRV)/IP(src=CIP, dst=SIP)/TCP(sport=cp, dport=80, flags=f, **kw)
def s2c(f, cp, **kw): return Ether(src=SRV, dst=CAM)/IP(src=SIP, dst=CIP)/TCP(sport=80, dport=cp, flags=f, **kw)

def session(b, t, cp, end="fin", data_s=0.5):
    b.add(t, c2s("S", cp)); b.add(t+.002, s2c("SA", cp)); b.add(t+.004, c2s("A", cp))
    b.add(t+data_s, c2s("PA", cp)/Raw(b"x"*200)); b.add(t+data_s+.002, s2c("PA", cp)/Raw(b"y"*800))
    te = t + data_s + .01
    if end == "fin":
        b.add(te, c2s("FA", cp)); b.add(te+.002, s2c("FA", cp)); b.add(te+.004, c2s("A", cp))
    elif end == "rst_srv":
        b.add(te, s2c("R", cp))
    elif end == "rst_cli":
        b.add(te, c2s("R", cp))
    return te + .01

def build(path):
    b = synth.Builder(3)
    S = {}
    t = T0 + 5
    S["A_fin"] = (t, 1, 0); session(b, t, 40001, "fin"); t += 70
    S["B_rst_from_server"] = (t, 1, 0); session(b, t, 40002, "rst_srv"); t += 70
    S["C_rst_from_client"] = (t, 1, 0); session(b, t, 40003, "rst_cli"); t += 70
    S["D_refused_syn_rst"] = (t, 1, 1); b.add(t, c2s("S", 40004)); b.add(t+.001, s2c("RA", 40004)); t += 70
    S["E_no_answer_3_retx_3s"] = (t, 1, 1)
    for d in (0, 1, 3): b.add(t+d, c2s("S", 40005))
    t += 70
    S["F_no_answer_retx_31s"] = (t, 1, 1)                       # retries cross the 10 s timeout -> 3 flow pieces
    for d in (0, 1, 3, 7, 15, 31): b.add(t+d, c2s("S", 40006))
    t += 70
    S["G_port_reuse_after_fin"] = (t, 2, 0); e = session(b, t, 40007, "fin"); session(b, e + 2, 40007, "fin"); t += 70
    S["J_answered_on_4th_retry"] = (t, 1, 0)
    for d in (0, 1, 3, 7): b.add(t+d, c2s("S", 40010))
    b.add(t+7.002, s2c("SA", 40010)); b.add(t+7.004, c2s("A", 40010)); b.add(t+7.5, c2s("FA", 40010)); b.add(t+7.502, s2c("FA", 40010))
    t += 70
    S["H_long_session_25s"] = (t, 1, 0)
    b.add(t, c2s("S", 40008)); b.add(t+.002, s2c("SA", 40008)); b.add(t+.004, c2s("A", 40008))
    for k in range(1, 25): b.add(t+k, c2s("PA", 40008)/Raw(b"x"*100)); b.add(t+k+.002, s2c("A", 40008))
    b.add(t+25.1, c2s("FA", 40008)); b.add(t+25.102, s2c("FA", 40008)); b.add(t+25.104, c2s("A", 40008)); t += 70
    S["I_stray_rst_no_syn"] = (t, 0, 0); b.add(t, s2c("R", 40009)); t += 70
    b.write(path)
    return S



@pytest.fixture(scope="module")
def pieces(tmp_path_factory):
    path = tmp_path_factory.mktemp("tcp") / "tcp.pcap"
    scenarios = build(path)
    f = prepare_flows(extract_flows(path))
    return scenarios, f[f.protocol == 6]


def _counts(pieces, name):
    scenarios, f = pieces
    t, want_init, want_fail = scenarios[name]
    g = f[(f.bidirectional_first_seen_ms >= t * 1000 - 1) & (f.bidirectional_first_seen_ms < (t + 60) * 1000)]
    return (int(g.initiated.sum()), int(g.failed.sum())), (want_init, want_fail)


@pytest.mark.parametrize("name", ["A_fin", "B_rst_from_server", "C_rst_from_client", "D_refused_syn_rst",
                                  "E_no_answer_3_retx_3s", "F_no_answer_retx_31s", "H_long_session_25s",
                                  "I_stray_rst_no_syn", "J_answered_on_4th_retry"])
def test_tcp_endings(pieces, name):
    got, want = _counts(pieces, name)
    assert got == want, f"{name}: (initiated, failed) = {got}, expected {want}"


@pytest.mark.xfail(strict=True, reason="known limit: NFStream keeps one flow when the same 5-tuple is reused "
                                       "within the 10 s idle timeout; Linux TIME_WAIT (60 s) makes this rare")
def test_port_reuse_within_10s_counts_two(pieces):
    got, want = _counts(pieces, "G_port_reuse_after_fin")
    assert got == want
