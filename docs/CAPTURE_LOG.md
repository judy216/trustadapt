# Capture Log

Fill one row per capture. Only the isolated lab network (`trustadapt0`) is captured - never the home,
university or any network the team does not own. Captures keep **headers only** (snaplen 128).

| # | File (data/raw/) | Date / time | Scenario | Duration | Devices up | Attack commands (time offset) | Packets | Validated (PASS/FAIL) | Notes |
|---|---|---|---|---|---|---|---|---|---|
| 1 | normal_20261119_024550.pcap | 2026-11-19 02:45:50 | normal | 720 s (72 windows) | cam-01, therm-01, sensor-01 | - | 4,873 (496,081 B) | PASS (ta-validate, code commit <3542485>); frame-size warning expected, see notes | baseline source; re-processed with the Week 10 code (commit <3542485>); offload merged TCP frames (largest frame 7,066 B), corrected by re-segmentation (--mtu 1514) |
| 2 | attack_20261119_030826.pcap | 2026-11-19 03:08:26 | attack | 730 s (73 windows) | same | flood @430 s, scan @530 s, exfil @640 s (offsets read from the CSV) | 21,632 (2,750,878 B) | PASS (ta-validate, code commit <3542485>); frame-size warning expected, see notes | uses the baseline from the normal capture; re-processed with the Week 10 code (commit <3542485>); offload merged TCP frames (largest frame 31,922 B), corrected by re-segmentation (--mtu 1514) |

## pcap fingerprints (Week 11, bug B4)
| File | SHA-256 |
|---|---|
| normal_20261119_024550.pcap | `2e0cdd3fc840a7841188990d9c4e47be101d97cea68437ca483047765b52eaa6` |
| attack_20261119_030826.pcap | `1fbf01bb942b3afc363e6668a9ea3fbdf26d55b4b7d6507f4287c408b1753526` |

Checked on 2026-12-05 with the pcaps from Fatimah: `reproduce` gave PASS, so every file in `data/processed/` for these
two captures (features, ports, baseline) comes from these exact pcaps and the current code.

## Checking that data/processed/ comes from these pcaps (bug B4)
The pcaps stay out of the repository. Whoever has them can confirm that the committed CSV / JSON files come from
them and from the current code:
```bash
python -m trustadapt.features.reproduce data/raw/normal_20261119_024550.pcap data/raw/attack_20261119_030826.pcap
```
It prints the SHA-256 and packet count of each pcap (copy them into the table above) and PASS if the regenerated
features, ports and baseline files match the committed ones.

## Scenario timeline for the attack capture (720 s)
| Offset | Action (second terminal) | Expected feature reaction on cam-01 |
|---|---|---|
| 0-300 s | nothing (normal behaviour) | no flags |
| 300 s | `docker compose exec cam-01 python device.py --attack flood --seconds 60` | traffic_spike_flag = 1, unusual_port_flag = 1 (port 9999), packet_rate x50 |
| 400 s | `docker compose exec cam-01 python device.py --attack scan --seconds 30` | failed_conn_count rises, unusual_port_flag = 1 |
| 500 s | `docker compose exec cam-01 python device.py --attack exfil --seconds 60` | new_destination_count > 0 (8 hosts), unusual_port_flag = 1, bytes_sent_rate high |

## What the first real attack capture showed (cam-01, offsets from the first window)
| Offset | Observed |
|---|---|
| 0-420 s | no flags |
| 430-490 s | UDP flood to port 9999: `traffic_spike_flag` = 1 and `unusual_port_flag` = 1, packet rate up to 241 pkt/s |
| 530-560 s | scan: `unusual_port_flag` = 1 from 530 s, `traffic_spike_flag` = 1 from 540 s (the first window, 13.6 pkt/s, is below the threshold of 15.6), up to 201 connections per window; `failed_conn_count` is above 0 from 530 s to 610 s (peak 592) because it is a rolling 60 s count |
| 640-700 s | exfiltration to port 8080: 8 new destinations in the first window, `unusual_port_flag` = 1 until 700 s, `traffic_spike_flag` = 1 until 690 s; the mean packet size is 4,700-6,600 B because offload merged the frames (corrected by re-segmentation) |
| other devices | no flags in the whole attack capture |
The operator started the attacks later than the planned 300 / 400 / 500 s; the table above is what the data shows.
