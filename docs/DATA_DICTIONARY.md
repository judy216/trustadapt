# Data Dictionary - feature table (FR-03)

One row per **device x 10 s window** (`window_start` = epoch seconds, multiple of 10).
Column order = Week 8 report, Section 4. 12 columns form the ML vector (`ML_FEATURES` in `schema.py`).
Windows with no traffic are still emitted (all rates/counts/sizes/activity = 0), so the rhythm is steady.

| Column | Type | In ML vector | Definition (as implemented) |
|---|---|---|---|
| window_start | float | no | Start of the 10 s window, epoch seconds (metadata) |
| device_mac | str | no | Device MAC (key of the devices table, FR-01), lower-case |
| ip_src | str | no | Device IP in the dominant flow of the window (empty if no traffic) |
| ip_dst | str | no | Peer IP in the dominant flow |
| port_src | int | no | Device port in the dominant flow (0 if no traffic) |
| port_dst | int | no | Peer port in the dominant flow |
| protocol_type | enum | no | TCP / UDP / ICMP of the dominant flow (empty if no traffic) |
| app_protocol | enum | no | MQTT / HTTP / CoAP / OTHER, inferred **from port_dst only** (nDPI off) |
| packet_rate_10s | float | yes | (packets sent + received by the device in the window) / 10 |
| bytes_sent_rate | float | yes | Link-layer bytes **sent by the device** in the window / 10 |
| connection_count | int | yes | Connections **initiated** by the device in the window (TCP: SYN seen; UDP/ICMP: new flow) |
| new_destination_count | int | yes | Destination IPs of initiated connections never contacted before by this device |
| activity_time | float | yes | Distinct seconds of the window with >= 1 packet (0-10) |
| mean_packet_size | float | yes | Mean frame length (bytes) of all packets of the device in the window |
| std_packet_size | float | yes | Population std of frame length (0 if < 2 packets) |
| mean_inter_arrival | float | yes | Mean gap (ms) between consecutive packets of the device in the window (0 if < 2 packets) |
| std_inter_arrival | float | yes | Population std of those gaps (ms) |
| traffic_spike_flag | 0/1 | yes | 1 if packet_rate_10s > max(3 x baseline mean, baseline mean + 3 x baseline std); 0 during LEARNING |
| unusual_port_flag | 0/1 | yes | 1 if the device sent traffic in the window to a destination port outside its baseline whitelist; 0 during LEARNING |
| failed_conn_count | int | yes | TCP connections initiated in the **last 60 s** (this + previous 5 windows) with SYN but no SYN-ACK. A SYN and its retransmissions (same 5-tuple, within 64 s) count as one attempt |

## baseline JSON (per device) - for Student 2 (FR-04 / FR-06)

`complete`, `windows_used` (50), `mean_packet_rate`, `std_packet_rate`, `spike_threshold` (the packet rate above which the spike
flag fires), `port_whitelist`, `known_destinations` (peers the device sent traffic to in the 50 baseline windows only, including sessions already open when the capture started), `ml_mean` and `ml_std` (mean / population std of the 12 ML values over the baseline windows).
Features with `ml_std == 0` (e.g. new_destination_count) need the zero-std rule from the Trust Score design.

**Two baseline formats (bug B8, checked in Week 11).** The system has two baseline files and both are correct:

| | Pipeline JSON (`<stem>_baseline.json`) | Detector profile (`BaselineProfile.save`, one file per device) |
|---|---|---|
| Written by | `features/extract.py` | `baseline/baseline_profile.py` |
| Layout | `ml_mean` / `ml_std` as `{feature: value}` | `mean` / `std` as 12-value arrays in `ML_FEATURES` order, plus thresholds and the model file |
| Mean | same 50 windows, identical values | same |
| Std | raw population std (can be 0) | floored: `max(ABS_FLOOR[f], 5% x abs(mean))` |
| Used for | flags (`spike_threshold`, whitelist), dashboard charts | detector z-scores and Trust Score |

To get the profile's std from the pipeline JSON, apply the same floor: `dashboard.contract.std_floor(feature, mean)`.
On the real normal capture the means match exactly and the floored stds match for all 3 devices x 12 features.
Before Week 11 the dashboard applied only the absolute floor, so for cam-01 `std_packet_size` it divided by 14.7 instead
of 27.8 and showed a z-score about 1.9x larger than the detector's.

## Units and conventions
* Sizes are **link-layer frame lengths** (same as Wireshark `frame.len`). Not payload size.
* Inter-arrival times are in **milliseconds**; rates are per second.
* LEARNING = first 50 windows of a device (about 8 min). Both flags are 0 there. When a baseline JSON is
  passed with `--baseline-from`, the LEARNING state is skipped and flags are computed from window 1.

## ports file (`<stem>_ports.csv`)
One row per **device x window x destination port the device sent traffic to** (same traffic that feeds `unusual_port_flag`).
The feature table names only the busiest flow, so use this file when every port is needed (for example access-policy rules).

| Column | Type | Definition |
|---|---|---|
| window_start | float | Same as the feature table |
| device_mac | str | Device MAC |
| port_dst | int | Destination port (0 for ICMP) |
| protocol_type | enum | TCP / UDP / ICMP |
| app_protocol | enum | Inferred from `port_dst` only (best guess; port 443 is labelled HTTP) |
| packets_sent | int | Packets the device sent to that port in the window |
| flows | int | Flow pieces that carried them |
| outside_whitelist | 0/1 | 1 if the port is outside the device's baseline whitelist and the device is past LEARNING |

## SQLite table `feature_vectors` (optional, `--db`)
The 20 columns of the feature table in the same order and names. Types: `window_start` REAL, text columns TEXT, counts and flags
INTEGER, rates/sizes REAL. Week 11: an extra first column `capture` (TEXT, the file stem, e.g. `attack_20261119_030826`);
primary key `(capture, device_mac, window_start)`; writing a window again replaces its row. A Week 10 file without the column is
upgraded on first use (old rows get `capture = ''`). The file is opened in WAL mode so another process can read while the pipeline
writes. Captures are kept apart by name, so the two synthetic captures (same timestamps) no longer overwrite each other.
`read_feature_vectors(db, capture=..., since=...)` returns the 20 CSV columns only, in the CSV order.

## SQLite table `explanations` (FR-09, Week 12)
Written by `store/explanations.py` (same SQLite file as `feature_vectors`, which is not changed). One row per capture x device x
scored window; primary key `(capture, device_mac, window_start)`; writing a window again replaces its row.

| Column | Type | Definition |
|---|---|---|
| capture | TEXT | Capture name, as in `feature_vectors` |
| device_mac | TEXT | Device MAC, lower-case |
| window_start | REAL | Start of the 10 s window, epoch seconds |
| timestamp | TEXT | `window_start` as ISO 8601 UTC |
| old_score, new_score | REAL | Trust Score before and after the window (engine) |
| trust_level, access_decision | TEXT | Level of the new score and its access sentence (engine) |
| penalty | REAL | Points lost in the window (0 for a normal window) |
| method | TEXT | `shap` / `zscore` / `none`: how the points were split (`XAI_WEEK12.md` section 1) |
| penalty_split | TEXT (JSON) | {feature: points lost}; adds up to `penalty`. The one split per window that is shown, saved and audited (FR-14); the engine's internal `contributions` are not stored here |
| shap_values | TEXT (JSON) | {feature: SHAP value} for all 12 ML features, in path-length units |
| text | TEXT | The explanation shown on the dashboard: headline, up to 3 reasons, access line |

## Frame sizes and packet counts
Packet counts, `bytes_sent_rate`, `mean_packet_size`, `std_packet_size` and the inter-arrival values refer to **link-sized frames**: a TCP frame
larger than `--mtu` (default 1514 bytes) is split into the frames a normal Ethernet link would carry (see `resegment.py`), because segmentation
offload on the capture interface merges them. With `--mtu 0` frames are used exactly as captured.

## TCP endings (checked in Week 11, `tests/test_tcp_endings.py`)
| Case | connection_count | failed_conn_count |
|---|---|---|
| Normal session closed with FIN | 1 | 0 |
| Session closed with RST (from the server or the device) after the handshake | 1 | 0 |
| SYN answered by RST (closed port) | 1 | 1 |
| SYN with no answer, retried at 1, 3, 7, 15, 31 s | 1 | 1 (was 3 before Week 11: the 10 s timeout cut the retries into 3 flow pieces) |
| SYN retried, answered on a later retry | 1 | 0 |
| Session longer than 10 s (cut into pieces by the active timeout) | 1 | 0 |
| RST with no SYN (session that started before the capture) | 0 | 0 |
| Same 5-tuple reused within 10 s after FIN | 1 (should be 2) | 0 |

The last row is a known limit: NFStream keeps one flow while packets on the same 5-tuple are less than 10 s apart.
Linux keeps a closed client port in TIME_WAIT for 60 s, so normal devices do not reuse it that fast.

## Speed (Week 11, synthetic capture with the attack scenario, Linux container)
| Capture | pcap size | rows | extract | validate |
|---|---|---|---|---|
| 12 min | 19.4 MB | 216 | 2.3 s | - |
| 60 min | 26.6 MB | 1,080 | 4.7 s | 7.4 s |

About 12 s for one hour of traffic from 3 devices (peak memory about 270 MB), so speed is not a limit for the demo.
Windows with Npcap is slower and some nfstream tests can hang there; run large captures in WSL.
