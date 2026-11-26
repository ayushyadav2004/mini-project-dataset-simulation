# Home Wi-Fi Dataset Audit

## Scope and method

Audited the existing bundle `studio-20261126T111801Z-e8630134` at
`data/simulation_studio/studio-20261126T111801Z-e8630134/`. Read the on-disk
manifest, raw run metadata, PCAP, packet/event ground truth, CSVs, six feature
manifests and telemetry JSONL. Fetched the dataset ZIP from the local Studio export
endpoint into memory and inspected it without saving or changing the dataset.

No source code or dataset files were modified. No dataset was generated and no model
was trained.

## Executive findings

- The completed bundle is a **250-packet** run, not a 500-packet run. Both
  `metadata/studio_dataset_manifest.json` and
  `raw/studio-20261126T111801Z-e8630134-run-001_metadata.json` record
  `packet_limit: 250`. The PCAP, packet truth and packet feature CSV each contain
  exactly 250 records. The saved artifacts do not contain the browser's submitted
  form value or POST body, so they cannot establish why the UI was believed to request
  500. The auditable fact is that the backend's persisted effective configuration was
  250; this bundle must not be represented as a 500-packet run.
- The PCAP contains **250 readable Ethernet frames**. Packet indices 0–249 are unique
  and contiguous; packet truth, packet features and PCAP agree on timestamp, IP
  endpoints, protocol, label and attack family for every packet.
- All six synthetic attack families occur in packet truth and event truth. All 46
  events link to their packet records by `event_id`/`scenario_id`; event packet counts,
  labels, families and referenced network flow IDs match the packet records.
- Five representation families are present as six CSVs (graph edges and nodes are
  separate). Every CSV column is classified exactly once by its feature manifest;
  no missing, extra or multiply classified columns were found.
- The ZIP has 18 members: the 17 manifest-listed artifacts plus the dataset manifest.
  ZIP CRC validation passed, and all 17 archived artifacts match their manifest
  SHA-256 and size.
- Wi-Fi/router telemetry is separate synthetic metadata. There are 84 telemetry
  records, including 12 DHCP lease records and 46 synthetic NAT mapping records.
  There are **no DHCP packets** in the PCAP. There are 13 DNS packets (7 queries,
  6 responses).
- The router gateway MAC occurs in all 250 Ethernet frames. The router gateway IP
  (`192.168.50.1`) and synthetic NAT IP (`198.51.100.1`) are not IPv4 endpoints in
  the PCAP and are not graph nodes; gateway/NAT identity is represented in raw
  metadata and telemetry, not as an IP-level communication node.

## Dataset identity and configuration

`metadata/studio_dataset_manifest.json` records:

| Field | Value |
|---|---|
| Dataset status | `completed` |
| Mode | `home_wifi` |
| Run | `studio-20261126T111801Z-e8630134-run-001` |
| Topology/profile | `family_home` / `mixed_household` |
| Template set | `home_synthetic_v1` |
| Seed | `2026112600` |
| Persisted packet limit and actual total | `250` / `250` |
| Packet labels | 175 benign / 75 malicious |
| Event records | 46 |
| Household devices | 12 |
| Synthetic transmission | Disabled |
| Models trained | No |

The selected benign activities were `web_browsing`, `youtube_streaming`,
`ott_streaming`, `online_gaming`, `video_conferencing`, `file_transfer`,
`social_media`, and `dns_resolution`. All eight appear in benign packet truth.

### Packet-limit discrepancy

The dataset manifest, run metadata, Studio validation summary, and PCAP all agree on
250. The current frontend constructs `packet_limit` from the number input, the backend
validates that integer and passes the validated value to the simulator, and the
completion validator rejects a run whose generated count differs from that value.
However, there is no persisted copy of the input value displayed in the browser or
the original `/api/jobs` request body for this run. Therefore:

- **Verified:** the effective configuration accepted and recorded for this bundle was
  250, and the generator produced 250.
- **Not verifiable from this bundle:** whether the browser displayed 500 at submit
  time, whether it sent 500, or whether the user was inspecting a different form/job.
- **Not supported by the evidence:** that 250 packets were silently dropped from a
  recorded 500-packet run.

## PCAP and ground-truth reconciliation

### PCAP

File: `raw/studio-20261126T111801Z-e8630134-run-001.pcap`

- Read with Scapy: 250 packets; 250 Ethernet frames.
- SHA-256: `cf5a51254a973e5043fd92836debc0e24afb0e07247f5501bb3e9ea94645a76d`
- Protocol counts: 166 TCP, 84 UDP.
- DNS: 13 packets; 7 queries (`dns_qr=0`) and 6 responses (`dns_qr=1`).
- DHCP: 0 packets.
- IP direction labels in packet truth: 178 `lan_to_external`, 72
  `external_to_lan`; no LAN-to-LAN packet direction was observed.
- The router MAC `02:50:00:00:00:01` appears as source on 72 frames and destination
  on 178 frames. The router IP and synthetic NAT IP do not occur as IPv4 packet
  endpoints.

### Packet truth

File: `ground_truth/studio-20261126T111801Z-e8630134-run-001_packets.jsonl`

- 250 JSONL records; `packet_index` is unique and covers exactly 0–249.
- Labels: 175 `benign`, 75 `malicious`.
- Counts by `attack_family`:

| Family | Packet records |
|---|---:|
| `abnormal_packet_size` | 5 |
| `connection_spike` | 23 |
| `dos_burst` | 12 |
| `failed_auth` | 10 |
| `port_scan` | 14 |
| `udp_anomaly` | 11 |
| **Malicious total** | **75** |
| `benign` | 175 |

Packet-truth fields:
`application_family`, `application_label`, `attack_family`, `dst_device_id`,
`dst_device_role`, `dst_device_type`, `flow_id`, `label`, `network_direction`,
`packet_index`, `scenario_flow_id`, `scenario_id`, `scenario_template_id`,
`src_device_id`, `src_device_role`, `src_device_type`, `studio_dataset_id`,
`synthetic_wifi`, `telemetry_source`, `template_family_id`, `template_set_id`,
`timestamp`, `topology_id`, `traffic_activity`, `traffic_profile_id`.

All 250 packet rows matched their PCAP packet and packet-feature row on index,
timestamp, source/destination IP, protocol, label and family. No mismatch was found.

### Event truth

File: `ground_truth/studio-20261126T111801Z-e8630134-run-001_events.jsonl`

- 46 event records: 34 benign and 12 malicious.
- Each event's `event_id` matched packet `scenario_id`.
- All 46 `simulated_packet_count` values matched the number of packet records for that
  event; their sum is 250.
- All event labels and families matched their linked packets.
- For all 46 events, `network_flow_ids` exactly matched the set of linked packet
  `flow_id` values.

| Family | Event records | Linked packet records |
|---|---:|---:|
| `abnormal_packet_size` | 1 | 5 |
| `connection_spike` | 3 | 23 |
| `dos_burst` | 2 | 12 |
| `failed_auth` | 2 | 10 |
| `port_scan` | 2 | 14 |
| `udp_anomaly` | 2 | 11 |
| **Malicious total** | **12** | **75** |
| `benign` | 34 | 175 |

Event-truth fields:
`application_family`, `application_label`, `attack_family`, `dst_device_id`,
`dst_device_role`, `dst_device_type`, `dst_host`, `end_timestamp`, `event_id`,
`exact_trace_signature`, `label`, `network_direction`, `network_flow_count`,
`network_flow_ids`, `normalized_trace_signature`, `protocol`, `scenario_flow_id`,
`scenario_id`, `scenario_template_id`, `simulated_packet_count`, `src_device_id`,
`src_device_role`, `src_device_type`, `src_host`, `start_timestamp`,
`studio_dataset_id`, `synthetic_wifi`, `telemetry_source`, `template_family_id`,
`template_set_id`, `topology_id`, `traffic_activity`, `traffic_profile_id`.

## Representation files and actual schemas

The listed columns below are the actual CSV headers. Rows are data rows, excluding
the header.

### Packet

File: `processed/packet_features/studio-20261126T111801Z-e8630134-run-001_packets.csv`

- Rows: **250**
- Columns (49):
  `simulation_run_id`, `packet_index`, `timestamp`, `relative_time`,
  `packet_size_bytes`, `ip_size_bytes`, `src_ip`, `dst_ip`, `src_port`, `dst_port`,
  `protocol`, `ip_ttl`, `ip_flags`, `tcp_flags`, `tcp_window`, `tcp_payload_length`,
  `udp_length`, `udp_payload_length`, `dns_id`, `dns_qr`, `dns_qname`, `dns_qtype`,
  `dns_rcode`, `flow_id`, `flow_direction`, `scenario_id`, `scenario_flow_id`,
  `template_family_id`, `scenario_template_id`, `label`, `attack_family`,
  `application_family`, `traffic_activity`, `application_label`, `src_device_id`,
  `src_device_type`, `src_device_role`, `dst_device_id`, `dst_device_type`,
  `dst_device_role`, `network_direction`, `synthetic_wifi`, `telemetry_source`,
  `src_wifi_rssi_dbm`, `dst_wifi_rssi_dbm`, `src_wifi_snr_db`, `dst_wifi_snr_db`,
  `src_wifi_retransmission_count`, `dst_wifi_retransmission_count`.
- Home-specific fields verified: endpoint device IDs/types/roles, direction, application
  and activity provenance, synthetic flag/source, and estimated radio values.
- Missing from this CSV: source/destination MAC columns and an explicit router/gateway
  device ID/IP feature. The Ethernet capture has the router MAC; raw metadata and
  telemetry hold MAC/router identity.

### Flow

File: `processed/flow_features/studio-20261126T111801Z-e8630134-run-001_flow.csv`

- Rows: **58**; flow `packet_count` sums to **250**.
- Columns (38):
  `simulation_run_id`, `flow_id`, `network_flow_key`, `scenario_id`,
  `packet_indexes`, `forward_packets`, `reverse_packets`, `forward_bytes`,
  `reverse_bytes`, `packet_count`, `total_bytes`, `duration`, `mean_packet_size`,
  `min_packet_size`, `max_packet_size`, `packet_rate`, `byte_rate`,
  `mean_interarrival`, `tcp_flag_syn`, `tcp_flag_ack`, `tcp_flag_fin`,
  `udp_packet_ratio`, `src_port_diversity`, `dst_port_diversity`, `label`,
  `attack_family`, `attack_families_json`, `mixed_label_flow`, `protocol`,
  `timestamp`, `household_device_type`, `external_service_type`,
  `network_direction`, `mean_wifi_rssi_dbm`, `mean_wifi_snr_db`,
  `estimated_wifi_retransmissions`, `device_ids_json`, `traffic_activities_json`.
- Home-specific fields verified: household and external service types, direction,
  synthetic radio aggregates, device IDs and application activities.
- Device IDs and activity lists are in `device_ids_json` and
  `traffic_activities_json`; these are provenance, not feature columns.

### Temporal

File: `processed/temporal_features/studio-20261126T111801Z-e8630134-run-001_windows.csv`

- Rows: **178**
- Columns (26):
  `simulation_run_id`, `window_seconds`, `window_index`, `window_start`, `window_end`,
  `scope`, `host_ip`, `packet_count`, `total_bytes`, `tcp_packet_count`,
  `udp_packet_count`, `unique_sources`, `unique_destinations`, `unique_peers`,
  `unique_ports`, `benign_packet_count`, `malicious_packet_count`,
  `attack_families_json`, `scenario_ids_json`, `unique_household_devices`,
  `unique_household_device_types`, `mean_wifi_rssi_dbm`, `mean_wifi_snr_db`,
  `estimated_wifi_retransmission_count`, `device_ids_json`,
  `traffic_activities_json`.
- Home-specific fields verified: unique household device/type counts and estimated
  radio aggregates. Device and activity lists are provenance.
- Temporal rows are overlapping scope/window summaries, not 178 independent packet
  samples. The global-scope packet totals reconcile to 250.

### Host

File: `processed/host_features/studio-20261126T111801Z-e8630134-run-001_hosts.csv`

- Rows: **20**
- Columns (20):
  `simulation_run_id`, `host_ip`, `packets_sent`, `packets_received`,
  `bytes_sent`, `bytes_received`, `unique_peers`, `unique_destination_ports`,
  `tcp_packets`, `udp_packets`, `benign_packet_count`, `malicious_packet_count`,
  `attack_families_json`, `scenario_ids_json`, `device_id`, `device_type`,
  `device_role`, `mean_wifi_rssi_dbm`, `mean_wifi_snr_db`,
  `estimated_wifi_retransmissions`.
- Home-specific fields verified: device ID/type/role and synthetic radio estimates.
- No application-category column is present in this host aggregate.

### Graph

Edges file:
`processed/graph_features/studio-20261126T111801Z-e8630134-run-001_edges.csv`

- Rows: **57**; edge packet counts sum to **250**.
- Columns (23):
  `simulation_run_id`, `src_host`, `dst_host`, `packet_count`, `total_bytes`,
  `unique_flows`, `first_timestamp`, `last_timestamp`, `duration`, `protocols_json`,
  `benign_packet_count`, `malicious_packet_count`, `attack_families_json`,
  `scenario_ids_json`, `reciprocal_edge`, `src_device_type`, `dst_device_type`,
  `src_device_role`, `dst_device_role`, `network_direction`, `mean_wifi_rssi_dbm`,
  `mean_wifi_snr_db`, `estimated_wifi_retransmissions`.

Nodes file:
`processed/graph_features/studio-20261126T111801Z-e8630134-run-001_nodes.csv`

- Rows: **20**
- Columns (18):
  `simulation_run_id`, `host_ip`, `in_degree`, `out_degree`, `in_packets`,
  `out_packets`, `in_bytes`, `out_bytes`, `unique_peers`, `benign_packet_count`,
  `malicious_packet_count`, `attack_families_json`, `device_id`, `device_type`,
  `device_role`, `mean_wifi_rssi_dbm`, `mean_wifi_snr_db`,
  `estimated_wifi_retransmissions`.

Graph reconciliation:

- The 20 graph nodes exactly equal the 20 distinct IPv4 endpoints in packet features.
- Every node's device ID/type matches the generated device/service metadata.
- All 57 directed host pairs match packet-feature host pairs and their packet counts.
- Graph edge packet counts sum to 250; node `in_packets` and `out_packets` each sum
  to 250.
- Graph nodes/edges describe LAN clients and external services. The router is not a
  graph node because its IP is not a packet endpoint. No application-category field
  is present in the graph node or edge CSVs.

## Device, router, direction and application evidence

`raw/studio-20261126T111801Z-e8630134-run-001_metadata.json` contains the router
record (`router-gateway`, type `wifi_router`, role `gateway`, IP `192.168.50.1`,
MAC `02:50:00:00:00:01`, NAT address `198.51.100.1`), 12 household device records,
and 10 configured external-service records.

Packet truth uses 12 household device IDs and 8 external service IDs. These 20 IDs map
to the 20 graph nodes. The packet feature CSV contains IP addresses and device IDs but
not MAC columns. Actual Ethernet frames use the router MAC as one endpoint in all 250
frames. No packet has the router gateway IP or synthetic NAT IP as an IPv4 source or
destination.

All packet records are either `lan_to_external` (178) or `external_to_lan` (72).
Benign application-family packet counts are:

| Activity | Packets |
|---|---:|
| `dns_resolution` | 13 |
| `file_transfer` | 18 |
| `online_gaming` | 36 |
| `ott_streaming` | 18 |
| `social_media` | 12 |
| `video_conferencing` | 12 |
| `web_browsing` | 30 |
| `youtube_streaming` | 36 |

The 75 malicious packets have empty application/activity fields and a populated attack
family; they are not counted as benign application categories.

## Synthetic Wi-Fi/router telemetry and DHCP/DNS

File:
`telemetry/studio-20261126T111801Z-e8630134-run-001_home_network.jsonl`

- **84 records**, all marked `synthetic: true` and sourced from `synthetic_simulator`.
- Record counts: `home_network_summary` 1; `wifi_association` 12; `dhcp_lease` 12;
  `device_traffic_summary` 12; `synthetic_nat_mapping` 46;
  `router_traffic_summary` 1.
- Schema key union:
  `association_state`, `bssid`, `connected_client_count`, `credentials_stored`,
  `destination_service_ip`, `device_id`, `device_type`, `dhcp_server_ip`,
  `estimated_retransmission_count`, `estimated_retransmissions_not_observed`,
  `estimated_rssi_dbm`, `estimated_snr_db`, `external_scenario_count`,
  `household_profile_id`, `ip_address`, `lease_id`, `lease_seconds`, `mac_address`,
  `packet_count_from_pcap`, `packets_received_from_pcap`, `packets_sent_from_pcap`,
  `private_ip`, `radio_measurements_from_pcap`, `record_type`, `router_device_id`,
  `scenario_flow_id`, `scenario_id`, `simulation_run_id`, `source`, `ssid`,
  `synthetic`, `telemetry_is_not_observed_wifi`, `timestamp`, `translated_address`,
  `unique_scenario_flow_count`, `wifi_band`, `wifi_bssid`, `wifi_channel`,
  `wifi_frames_present_in_pcap`, `wifi_ssid`.
- The 12 DHCP lease records assign the 12 household addresses and identify
  `192.168.50.1` as DHCP server. They are telemetry records, not DHCP packets; the
  PCAP contains zero DHCP frames.
- DNS is present in PCAP and packet features: 13 packets, with 7 queries and 6
  responses. Packet truth records 13 benign `dns_resolution` packets.
- Telemetry explicitly marks radio values as estimates/not observed and reports
  `wifi_frames_present_in_pcap: false`. PCAP is Ethernet/IP, not captured 802.11.

## Feature-manifest classification audit

For each CSV, actual columns equal the disjoint union of manifest
`feature_columns`, `auxiliary_feature_columns`, `label_columns`,
`provenance_columns`, and `metadata_columns`. No column was missing, extra, or assigned
to multiple classes. All six manifests' source-PCAP and source-telemetry hashes match
the actual artifacts; output CSV hashes, sizes and row counts also match.

| Representation | Rows | Feature | Auxiliary | Labels | Provenance | Metadata |
|---|---:|---:|---:|---:|---:|---:|
| Packet | 250 | 27 | 1 | 2 | 15 | 4 |
| Flow | 58 | 21 | 5 | 4 | 7 | 1 |
| Temporal | 178 | 13 | 0 | 3 | 7 | 3 |
| Host | 20 | 13 | 0 | 3 | 4 | 0 |
| Graph edges | 57 | 13 | 1 | 3 | 4 | 2 |
| Graph nodes | 20 | 11 | 1 | 2 | 4 | 0 |

`label`/attack-family and aggregate label counts are separated from model feature
columns. Device IDs, host/IP identifiers, run/flow/scenario IDs, application labels
and traffic activities are in provenance groups. Device types/roles, network
direction and synthetic radio estimates are marked as features. Packet `dns_qname` is
classified as auxiliary, not a primary feature. `synthetic_wifi`, telemetry source
and packet timestamp are metadata. The flow manifest is named
`*_feature_manifest.json` and has no explicit `representation` field; its
`feature_csv`, `feature_row_count`, and flow metadata identify it as the flow
manifest. This is a manifest-schema naming inconsistency, not a CSV classification
gap.

## ZIP, hashes and artifact inventory

The local export endpoint streamed a ZIP of **69,692 bytes**. SHA-256:
`4d113e372abcf9152e2ca114d5b8ac8c7ded2c7fda5d0e2d75d2ba4434b8be01`.
`ZipFile.testzip()` returned no corrupt member. The ZIP contains the 17
manifest-listed artifacts plus `metadata/studio_dataset_manifest.json` (18 entries
total); every manifest-listed ZIP member was present and hash-verified.

Dataset-manifest SHA-256:
`1e70336aaa3ef5def16f94d30b49f10fffbd08f206733a99f7004b69af721aa7`.
All **17/17** manifest artifact paths exist and have the recorded size and SHA-256.
Studio inspection reported bundle integrity `verified`.

ZIP members (relative to the dataset ID directory):

```text
ground_truth/studio-20261126T111801Z-e8630134-run-001_events.jsonl
ground_truth/studio-20261126T111801Z-e8630134-run-001_packets.jsonl
metadata/features/studio-20261126T111801Z-e8630134-run-001_feature_manifest.json
metadata/features/studio-20261126T111801Z-e8630134-run-001_graph_edges_manifest.json
metadata/features/studio-20261126T111801Z-e8630134-run-001_graph_nodes_manifest.json
metadata/features/studio-20261126T111801Z-e8630134-run-001_host_manifest.json
metadata/features/studio-20261126T111801Z-e8630134-run-001_packet_manifest.json
metadata/features/studio-20261126T111801Z-e8630134-run-001_temporal_manifest.json
metadata/studio_dataset_manifest.json
processed/flow_features/studio-20261126T111801Z-e8630134-run-001_flow.csv
processed/graph_features/studio-20261126T111801Z-e8630134-run-001_edges.csv
processed/graph_features/studio-20261126T111801Z-e8630134-run-001_nodes.csv
processed/host_features/studio-20261126T111801Z-e8630134-run-001_hosts.csv
processed/packet_features/studio-20261126T111801Z-e8630134-run-001_packets.csv
processed/temporal_features/studio-20261126T111801Z-e8630134-run-001_windows.csv
raw/studio-20261126T111801Z-e8630134-run-001.pcap
raw/studio-20261126T111801Z-e8630134-run-001_metadata.json
telemetry/studio-20261126T111801Z-e8630134-run-001_home_network.jsonl
```

## Final status and discrepancies

| Check | Result | Evidence |
|---|---|---|
| Actual completed packet target | **DISCREPANCY / unresolved UI claim** | Persisted request/configuration and output are 250; the claimed 500 form value/request was not retained. |
| PCAP/ground-truth alignment | **PASS** | 250 PCAP packets, 250 packet records and rows; indices 0–249; matched packet fields. |
| Six attack families and event links | **PASS** | All six families in packet/event truth; all 46 event counts, labels, families and flow IDs reconcile. |
| Five representation families | **PASS with scope notes** | All six CSV artifacts and Home Wi-Fi columns are present; app categories are not present in every aggregate representation. |
| Router/device identity and communication | **PARTIAL** | Router MAC appears in every Ethernet frame; router IP/NAT are telemetry/metadata, not packet IP endpoints or graph nodes. |
| Synthetic telemetry | **PASS as synthetic metadata** | 84 records; explicitly synthetic; Wi-Fi frames/radio measurements are not captured. |
| DHCP and DNS | **PARTIAL by layer** | DHCP leases exist in telemetry (12), but no DHCP PCAP frames; 13 DNS packets are present (7 queries, 6 responses). |
| Feature manifest classifications | **PASS** | Six manifests cover every CSV column once; identifiers/labels/provenance are separated. Flow manifest lacks a `representation` key. |
| Graph correspondence | **PASS** | 20 nodes match endpoint identities; 57 edges match directional packet pairs; packet totals reconcile. |
| ZIP and hashes | **PASS** | ZIP CRC valid; all 17 manifest artifacts match hashes/sizes; 18 expected entries. |

No dataset or source changes were made during this audit.
