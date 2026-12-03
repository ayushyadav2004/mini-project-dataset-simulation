# Verified 30,000-Row Scenario Data Release

## Files

- `scenario_1.csv`: 30,000 rows
- `scenario_2.csv`: 30,000 rows
- `scenario_3.csv`: 30,000 rows
- `train.csv`: 72,000 rows, 80% stratified combined split
- `test.csv`: 18,000 rows, 20% stratified combined split

The combined train/test split is fixed with `random_state=42` and stratified by both `scenario_id` and `label`.

## Row Counts and Class Ratios

| Dataset | Total Rows | Normal (`benign`) | Attack (`malicious`) | Normal Ratio | Attack Ratio |
|---|---:|---:|---:|---:|---:|
| Scenario 1 | 30,000 | 30,000 | 0 | 100.00% | 0.00% |
| Scenario 2 | 30,000 | 25,500 | 4,500 | 85.00% | 15.00% |
| Scenario 3 | 30,000 | 21,000 | 9,000 | 70.00% | 30.00% |
| Combined train.csv | 72,000 | 61,200 | 10,800 | 85.00% | 15.00% |
| Combined test.csv | 18,000 | 15,300 | 2,700 | 85.00% | 15.00% |

For Scenario 1, there are no attack rows. The combined ratios reflect the mixture of all three scenarios.

## Flow Features

- `duration`
- `forward_packets`
- `reverse_packets`
- `forward_bytes`
- `reverse_bytes`
- `packet_count`
- `total_bytes`
- `mean_packet_size`
- `min_packet_size`
- `max_packet_size`
- `packet_rate`
- `byte_rate`
- `tcp_flag_syn`
- `tcp_flag_ack`
- `tcp_flag_fin`
- `tcp_flag_rst`
- `udp_packet_ratio`
- `src_port_diversity`
- `dst_port_diversity`
- `dst_port`
- `bytes_per_sec`
- `total_fwd_packets`
- `total_bwd_packets`
- `packets_per_sec`

## Temporal Features

- `flow_iat_mean`
- `flow_iat_std`
- `active_time`
- `mean_interarrival`

## Packet Features

- `syn_flag_count`
- `ack_flag_count`
- `rst_flag_count`
- `pkt_len_mean`
- `pkt_len_std`
- `tcp_flag_syn`
- `tcp_flag_ack`
- `tcp_flag_rst`
- `protocol`
- `packet_indexes`

## Target Label

- `label`

## Metadata and Provenance Columns

- `simulation_run_id`
- `flow_id`
- `network_flow_key`
- `scenario_id`
- `timestamp`
- `attack_family`
- `attack_families_json`
- `mixed_label_flow`
- `household_device_type`
- `external_service_type`
- `network_direction`
- `mean_wifi_rssi_dbm`
- `mean_wifi_snr_db`
- `estimated_wifi_retransmissions`
- `device_ids_json`
- `traffic_activities_json`

## Reproducibility

The full scenario CSVs are the finalized vectorized 30,000-row datasets. The combined split uses:

```python
train_test_split(
    combined,
    test_size=0.20,
    random_state=42,
    stratify=combined["scenario_id"].astype(str) + "|" + combined["label"].astype(str),
)
```
