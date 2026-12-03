from __future__ import annotations

import json
import math
from pathlib import Path

import pandas as pd

from src.features.packet_features import build_packet_frame
from src.features.representation_io import write_representation


TEMPORAL_SCHEMA_VERSION = "1.1"
HOME_TEMPORAL_SCHEMA_VERSION = "1.2"
TEMPORAL_FEATURES = [
    "packet_count",
    "total_bytes",
    "tcp_packet_count",
    "udp_packet_count",
    "unique_sources",
    "unique_destinations",
    "unique_peers",
    "unique_ports",
    "flow_iat_mean",
    "flow_iat_std",
    "packets_per_sec",
    "active_time",
]
TEMPORAL_COLUMNS = [
    "simulation_run_id",
    "window_seconds",
    "window_index",
    "window_start",
    "window_end",
    "scope",
    "host_ip",
    "packet_count",
    "total_bytes",
    "tcp_packet_count",
    "udp_packet_count",
    "unique_sources",
    "unique_destinations",
    "unique_peers",
    "unique_ports",
    "flow_iat_mean",
    "flow_iat_std",
    "packets_per_sec",
    "active_time",
    "benign_packet_count",
    "malicious_packet_count",
    "attack_families_json",
    "scenario_ids_json",
]
HOME_TEMPORAL_COLUMNS = [
    "unique_household_devices",
    "unique_household_device_types",
    "mean_wifi_rssi_dbm",
    "mean_wifi_snr_db",
    "estimated_wifi_retransmission_count",
    "device_ids_json",
    "traffic_activities_json",
]
HOME_TEMPORAL_FEATURES = [
    "unique_household_devices",
    "unique_household_device_types",
    "mean_wifi_rssi_dbm",
    "mean_wifi_snr_db",
    "estimated_wifi_retransmission_count",
]


def build_temporal_frame(
    packet_frame: pd.DataFrame,
    window_seconds: float = 1.0,
) -> pd.DataFrame:
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")
    if packet_frame.empty:
        return pd.DataFrame(columns=TEMPORAL_COLUMNS)
    home_enabled = "src_device_type" in packet_frame.columns
    start = float(packet_frame["timestamp"].min())
    packets = packet_frame.copy()
    packets["window_index"] = (
        (packets["timestamp"] - start) / window_seconds
    ).map(math.floor)
    rows = []

    def append_group(group: pd.DataFrame, scope: str, host_ip: str) -> None:
        window_index = int(group["window_index"].iloc[0])
        scenario_ids = sorted(group["scenario_id"].astype(str).unique())
        families = sorted(group["attack_family"].astype(str).unique())
        row = {
                "simulation_run_id": str(group["simulation_run_id"].iloc[0]),
                "window_seconds": float(window_seconds),
                "window_index": window_index,
                "window_start": start + window_index * window_seconds,
                "window_end": start + (window_index + 1) * window_seconds,
                "scope": scope,
                "host_ip": host_ip,
                "packet_count": int(len(group)),
                "total_bytes": int(group["packet_size_bytes"].sum()),
                "tcp_packet_count": int((group["protocol"] == "TCP").sum()),
                "udp_packet_count": int((group["protocol"] == "UDP").sum()),
                "unique_sources": int(group["src_ip"].nunique()),
                "unique_destinations": int(group["dst_ip"].nunique()),
                "unique_peers": len(
                    set(group["src_ip"].astype(str))
                    .union(set(group["dst_ip"].astype(str)))
                    .difference({host_ip} if scope == "host" else set())
                ),
                "unique_ports": len(
                    set(group["src_port"].astype(int))
                    .union(set(group["dst_port"].astype(int)))
                ),
                "flow_iat_mean": float(
                    pd.Series(sorted(group["timestamp"].astype(float).diff().dropna())).mean()
                ) if len(group) > 1 else 0.0,
                "flow_iat_std": float(
                    pd.Series(sorted(group["timestamp"].astype(float).diff().dropna())).std(ddof=0)
                ) if len(group) > 1 else 0.0,
                "packets_per_sec": float(len(group) / window_seconds),
                "active_time": float(
                    group["timestamp"].astype(float).max()
                    - group["timestamp"].astype(float).min()
                ),
                "benign_packet_count": int((group["label"] == "benign").sum()),
                "malicious_packet_count": int((group["label"] == "malicious").sum()),
                "attack_families_json": json.dumps(families),
                "scenario_ids_json": json.dumps(scenario_ids),
            }
        if home_enabled:
            device_ids = set()
            device_types = set()
            for endpoint in ("src", "dst"):
                role = group[f"{endpoint}_device_role"]
                ids = group[f"{endpoint}_device_id"]
                types = group[f"{endpoint}_device_type"]
                device_ids.update(
                    str(device_id)
                    for device_id, device_role in zip(ids, role)
                    if device_id
                    and device_role != "external_service"
                )
                device_types.update(
                    str(device_type)
                    for device_type, device_role in zip(types, role)
                    if device_type
                    and device_role != "external_service"
                )
            rssi = pd.concat(
                [group["src_wifi_rssi_dbm"], group["dst_wifi_rssi_dbm"]],
                ignore_index=True,
            ).astype(float)
            snr = pd.concat(
                [group["src_wifi_snr_db"], group["dst_wifi_snr_db"]],
                ignore_index=True,
            ).astype(float)
            retries = pd.concat(
                [
                    group["src_wifi_retransmission_count"],
                    group["dst_wifi_retransmission_count"],
                ],
                ignore_index=True,
            ).astype(float)
            activities = sorted(
                set(
                    item
                    for item in group["traffic_activity"].astype(str)
                    if item
                )
            )
            row.update(
                {
                    "unique_household_devices": len(device_ids),
                    "unique_household_device_types": len(device_types),
                    "mean_wifi_rssi_dbm": float(rssi[rssi > -127].mean())
                    if (rssi > -127).any()
                    else -127.0,
                    "mean_wifi_snr_db": float(snr[snr > 0].mean())
                    if (snr > 0).any()
                    else 0.0,
                    "estimated_wifi_retransmission_count": float(retries.max())
                    if len(retries)
                    else 0.0,
                    "device_ids_json": json.dumps(sorted(device_ids)),
                    "traffic_activities_json": json.dumps(activities),
                }
            )
        rows.append(row)

    for _, group in packets.groupby("window_index", sort=True):
        append_group(group, "global", "global")
    host_packets = pd.concat(
        [
            packets.assign(host_ip=packets["src_ip"]),
            packets.assign(host_ip=packets["dst_ip"]),
        ],
        ignore_index=True,
    )
    for (_, host_ip), group in host_packets.groupby(
        ["window_index", "host_ip"], sort=True
    ):
        append_group(group, "host", str(host_ip))
    columns = TEMPORAL_COLUMNS + (
        HOME_TEMPORAL_COLUMNS if home_enabled else []
    )
    return pd.DataFrame(rows, columns=columns)


def extract_temporal_features(
    run_id: str,
    data_root: str | Path = "data",
    packet_frame: pd.DataFrame | None = None,
    window_seconds: float = 1.0,
) -> pd.DataFrame:
    data_root = Path(data_root)
    packets = packet_frame if packet_frame is not None else build_packet_frame(run_id, data_root)
    frame = build_temporal_frame(packets, window_seconds)
    metadata = json.loads(
        (data_root / "raw" / f"{run_id}_metadata.json").read_text(encoding="utf-8")
    )
    home_enabled = isinstance(metadata.get("home_wifi"), dict)
    classification = {
        "window_seconds": window_seconds,
        "empty_windows": "omitted",
        "window_boundary": "[start,end)",
        "feature_columns": TEMPORAL_FEATURES
        + (HOME_TEMPORAL_FEATURES if home_enabled else []),
        "label_columns": [
            "benign_packet_count",
            "malicious_packet_count",
            "attack_families_json",
        ],
        "provenance_columns": [
            "simulation_run_id",
            "window_index",
            "scope",
            "host_ip",
            "scenario_ids_json",
        ]
        + (["device_ids_json", "traffic_activities_json"] if home_enabled else []),
        "metadata_columns": ["window_seconds", "window_start", "window_end"],
        "auxiliary_feature_columns": [],
    }
    write_representation(
        frame,
        data_root,
        run_id,
        "temporal",
        HOME_TEMPORAL_SCHEMA_VERSION if home_enabled else TEMPORAL_SCHEMA_VERSION,
        data_root / "processed" / "temporal_features" / f"{run_id}_windows.csv",
        data_root / "raw" / f"{run_id}.pcap",
        data_root / "ground_truth" / f"{run_id}_packets.jsonl",
        data_root / "ground_truth" / f"{run_id}_events.jsonl",
        int(metadata["packet_count"]),
        classification,
    )
    return frame
