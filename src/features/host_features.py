from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

from src.features.packet_features import build_packet_frame
from src.features.representation_io import write_representation


HOST_SCHEMA_VERSION = "1.1"
HOME_HOST_SCHEMA_VERSION = "1.2"
HOST_FEATURES = [
    "packets_sent",
    "packets_received",
    "bytes_sent",
    "bytes_received",
    "unique_peers",
    "unique_destination_ports",
    "tcp_packets",
    "udp_packets",
]
HOST_COLUMNS = [
    "simulation_run_id",
    "host_ip",
    "packets_sent",
    "packets_received",
    "bytes_sent",
    "bytes_received",
    "unique_peers",
    "unique_destination_ports",
    "tcp_packets",
    "udp_packets",
    "benign_packet_count",
    "malicious_packet_count",
    "attack_families_json",
    "scenario_ids_json",
]
HOME_HOST_COLUMNS = [
    "device_id",
    "device_type",
    "device_role",
    "mean_wifi_rssi_dbm",
    "mean_wifi_snr_db",
    "estimated_wifi_retransmissions",
]
HOME_HOST_FEATURES = [
    "device_type",
    "device_role",
    "mean_wifi_rssi_dbm",
    "mean_wifi_snr_db",
    "estimated_wifi_retransmissions",
]


def build_host_frame(packet_frame: pd.DataFrame) -> pd.DataFrame:
    if packet_frame.empty:
        return pd.DataFrame(columns=HOST_COLUMNS)
    hosts = sorted(set(packet_frame["src_ip"]).union(packet_frame["dst_ip"]))
    home_enabled = "src_device_type" in packet_frame.columns
    rows = []
    for host in hosts:
        outbound = packet_frame[packet_frame["src_ip"] == host]
        inbound = packet_frame[packet_frame["dst_ip"] == host]
        peers = set(outbound["dst_ip"]).union(inbound["src_ip"])
        labels = pd.concat([outbound, inbound], ignore_index=True)
        row = {
                "simulation_run_id": str(packet_frame["simulation_run_id"].iloc[0]),
                "host_ip": host,
                "packets_sent": int(len(outbound)),
                "packets_received": int(len(inbound)),
                "bytes_sent": int(outbound["packet_size_bytes"].sum()),
                "bytes_received": int(inbound["packet_size_bytes"].sum()),
                "unique_peers": len(peers),
                "unique_destination_ports": int(outbound["dst_port"].nunique()),
                "tcp_packets": int((labels["protocol"] == "TCP").sum()),
                "udp_packets": int((labels["protocol"] == "UDP").sum()),
                "benign_packet_count": int((labels["label"] == "benign").sum()),
                "malicious_packet_count": int((labels["label"] == "malicious").sum()),
                "attack_families_json": json.dumps(
                    sorted(labels["attack_family"].astype(str).unique())
                ),
                "scenario_ids_json": json.dumps(
                    sorted(labels["scenario_id"].astype(str).unique())
                ),
            }
        if home_enabled:
            device_ids = set(
                item
                for item in outbound["src_device_id"].astype(str)
                .tolist() + inbound["dst_device_id"].astype(str).tolist()
                if item
            )
            device_types = set(
                item
                for item in outbound["src_device_type"].astype(str)
                .tolist() + inbound["dst_device_type"].astype(str).tolist()
                if item
            )
            device_roles = set(
                item
                for item in outbound["src_device_role"].astype(str)
                .tolist() + inbound["dst_device_role"].astype(str).tolist()
                if item
            )
            rssi = pd.concat(
                [
                    outbound["src_wifi_rssi_dbm"],
                    inbound["dst_wifi_rssi_dbm"],
                ],
                ignore_index=True,
            ).astype(float)
            snr = pd.concat(
                [outbound["src_wifi_snr_db"], inbound["dst_wifi_snr_db"]],
                ignore_index=True,
            ).astype(float)
            retries = pd.concat(
                [
                    outbound["src_wifi_retransmission_count"],
                    inbound["dst_wifi_retransmission_count"],
                ],
                ignore_index=True,
            ).astype(float)
            row.update(
                {
                    "device_id": "|".join(sorted(device_ids)),
                    "device_type": "|".join(sorted(device_types)),
                    "device_role": "|".join(sorted(device_roles)),
                    "mean_wifi_rssi_dbm": float(rssi[rssi > -127].mean())
                    if (rssi > -127).any()
                    else -127.0,
                    "mean_wifi_snr_db": float(snr[snr > 0].mean())
                    if (snr > 0).any()
                    else 0.0,
                    "estimated_wifi_retransmissions": float(retries.max())
                    if len(retries)
                    else 0.0,
                }
            )
        rows.append(row)
    columns = HOST_COLUMNS + (HOME_HOST_COLUMNS if home_enabled else [])
    return pd.DataFrame(rows, columns=columns)


def extract_host_features(
    run_id: str,
    data_root: str | Path = "data",
    packet_frame: pd.DataFrame | None = None,
) -> pd.DataFrame:
    data_root = Path(data_root)
    packets = packet_frame if packet_frame is not None else build_packet_frame(run_id, data_root)
    frame = build_host_frame(packets)
    metadata = json.loads(
        (data_root / "raw" / f"{run_id}_metadata.json").read_text(encoding="utf-8")
    )
    home_enabled = isinstance(metadata.get("home_wifi"), dict)
    classification = {
        "feature_columns": HOST_FEATURES
        + (HOME_HOST_FEATURES if home_enabled else []),
        "label_columns": [
            "benign_packet_count",
            "malicious_packet_count",
            "attack_families_json",
        ],
        "provenance_columns": [
            "simulation_run_id",
            "host_ip",
            "scenario_ids_json",
        ]
        + (["device_id"] if home_enabled else []),
        "auxiliary_feature_columns": [],
        "metadata_columns": [],
    }
    write_representation(
        frame,
        data_root,
        run_id,
        "host",
        HOME_HOST_SCHEMA_VERSION if home_enabled else HOST_SCHEMA_VERSION,
        data_root / "processed" / "host_features" / f"{run_id}_hosts.csv",
        data_root / "raw" / f"{run_id}.pcap",
        data_root / "ground_truth" / f"{run_id}_packets.jsonl",
        data_root / "ground_truth" / f"{run_id}_events.jsonl",
        int(metadata["packet_count"]),
        classification,
    )
    return frame
