from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

from src.features.packet_features import build_packet_frame
from src.features.representation_io import write_representation


GRAPH_SCHEMA_VERSION = "1.1"
HOME_GRAPH_SCHEMA_VERSION = "1.3"
GRAPH_EDGE_FEATURES = [
    "packet_count",
    "total_bytes",
    "unique_flows",
    "duration",
    "reciprocal_edge",
]
GRAPH_NODE_FEATURES = [
    "in_degree",
    "out_degree",
    "in_packets",
    "out_packets",
    "in_bytes",
    "out_bytes",
]
HOME_GRAPH_EDGE_COLUMNS = [
    "src_device_type",
    "dst_device_type",
    "src_device_role",
    "dst_device_role",
    "network_direction",
    "mean_wifi_rssi_dbm",
    "mean_wifi_snr_db",
    "estimated_wifi_retransmissions",
]
HOME_GRAPH_NODE_COLUMNS = [
    "device_id",
    "device_type",
    "device_role",
    "device_mac",
    "node_observed_in_pcap",
    "node_source",
    "mean_wifi_rssi_dbm",
    "mean_wifi_snr_db",
    "estimated_wifi_retransmissions",
]
HOME_GRAPH_EDGE_FEATURES = [
    "src_device_type",
    "dst_device_type",
    "src_device_role",
    "dst_device_role",
    "network_direction",
    "mean_wifi_rssi_dbm",
    "mean_wifi_snr_db",
    "estimated_wifi_retransmissions",
]
HOME_GRAPH_NODE_FEATURES = [
    "device_type",
    "device_role",
    "mean_wifi_rssi_dbm",
    "mean_wifi_snr_db",
    "estimated_wifi_retransmissions",
]
GRAPH_EDGE_COLUMNS = [
    "simulation_run_id",
    "src_host",
    "dst_host",
    "packet_count",
    "total_bytes",
    "unique_flows",
    "first_timestamp",
    "last_timestamp",
    "duration",
    "protocols_json",
    "benign_packet_count",
    "malicious_packet_count",
    "attack_families_json",
    "scenario_ids_json",
    "reciprocal_edge",
]
GRAPH_NODE_COLUMNS = [
    "simulation_run_id",
    "host_ip",
    "in_degree",
    "out_degree",
    "in_packets",
    "out_packets",
    "in_bytes",
    "out_bytes",
    "unique_peers",
    "benign_packet_count",
    "malicious_packet_count",
    "attack_families_json",
]


def build_graph_frames(
    packet_frame: pd.DataFrame,
    home_metadata: dict | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    home_enabled = "src_device_type" in packet_frame.columns
    home_devices_by_ip = {}
    if home_metadata:
        home_devices_by_ip = {
            item["ip_address"]: item
            for item in (
                home_metadata.get("devices", [])
                + home_metadata.get("external_services", [])
            )
        }
        router = home_metadata.get("router")
        if router:
            home_devices_by_ip[router["ip_address"]] = router
    if packet_frame.empty:
        return (
            pd.DataFrame(
                columns=GRAPH_EDGE_COLUMNS
                + (HOME_GRAPH_EDGE_COLUMNS if home_enabled else [])
            ),
            pd.DataFrame(
                columns=GRAPH_NODE_COLUMNS
                + (HOME_GRAPH_NODE_COLUMNS if home_enabled else [])
            ),
        )
    edge_rows = []
    grouped = packet_frame.groupby(["src_ip", "dst_ip"], sort=True)
    for (src, dst), group in grouped:
        row = {
                "simulation_run_id": str(group["simulation_run_id"].iloc[0]),
                "src_host": src,
                "dst_host": dst,
                "packet_count": int(len(group)),
                "total_bytes": int(group["packet_size_bytes"].sum()),
                "unique_flows": int(group["flow_id"].nunique()),
                "first_timestamp": float(group["timestamp"].min()),
                "last_timestamp": float(group["timestamp"].max()),
                "duration": float(group["timestamp"].max() - group["timestamp"].min()),
                "protocols_json": json.dumps(sorted(group["protocol"].unique())),
                "benign_packet_count": int((group["label"] == "benign").sum()),
                "malicious_packet_count": int((group["label"] == "malicious").sum()),
                "attack_families_json": json.dumps(
                    sorted(group["attack_family"].astype(str).unique())
                ),
                "scenario_ids_json": json.dumps(
                    sorted(group["scenario_id"].astype(str).unique())
                ),
            }
        if home_enabled:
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
            directions = sorted(set(group["network_direction"].astype(str)))
            row.update(
                {
                    "src_device_type": "|".join(
                        sorted(set(group["src_device_type"].astype(str)) - {""})
                    ),
                    "dst_device_type": "|".join(
                        sorted(set(group["dst_device_type"].astype(str)) - {""})
                    ),
                    "src_device_role": "|".join(
                        sorted(set(group["src_device_role"].astype(str)) - {""})
                    ),
                    "dst_device_role": "|".join(
                        sorted(set(group["dst_device_role"].astype(str)) - {""})
                    ),
                    "network_direction": "|".join(directions),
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
        edge_rows.append(row)
    directed_pairs = {(row["src_host"], row["dst_host"]) for row in edge_rows}
    for row in edge_rows:
        row["reciprocal_edge"] = int((row["dst_host"], row["src_host"]) in directed_pairs)
    edge_columns = GRAPH_EDGE_COLUMNS + (
        HOME_GRAPH_EDGE_COLUMNS if home_enabled else []
    )
    edges = pd.DataFrame(edge_rows, columns=edge_columns)

    nodes = sorted(set(packet_frame["src_ip"]).union(packet_frame["dst_ip"]))
    node_rows = []
    for node in nodes:
        outgoing = edges[edges["src_host"] == node]
        incoming = edges[edges["dst_host"] == node]
        outbound_packets = packet_frame[packet_frame["src_ip"] == node]
        inbound_packets = packet_frame[packet_frame["dst_ip"] == node]
        related = pd.concat([outbound_packets, inbound_packets], ignore_index=True)
        row = {
                "simulation_run_id": str(packet_frame["simulation_run_id"].iloc[0]),
                "host_ip": node,
                "in_degree": int(incoming["src_host"].nunique()),
                "out_degree": int(outgoing["dst_host"].nunique()),
                "in_packets": int(len(inbound_packets)),
                "out_packets": int(len(outbound_packets)),
                "in_bytes": int(inbound_packets["packet_size_bytes"].sum()),
                "out_bytes": int(outbound_packets["packet_size_bytes"].sum()),
                "unique_peers": len(
                    set(outgoing["dst_host"]).union(set(incoming["src_host"]))
                ),
                "benign_packet_count": int((related["label"] == "benign").sum()),
                "malicious_packet_count": int((related["label"] == "malicious").sum()),
                "attack_families_json": json.dumps(
                    sorted(related["attack_family"].astype(str).unique())
                ),
            }
        if home_enabled:
            device_ids = set(
                item
                for item in outbound_packets["src_device_id"].astype(str)
                .tolist() + inbound_packets["dst_device_id"].astype(str).tolist()
                if item
            )
            device_types = set(
                item
                for item in outbound_packets["src_device_type"].astype(str)
                .tolist() + inbound_packets["dst_device_type"].astype(str).tolist()
                if item
            )
            device_roles = set(
                item
                for item in outbound_packets["src_device_role"].astype(str)
                .tolist() + inbound_packets["dst_device_role"].astype(str).tolist()
                if item
            )
            rssi = pd.concat(
                [
                    outbound_packets["src_wifi_rssi_dbm"],
                    inbound_packets["dst_wifi_rssi_dbm"],
                ],
                ignore_index=True,
            ).astype(float)
            snr = pd.concat(
                [
                    outbound_packets["src_wifi_snr_db"],
                    inbound_packets["dst_wifi_snr_db"],
                ],
                ignore_index=True,
            ).astype(float)
            retries = pd.concat(
                [
                    outbound_packets["src_wifi_retransmission_count"],
                    inbound_packets["dst_wifi_retransmission_count"],
                ],
                ignore_index=True,
            ).astype(float)
            row.update(
                {
                    "device_id": "|".join(sorted(device_ids)),
                    "device_type": "|".join(sorted(device_types))
                    or home_devices_by_ip.get(node, {}).get("device_type", ""),
                    "device_role": "|".join(sorted(device_roles))
                    or home_devices_by_ip.get(node, {}).get("device_role", ""),
                    "device_mac": home_devices_by_ip.get(node, {}).get(
                        "mac_address", ""
                    ),
                    "node_observed_in_pcap": True,
                    "node_source": "pcap_endpoint",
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
        node_rows.append(row)
    if home_enabled and home_metadata:
        router = home_metadata.get("router", {})
        router_ip = router.get("ip_address")
        if router_ip and router_ip not in nodes:
            node_rows.append(
                {
                    "simulation_run_id": str(
                        packet_frame["simulation_run_id"].iloc[0]
                    ),
                    "host_ip": router_ip,
                    "in_degree": 0,
                    "out_degree": 0,
                    "in_packets": 0,
                    "out_packets": 0,
                    "in_bytes": 0,
                    "out_bytes": 0,
                    "unique_peers": 0,
                    "benign_packet_count": 0,
                    "malicious_packet_count": 0,
                    "attack_families_json": "[]",
                    "device_id": router.get("device_id", ""),
                    "device_type": router.get("device_type", ""),
                    "device_role": router.get("device_role", "gateway"),
                    "device_mac": router.get("mac_address", ""),
                    "node_observed_in_pcap": False,
                    "node_source": "topology_metadata",
                    "mean_wifi_rssi_dbm": -127.0,
                    "mean_wifi_snr_db": 0.0,
                    "estimated_wifi_retransmissions": 0.0,
                }
            )
    node_columns = GRAPH_NODE_COLUMNS + (
        HOME_GRAPH_NODE_COLUMNS if home_enabled else []
    )
    return edges, pd.DataFrame(node_rows, columns=node_columns)


def extract_graph_features(
    run_id: str,
    data_root: str | Path = "data",
    packet_frame: pd.DataFrame | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    data_root = Path(data_root)
    packets = packet_frame if packet_frame is not None else build_packet_frame(run_id, data_root)
    metadata = json.loads(
        (data_root / "raw" / f"{run_id}_metadata.json").read_text(encoding="utf-8")
    )
    home_metadata = metadata.get("home_wifi")
    edges, nodes = build_graph_frames(
        packets, home_metadata if isinstance(home_metadata, dict) else None
    )
    common = (
        data_root / "raw" / f"{run_id}.pcap",
        data_root / "ground_truth" / f"{run_id}_packets.jsonl",
        data_root / "ground_truth" / f"{run_id}_events.jsonl",
        int(metadata["packet_count"]),
    )
    home_enabled = isinstance(metadata.get("home_wifi"), dict)
    edge_classification = {
        "feature_columns": GRAPH_EDGE_FEATURES
        + (HOME_GRAPH_EDGE_FEATURES if home_enabled else []),
        "label_columns": [
            "benign_packet_count",
            "malicious_packet_count",
            "attack_families_json",
        ],
        "provenance_columns": [
            "simulation_run_id",
            "src_host",
            "dst_host",
            "scenario_ids_json",
        ],
        "auxiliary_feature_columns": ["protocols_json"],
        "metadata_columns": ["first_timestamp", "last_timestamp"],
    }
    node_classification = {
        "feature_columns": GRAPH_NODE_FEATURES
        + (HOME_GRAPH_NODE_FEATURES if home_enabled else []),
        "label_columns": [
            "benign_packet_count",
            "malicious_packet_count",
            "attack_families_json",
        ],
        "provenance_columns": [
            "simulation_run_id",
            "host_ip",
        ]
        + (["device_id", "device_mac"] if home_enabled else []),
        "auxiliary_feature_columns": ["unique_peers"],
        "metadata_columns": (
            ["node_observed_in_pcap", "node_source"] if home_enabled else []
        ),
    }
    write_representation(
        edges,
        data_root,
        run_id,
        "graph_edges",
        HOME_GRAPH_SCHEMA_VERSION if home_enabled else GRAPH_SCHEMA_VERSION,
        data_root / "processed" / "graph_features" / f"{run_id}_edges.csv",
        *common,
        edge_classification,
    )
    write_representation(
        nodes,
        data_root,
        run_id,
        "graph_nodes",
        HOME_GRAPH_SCHEMA_VERSION if home_enabled else GRAPH_SCHEMA_VERSION,
        data_root / "processed" / "graph_features" / f"{run_id}_nodes.csv",
        *common,
        node_classification,
    )
    return edges, nodes
