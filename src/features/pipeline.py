from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

from src.features.flow_features import extract_run_features
from src.features.graph_features import extract_graph_features
from src.features.host_features import extract_host_features
from src.features.packet_features import build_packet_frame, extract_packet_features
from src.features.temporal_features import extract_temporal_features


def extract_all_representations(
    run_id: str,
    data_root: str | Path = "data",
    temporal_window_seconds: float = 1.0,
) -> dict[str, pd.DataFrame]:
    data_root = Path(data_root)
    flow_frame = extract_run_features(run_id, data_root)
    packet_frame = build_packet_frame(run_id, data_root)
    extract_packet_features(run_id, data_root, packet_frame)
    temporal_frame = extract_temporal_features(
        run_id,
        data_root,
        packet_frame,
        temporal_window_seconds,
    )
    host_frame = extract_host_features(run_id, data_root, packet_frame)
    graph_edges, graph_nodes = extract_graph_features(
        run_id,
        data_root,
        packet_frame,
    )
    metadata = json.loads(
        (data_root / "raw" / f"{run_id}_metadata.json").read_text(encoding="utf-8")
    )
    packet_count = int(metadata["packet_count"])
    if len(packet_frame) != packet_count:
        raise ValueError(f"Packet feature count mismatch for {run_id}")
    if int(flow_frame["packet_count"].sum()) != packet_count:
        raise ValueError(f"Flow packet total mismatch for {run_id}")
    if not set(packet_frame["flow_id"]).issubset(set(flow_frame["flow_id"])):
        raise ValueError(f"Packet-to-flow alignment mismatch for {run_id}")
    if int(temporal_frame[temporal_frame["scope"] == "global"]["packet_count"].sum()) != packet_count:
        raise ValueError(f"Temporal packet total mismatch for {run_id}")
    if int(host_frame["packets_sent"].sum()) != packet_count:
        raise ValueError(f"Host outbound packet total mismatch for {run_id}")
    if int(host_frame["packets_received"].sum()) != packet_count:
        raise ValueError(f"Host inbound packet total mismatch for {run_id}")
    if int(graph_edges["packet_count"].sum()) != packet_count:
        raise ValueError(f"Graph edge packet total mismatch for {run_id}")
    if int(graph_nodes["out_packets"].sum()) != packet_count:
        raise ValueError(f"Graph node outbound packet total mismatch for {run_id}")
    if int(graph_nodes["in_packets"].sum()) != packet_count:
        raise ValueError(f"Graph node inbound packet total mismatch for {run_id}")
    return {
        "packet": packet_frame,
        "flow": flow_frame,
        "temporal": temporal_frame,
        "host": host_frame,
        "graph_edges": graph_edges,
        "graph_nodes": graph_nodes,
    }
