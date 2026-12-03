from __future__ import annotations

import json
import hashlib
import shutil
from datetime import datetime, timezone
from pathlib import Path
from statistics import fmean

import pandas as pd
from scapy.all import IP, TCP, UDP, PcapReader

from .schemas import MODEL_COLUMNS
from .flow_keys import FlowInstanceTracker, packet_flow_key
from .representation_io import validate_column_classification
from src.capture.integrity import validate_capture_contract
from src.features.packet_features import build_packet_frame


FLOW_SCHEMA_VERSION = "2.1"
HOME_FLOW_SCHEMA_VERSION = "2.2"
FLOW_SCHEMA_COLUMNS = [
    "simulation_run_id",
    "flow_id",
    "network_flow_key",
    "scenario_id",
    "packet_indexes",
    "forward_packets",
    "reverse_packets",
    "forward_bytes",
    "reverse_bytes",
    "packet_count",
    "total_bytes",
    "duration",
    "mean_packet_size",
    "min_packet_size",
    "max_packet_size",
    "packet_rate",
    "byte_rate",
    "mean_interarrival",
    "tcp_flag_syn",
    "tcp_flag_ack",
    "tcp_flag_fin",
    "tcp_flag_rst",
    "udp_packet_ratio",
    "total_fwd_packets",
    "total_bwd_packets",
    "bytes_per_sec",
    "packets_per_sec",
    "flow_iat_mean",
    "flow_iat_std",
    "syn_flag_count",
    "ack_flag_count",
    "rst_flag_count",
    "pkt_len_mean",
    "pkt_len_std",
    "src_port_diversity",
    "dst_port_diversity",
    "label",
    "attack_family",
    "attack_families_json",
    "mixed_label_flow",
    "protocol",
    "timestamp",
]
HOME_FLOW_COLUMNS = [
    "household_device_type",
    "external_service_type",
    "network_direction",
    "mean_wifi_rssi_dbm",
    "mean_wifi_snr_db",
    "estimated_wifi_retransmissions",
    "device_ids_json",
    "traffic_activities_json",
]
HOME_FLOW_MODEL_FEATURES = [
    "household_device_type",
    "external_service_type",
    "network_direction",
    "mean_wifi_rssi_dbm",
    "mean_wifi_snr_db",
    "estimated_wifi_retransmissions",
]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _preserve_before_write(path: Path, data_root: Path) -> None:
    if not path.exists():
        return
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    relative = path.relative_to(data_root)
    backup = data_root / "backups" / "pre-phase2" / stamp / relative
    backup.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(path, backup)


def extract_run_features(run_id: str, data_root: str | Path = "data") -> pd.DataFrame:
    data_root = Path(data_root)
    raw_dir = data_root / "raw"
    truth_dir = data_root / "ground_truth"
    pcap_path = raw_dir / f"{run_id}.pcap"
    packet_path = truth_dir / f"{run_id}_packets.jsonl"
    event_path = truth_dir / f"{run_id}_events.jsonl"
    if not pcap_path.exists() or not packet_path.exists():
        raise FileNotFoundError(f"Missing capture or packet link for {run_id}")

    metadata_path = raw_dir / f"{run_id}_metadata.json"
    integrity = validate_capture_contract(
        pcap_path,
        packet_path,
        event_path,
        metadata_path,
    )
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    enforce_flow_links = int(metadata.get("simulation_contract_version", 0)) >= 2
    flow_timeout = float(metadata.get("flow_timeout_seconds", 30.0))
    links = [
        json.loads(line)
        for line in packet_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    events = [
        json.loads(line)
        for line in event_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    event_by_scenario = {item["scenario_id"]: item for item in events}
    flows: dict[str, dict] = {}
    tracker = FlowInstanceTracker(flow_timeout)
    with PcapReader(str(pcap_path)) as reader:
        for index, packet in enumerate(reader):
            link = links[index]
            key = packet_flow_key(packet)
            if key is None:
                raise ValueError(f"Packet {index} does not contain an identifiable IP flow")
            base_key = "|".join(str(value) for value in key.canonical_tuple())
            timestamp = float(packet.time)
            flow_id, direction = tracker.observe(key, timestamp, run_id)
            if enforce_flow_links and link.get("flow_id") != flow_id:
                raise ValueError(
                    f"Packet {index} flow ID conflicts with PCAP-derived flow instance"
                )
            packet_size = len(packet)
            record = flows.setdefault(flow_id, {
                "network_key": base_key,
                "packet_sizes": [],
                "times": [],
                "tcp_syn": 0,
                "tcp_ack": 0,
                "tcp_fin": 0,
                "tcp_rst": 0,
                "udp_packets": 0,
                "src_ports": set(),
                "dst_ports": set(),
                "link": link,
                "labels": set(),
                "attack_families": set(),
                "scenario_ids": set(),
                "packet_indexes": [],
                "forward_packets": 0,
                "reverse_packets": 0,
                "forward_bytes": 0,
                "reverse_bytes": 0,
            })
            record["packet_sizes"].append(packet_size)
            record["times"].append(timestamp)
            record["packet_indexes"].append(index)
            record[f"{direction}_packets"] += 1
            record[f"{direction}_bytes"] += packet_size
            record["labels"].add(link["label"])
            record["scenario_ids"].add(link["scenario_id"])
            family = link["attack_family"]
            if family:
                record["attack_families"].add(family)
            record["src_ports"].add(packet.sport if hasattr(packet, "sport") else -1)
            record["dst_ports"].add(packet.dport if hasattr(packet, "dport") else -1)
            if TCP in packet:
                flags = int(packet[TCP].flags)
                record["tcp_syn"] += int(bool(flags & 0x02))
                record["tcp_ack"] += int(bool(flags & 0x10))
                record["tcp_fin"] += int(bool(flags & 0x01))
                record["tcp_rst"] += int(bool(flags & 0x04))
            if UDP in packet:
                record["udp_packets"] += 1

    rows = []
    for flow_id, record in flows.items():
        sizes = record["packet_sizes"]
        times = sorted(record["times"])
        interarrival = [b - a for a, b in zip(times, times[1:])]
        duration = max(0.0, times[-1] - times[0]) if len(times) > 1 else 0.001
        count = len(sizes)
        total_bytes = sum(sizes)
        link = record["link"]
        event = event_by_scenario.get(link["scenario_id"], {})
        labels = record["labels"]
        if "malicious" in labels:
            flow_label = "malicious"
            families = sorted(
                family
                for family in record["attack_families"]
                if family != "benign"
            )
            if not families:
                families = ["unknown"]
        else:
            flow_label = "benign"
            families = ["benign"]
        row = {
            "simulation_run_id": run_id,
            "flow_id": flow_id,
            "network_flow_key": record["network_key"],
            "scenario_id": "|".join(sorted(record["scenario_ids"])),
            "packet_indexes": "|".join(str(value) for value in record["packet_indexes"]),
            "forward_packets": record["forward_packets"],
            "reverse_packets": record["reverse_packets"],
            "forward_bytes": record["forward_bytes"],
            "reverse_bytes": record["reverse_bytes"],
            "packet_count": count,
            "total_bytes": total_bytes,
            "duration": duration,
            "mean_packet_size": fmean(sizes),
            "min_packet_size": min(sizes),
            "max_packet_size": max(sizes),
            "packet_rate": count / duration,
            "byte_rate": total_bytes / duration,
            "mean_interarrival": fmean(interarrival) if interarrival else 0.0,
            "tcp_flag_syn": record["tcp_syn"],
            "tcp_flag_ack": record["tcp_ack"],
            "tcp_flag_fin": record["tcp_fin"],
            "tcp_flag_rst": record["tcp_rst"],
            "total_fwd_packets": record["forward_packets"],
            "total_bwd_packets": record["reverse_packets"],
            "bytes_per_sec": total_bytes / duration,
            "packets_per_sec": count / duration,
            "flow_iat_mean": fmean(interarrival) if interarrival else 0.0,
            "flow_iat_std": float(pd.Series(interarrival).std(ddof=0)) if interarrival else 0.0,
            "syn_flag_count": record["tcp_syn"],
            "ack_flag_count": record["tcp_ack"],
            "rst_flag_count": record["tcp_rst"],
            "pkt_len_mean": fmean(sizes),
            "pkt_len_std": float(pd.Series(sizes).std(ddof=0)) if sizes else 0.0,
            "udp_packet_ratio": record["udp_packets"] / count,
            "src_port_diversity": len(record["src_ports"]),
            "dst_port_diversity": len(record["dst_ports"]),
            "label": flow_label,
            "attack_family": "|".join(families),
            "attack_families_json": json.dumps(families),
            "mixed_label_flow": int(len(labels) > 1),
            "protocol": event.get("protocol", "unknown"),
            "timestamp": times[0],
        }
        rows.append(row)
    home_enabled = isinstance(metadata.get("home_wifi"), dict)
    frame = pd.DataFrame(rows, columns=FLOW_SCHEMA_COLUMNS)
    if home_enabled:
        packet_frame = build_packet_frame(run_id, data_root)
        home_rows = []
        for flow_id, group in packet_frame.groupby("flow_id", sort=False):
            device_types = set()
            external_types = set()
            device_ids = set()
            activities = set()
            directions = set(group["network_direction"].astype(str))
            wifi_rssi = []
            wifi_snr = []
            retransmissions = []
            for endpoint in ("src", "dst"):
                role_column = f"{endpoint}_device_role"
                type_column = f"{endpoint}_device_type"
                id_column = f"{endpoint}_device_id"
                for role, device_type, device_id in zip(
                    group[role_column],
                    group[type_column],
                    group[id_column],
                ):
                    if device_id:
                        device_ids.add(str(device_id))
                    if not device_type:
                        continue
                    if role == "external_service":
                        external_types.add(str(device_type))
                    else:
                        device_types.add(str(device_type))
                rssi = group[f"{endpoint}_wifi_rssi_dbm"].astype(float)
                snr = group[f"{endpoint}_wifi_snr_db"].astype(float)
                retry = group[f"{endpoint}_wifi_retransmission_count"].astype(float)
                wifi_rssi.extend(rssi[rssi > -127].tolist())
                wifi_snr.extend(snr[snr > 0].tolist())
                retransmissions.extend(retry[retry > 0].tolist())
            activities.update(
                item
                for item in group["traffic_activity"].astype(str)
                if item
            )
            if {"lan_to_external", "external_to_lan"} <= directions:
                network_direction = "bidirectional_lan_external"
            elif len(directions) == 1:
                network_direction = next(iter(directions))
            else:
                network_direction = "mixed"
            home_rows.append(
                {
                    "flow_id": flow_id,
                    "household_device_type": "|".join(sorted(device_types)),
                    "external_service_type": "|".join(sorted(external_types)),
                    "network_direction": network_direction,
                    "mean_wifi_rssi_dbm": fmean(wifi_rssi) if wifi_rssi else -127.0,
                    "mean_wifi_snr_db": fmean(wifi_snr) if wifi_snr else 0.0,
                    "estimated_wifi_retransmissions": max(retransmissions, default=0.0),
                    "device_ids_json": json.dumps(sorted(device_ids)),
                    "traffic_activities_json": json.dumps(sorted(activities)),
                }
            )
        frame = frame.merge(pd.DataFrame(home_rows), on="flow_id", how="left", validate="one_to_one")
        frame = frame[FLOW_SCHEMA_COLUMNS + HOME_FLOW_COLUMNS]
    column_classification = {
        "feature_columns": MODEL_COLUMNS
        + (HOME_FLOW_MODEL_FEATURES if home_enabled else []),
        "label_columns": [
            "label",
            "attack_family",
            "attack_families_json",
            "mixed_label_flow",
        ],
        "provenance_columns": [
            "simulation_run_id",
            "flow_id",
            "network_flow_key",
            "scenario_id",
            "packet_indexes",
        ]
        + (
            ["device_ids_json", "traffic_activities_json"]
            if home_enabled
            else []
        ),
        "auxiliary_feature_columns": [
            "forward_packets",
            "reverse_packets",
            "forward_bytes",
            "reverse_bytes",
            "protocol",
        ],
        "metadata_columns": ["timestamp"],
    }
    validate_column_classification(frame.columns, column_classification)
    output_dir = data_root / "processed" / "flow_features"
    output_dir.mkdir(parents=True, exist_ok=True)
    frame_csv = output_dir / f"{run_id}_flow.csv"
    _preserve_before_write(frame_csv, data_root)
    frame.to_csv(frame_csv, index=False)

    manifest_dir = data_root / "metadata" / "features"
    manifest_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = manifest_dir / f"{run_id}_feature_manifest.json"
    manifest = {
        "run_id": run_id,
        "schema_version": (
            HOME_FLOW_SCHEMA_VERSION if home_enabled else FLOW_SCHEMA_VERSION
        ),
        "random_seed": metadata.get("random_seed"),
        "simulator_config_sha256": metadata.get("simulator_config_sha256"),
        "feature_extractor_version": "2.0",
        "column_classification_version": "1.0",
        "source_pcap": str(pcap_path),
        "source_pcap_sha256": _sha256(pcap_path),
        "source_pcap_size_bytes": pcap_path.stat().st_size,
        "source_metadata": str(metadata_path),
        "source_metadata_sha256": _sha256(metadata_path),
        "source_packet_truth": str(packet_path),
        "source_event_truth": str(event_path),
        "source_packet_truth_sha256": _sha256(packet_path),
        "source_event_truth_sha256": _sha256(event_path),
        "source_packet_count": integrity["packet_count"],
        "source_event_count": integrity["event_count"],
        "unique_flow_count": len(flows),
        "flow_timeout_seconds": flow_timeout,
        "extraction_timestamp": datetime.now(timezone.utc).isoformat(),
        "feature_csv": str(frame_csv),
        "feature_csv_sha256": _sha256(frame_csv),
        "feature_csv_size_bytes": frame_csv.stat().st_size,
        "feature_row_count": len(frame),
        **column_classification,
    }
    if home_enabled:
        telemetry_path = data_root / "telemetry" / f"{run_id}_home_network.jsonl"
        if not telemetry_path.is_file():
            raise FileNotFoundError(
                f"Home Wi-Fi telemetry is missing for {run_id}: {telemetry_path}"
            )
        manifest.update(
            {
                "source_home_telemetry": str(telemetry_path),
                "source_home_telemetry_sha256": _sha256(telemetry_path),
                "source_home_telemetry_size_bytes": telemetry_path.stat().st_size,
                "telemetry_provenance": "synthetic_simulator",
            }
        )
    _preserve_before_write(manifest_path, data_root)
    manifest_path.write_text(
        json.dumps(manifest, indent=2),
        encoding="utf-8",
    )
    return frame

