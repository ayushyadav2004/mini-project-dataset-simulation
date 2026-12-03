from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
from scapy.all import DNS, DNSQR, Ether, IP, TCP, UDP, PcapReader
from scapy.packet import Packet

from src.capture.integrity import validate_capture_contract
from src.features.flow_keys import FlowInstanceTracker, packet_flow_key
from src.features.representation_io import write_representation


PACKET_SCHEMA_VERSION = "1.1"
HOME_PACKET_SCHEMA_VERSION = "1.3"
PACKET_COLUMNS = [
    "simulation_run_id",
    "packet_index",
    "timestamp",
    "relative_time",
    "packet_size_bytes",
    "ip_size_bytes",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "ip_ttl",
    "ip_flags",
    "tcp_flags",
    "syn_flag_count",
    "ack_flag_count",
    "rst_flag_count",
    "tcp_window",
    "tcp_payload_length",
    "udp_length",
    "udp_payload_length",
    "dns_id",
    "dns_qr",
    "dns_qname",
    "dns_qtype",
    "dns_rcode",
    "flow_id",
    "flow_direction",
    "scenario_id",
    "scenario_flow_id",
    "template_family_id",
    "scenario_template_id",
    "label",
    "attack_family",
]
HOME_PACKET_COLUMNS = [
    "src_mac",
    "dst_mac",
    "application_family",
    "traffic_activity",
    "application_label",
    "src_device_id",
    "src_device_type",
    "src_device_role",
    "dst_device_id",
    "dst_device_type",
    "dst_device_role",
    "network_direction",
    "synthetic_wifi",
    "telemetry_source",
    "src_wifi_rssi_dbm",
    "dst_wifi_rssi_dbm",
    "src_wifi_snr_db",
    "dst_wifi_snr_db",
    "src_wifi_retransmission_count",
    "dst_wifi_retransmission_count",
]
PACKET_MODEL_FEATURES = [
    "relative_time",
    "packet_size_bytes",
    "ip_size_bytes",
    "src_port",
    "dst_port",
    "protocol",
    "ip_ttl",
    "ip_flags",
    "tcp_flags",
    "syn_flag_count",
    "ack_flag_count",
    "rst_flag_count",
    "tcp_window",
    "tcp_payload_length",
    "udp_length",
    "udp_payload_length",
    "dns_qr",
    "dns_qtype",
    "dns_rcode",
]
HOME_PACKET_MODEL_FEATURES = [
    "src_device_type",
    "src_device_role",
    "dst_device_type",
    "dst_device_role",
    "network_direction",
    "src_wifi_rssi_dbm",
    "dst_wifi_rssi_dbm",
    "src_wifi_snr_db",
    "dst_wifi_snr_db",
    "src_wifi_retransmission_count",
    "dst_wifi_retransmission_count",
]


def _dns_feature_values(packet: Packet) -> tuple[int, int, str, int, int]:
    if DNS not in packet:
        return -1, -1, "none", 0, -1
    dns = packet[DNS]
    question_field = dns.getfieldval("qd")
    question = (
        question_field[0]
        if isinstance(question_field, list) and question_field
        else question_field
    )
    if not isinstance(question, DNSQR):
        return -1, -1, "", 0, -1
    name = question.qname
    qname = name.decode("ascii", errors="replace") if isinstance(name, bytes) else str(name)
    return int(dns.id), int(dns.qr), qname, int(question.qtype), int(dns.rcode)


def build_packet_frame(run_id: str, data_root: str | Path = "data") -> pd.DataFrame:
    data_root = Path(data_root)
    raw_dir = data_root / "raw"
    truth_dir = data_root / "ground_truth"
    pcap_path = raw_dir / f"{run_id}.pcap"
    packet_truth_path = truth_dir / f"{run_id}_packets.jsonl"
    event_path = truth_dir / f"{run_id}_events.jsonl"
    metadata_path = raw_dir / f"{run_id}_metadata.json"
    integrity = validate_capture_contract(
        pcap_path, packet_truth_path, event_path, metadata_path
    )
    links = [
        json.loads(line)
        for line in packet_truth_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    home_enabled = isinstance(metadata.get("home_wifi"), dict)
    wifi_by_device = {}
    if home_enabled:
        telemetry_path = data_root / "telemetry" / f"{run_id}_home_network.jsonl"
        if not telemetry_path.is_file():
            raise FileNotFoundError(
                f"Home Wi-Fi telemetry is missing for {run_id}: {telemetry_path}"
            )
        for line in telemetry_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            record = json.loads(line)
            if record.get("record_type") == "wifi_association":
                if (
                    record.get("synthetic") is not True
                    or record.get("source") != "synthetic_simulator"
                ):
                    raise ValueError(f"Home Wi-Fi telemetry provenance is invalid for {run_id}")
                wifi_by_device[record["device_id"]] = record
        expected_devices = {
            device["device_id"] for device in metadata["home_wifi"]["devices"]
        }
        if set(wifi_by_device) != expected_devices:
            raise ValueError(f"Home Wi-Fi association telemetry is incomplete for {run_id}")
    enforce_flow_links = int(metadata.get("simulation_contract_version", 0)) >= 2
    tracker = FlowInstanceTracker(
        float(metadata.get("flow_timeout_seconds", 30.0))
    )
    rows = []
    with PcapReader(str(pcap_path)) as reader:
        for index, packet in enumerate(reader):
            if index >= len(links):
                raise ValueError(f"Packet {index} has no ground-truth link")
            link = links[index]
            key = packet_flow_key(packet)
            if key is None:
                raise ValueError(f"Packet {index} does not contain an identifiable IP flow")
            timestamp = float(packet.time)
            flow_id, direction = tracker.observe(key, timestamp, run_id)
            if enforce_flow_links and link.get("flow_id") != flow_id:
                raise ValueError(
                    f"Packet {index} flow ID conflicts with PCAP-derived flow instance"
                )
            ip = packet[IP]
            transport = packet[TCP] if TCP in packet else packet[UDP] if UDP in packet else None
            src_port = int(transport.sport) if transport is not None else 0
            dst_port = int(transport.dport) if transport is not None else 0
            dns_id, dns_qr, dns_qname, dns_qtype, dns_rcode = (
                _dns_feature_values(packet)
            )
            tcp = packet[TCP] if TCP in packet else None
            udp = packet[UDP] if UDP in packet else None
            rows.append(
                {
                    "simulation_run_id": run_id,
                    "packet_index": index,
                    "timestamp": timestamp,
                    "relative_time": timestamp - integrity["synthetic_clock_start_timestamp"],
                    "packet_size_bytes": len(packet),
                    "ip_size_bytes": len(bytes(ip)),
                    "src_ip": ip.src,
                    "dst_ip": ip.dst,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "protocol": "TCP" if tcp is not None else "UDP" if udp is not None else str(ip.proto),
                    "ip_ttl": int(ip.ttl),
                    "ip_flags": int(ip.flags),
                    "tcp_flags": int(tcp.flags) if tcp is not None else 0,
                    "syn_flag_count": int(bool(int(tcp.flags) & 0x02)) if tcp is not None else 0,
                    "ack_flag_count": int(bool(int(tcp.flags) & 0x10)) if tcp is not None else 0,
                    "rst_flag_count": int(bool(int(tcp.flags) & 0x04)) if tcp is not None else 0,
                    "tcp_window": int(tcp.window) if tcp is not None else 0,
                    "tcp_payload_length": len(bytes(tcp.payload)) if tcp is not None else 0,
                    "udp_length": int(udp.len or 0) if udp is not None else 0,
                    "udp_payload_length": len(bytes(udp.payload)) if udp is not None else 0,
                    "dns_id": dns_id,
                    "dns_qr": dns_qr,
                    "dns_qname": dns_qname,
                    "dns_qtype": dns_qtype,
                    "dns_rcode": dns_rcode,
                    "flow_id": flow_id,
                    "flow_direction": direction,
                    "scenario_id": link["scenario_id"],
                    "scenario_flow_id": link.get("scenario_flow_id", ""),
                    "template_family_id": link.get("template_family_id", ""),
                    "scenario_template_id": link.get("scenario_template_id", ""),
                    "label": link["label"],
                    "attack_family": link.get("attack_family", "unknown"),
                    **(
                        {
                            "application_family": link.get(
                                "application_family", "none"
                            ) or "none",
                            "src_mac": packet[Ether].src if Ether in packet else "",
                            "dst_mac": packet[Ether].dst if Ether in packet else "",
                            "traffic_activity": link.get("traffic_activity", "")
                            or "none",
                            "application_label": link.get(
                                "application_label", ""
                            ) or "none",
                            "src_device_id": link.get("src_device_id", ""),
                            "src_device_type": link.get("src_device_type", ""),
                            "src_device_role": link.get("src_device_role", ""),
                            "dst_device_id": link.get("dst_device_id", ""),
                            "dst_device_type": link.get("dst_device_type", ""),
                            "dst_device_role": link.get("dst_device_role", ""),
                            "network_direction": link.get(
                                "network_direction", ""
                            ),
                            "synthetic_wifi": bool(
                                link.get("synthetic_wifi", False)
                            ),
                            "telemetry_source": link.get("telemetry_source", ""),
                            "src_wifi_rssi_dbm": wifi_by_device.get(
                                link.get("src_device_id", ""), {}
                            ).get("estimated_rssi_dbm", -127),
                            "dst_wifi_rssi_dbm": wifi_by_device.get(
                                link.get("dst_device_id", ""), {}
                            ).get("estimated_rssi_dbm", -127),
                            "src_wifi_snr_db": wifi_by_device.get(
                                link.get("src_device_id", ""), {}
                            ).get("estimated_snr_db", 0),
                            "dst_wifi_snr_db": wifi_by_device.get(
                                link.get("dst_device_id", ""), {}
                            ).get("estimated_snr_db", 0),
                            "src_wifi_retransmission_count": wifi_by_device.get(
                                link.get("src_device_id", ""), {}
                            ).get("estimated_retransmission_count", 0),
                            "dst_wifi_retransmission_count": wifi_by_device.get(
                                link.get("dst_device_id", ""), {}
                            ).get("estimated_retransmission_count", 0),
                        }
                        if home_enabled
                        else {}
                    ),
                }
            )
    if len(rows) != integrity["packet_count"]:
        raise ValueError(
            f"Packet feature count mismatch: {len(rows)} != {integrity['packet_count']}"
        )
    columns = PACKET_COLUMNS + (HOME_PACKET_COLUMNS if home_enabled else [])
    return pd.DataFrame(rows, columns=columns)


def extract_packet_features(
    run_id: str,
    data_root: str | Path = "data",
    packet_frame: pd.DataFrame | None = None,
) -> pd.DataFrame:
    data_root = Path(data_root)
    frame = packet_frame if packet_frame is not None else build_packet_frame(run_id, data_root)
    metadata = json.loads(
        (data_root / "raw" / f"{run_id}_metadata.json").read_text(encoding="utf-8")
    )
    packet_truth_path = data_root / "ground_truth" / f"{run_id}_packets.jsonl"
    event_path = data_root / "ground_truth" / f"{run_id}_events.jsonl"
    pcap_path = data_root / "raw" / f"{run_id}.pcap"
    output = data_root / "processed" / "packet_features" / f"{run_id}_packets.csv"
    home_enabled = isinstance(metadata.get("home_wifi"), dict)
    model_features = PACKET_MODEL_FEATURES + (
        HOME_PACKET_MODEL_FEATURES if home_enabled else []
    )
    provenance_columns = [
        "simulation_run_id",
        "packet_index",
        "flow_id",
        "flow_direction",
        "scenario_id",
        "scenario_flow_id",
        "template_family_id",
        "scenario_template_id",
        "src_ip",
        "dst_ip",
    ]
    metadata_columns = ["timestamp", "dns_id"]
    classification = {
        "feature_columns": model_features,
        "label_columns": ["label", "attack_family"],
        "provenance_columns": provenance_columns,
        "auxiliary_feature_columns": ["dns_qname"],
        "metadata_columns": metadata_columns,
    }
    if home_enabled:
        classification["provenance_columns"] += [
            "application_family",
            "traffic_activity",
            "application_label",
            "src_device_id",
            "dst_device_id",
            "src_mac",
            "dst_mac",
        ]
        classification["metadata_columns"] += [
            "synthetic_wifi",
            "telemetry_source",
        ]
    write_representation(
        frame,
        data_root,
        run_id,
        "packet",
        HOME_PACKET_SCHEMA_VERSION if home_enabled else PACKET_SCHEMA_VERSION,
        output,
        pcap_path,
        packet_truth_path,
        event_path,
        int(metadata["packet_count"]),
        classification,
    )
    return frame
