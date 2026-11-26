from __future__ import annotations

import json
from pathlib import Path

from scapy.all import PcapReader
from scapy.error import Scapy_Exception


def validate_capture_contract(
    pcap_path: str | Path,
    packet_links_path: str | Path,
    events_path: str | Path,
    metadata_path: str | Path,
) -> dict:
    pcap_path = Path(pcap_path)
    packet_links_path = Path(packet_links_path)
    events_path = Path(events_path)
    metadata_path = Path(metadata_path)

    for path in (pcap_path, packet_links_path, events_path, metadata_path):
        if not path.exists():
            raise FileNotFoundError(path)

    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    links = [
        json.loads(line)
        for line in packet_links_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    events = [
        json.loads(line)
        for line in events_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    packet_count = 0
    previous = None
    timestamps = []
    try:
        with PcapReader(str(pcap_path)) as reader:
            for packet in reader:
                timestamp = float(packet.time)
                if previous is not None and timestamp < previous:
                    raise ValueError("PCAP timestamps are not ordered")
                timestamps.append(timestamp)
                previous = timestamp
                packet_count += 1
    except (Scapy_Exception, EOFError, OSError) as exc:
        raise ValueError(f"Malformed or truncated PCAP: {pcap_path}") from exc

    expected_packet_count = int(metadata.get("packet_count", -1))
    if packet_count != expected_packet_count:
        raise ValueError(
            f"Packet count mismatch: PCAP={packet_count}, metadata={expected_packet_count}"
        )
    if len(links) != packet_count:
        raise ValueError(
            f"Packet-link count mismatch: PCAP={packet_count}, packet_links={len(links)}"
        )
    if len(events) == 0:
        raise ValueError("Event ground truth is empty")
    expected_event_count = metadata.get("event_count")
    if expected_event_count is not None and int(expected_event_count) != len(events):
        raise ValueError(
            f"Event count mismatch: JSONL={len(events)}, metadata={expected_event_count}"
        )

    for index, link in enumerate(links):
        if int(link.get("packet_index", -1)) != index:
            raise ValueError(
                f"Mismatched packet index at position {index}: got {link.get('packet_index')}"
            )
        if link.get("scenario_id") is None:
            raise ValueError(f"Packet {index} has no scenario_id")
        if link.get("label") not in {"benign", "malicious"}:
            raise ValueError(f"Packet {index} has invalid label")

    event_by_scenario = {event["scenario_id"]: event for event in events}
    if len(event_by_scenario) != len(events):
        raise ValueError("Duplicate scenario_id values in event ground truth")
    for index, link in enumerate(links):
        event = event_by_scenario.get(link["scenario_id"])
        if event is None:
            raise ValueError(f"Packet {index} references missing event {link['scenario_id']}")
        if event["label"] != link["label"]:
            raise ValueError(f"Packet {index} label conflicts with event ground truth")
        if event.get("attack_family") != link.get("attack_family"):
            raise ValueError(f"Packet {index} attack family conflicts with event ground truth")

    if timestamps:
        if not all(
            a <= b
            for a, b in zip(timestamps, timestamps[1:])
        ):
            raise ValueError("Packet timestamps are not ordered")
    return {
        "packet_count": packet_count,
        "packet_link_count": len(links),
        "event_count": len(events),
        "timestamp_ordered": True,
        "synthetic_clock_start_timestamp": min(timestamps) if timestamps else None,
        "synthetic_clock_end_timestamp": max(timestamps) if timestamps else None,
    }
