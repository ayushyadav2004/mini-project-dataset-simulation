from __future__ import annotations

import json
from pathlib import Path

from scapy.all import PcapReader
from scapy.error import Scapy_Exception


def validate_pcap(pcap_path: str | Path, metadata_path: str | Path) -> dict:
    pcap_path = Path(pcap_path)
    metadata_path = Path(metadata_path)
    if not pcap_path.exists():
        raise FileNotFoundError(pcap_path)
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    count = 0
    previous = None
    try:
        with PcapReader(str(pcap_path)) as reader:
            for packet in reader:
                timestamp = float(packet.time)
                if previous is not None and timestamp < previous:
                    raise ValueError("PCAP timestamps are not ordered")
                previous = timestamp
                count += 1
    except (Scapy_Exception, EOFError, OSError) as exc:
        raise ValueError(f"Malformed or truncated PCAP: {pcap_path}") from exc
    if count != int(metadata["packet_count"]):
        raise ValueError(f"Packet count mismatch: capture={count}, metadata={metadata['packet_count']}")
    return {"packet_count": count, "timestamp_ordered": True, "pcap_path": str(pcap_path)}

