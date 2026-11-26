from __future__ import annotations

import hashlib
import json
from typing import Iterable

from scapy.all import DNS, IP, TCP, UDP
from scapy.packet import Packet


EXACT_TRACE_SIGNATURE_VERSION = "1"
NORMALIZED_TRACE_SIGNATURE_VERSION = "1"
TEMPLATE_SIGNATURE_VERSION = "1"
KNOWN_SERVICE_PORTS = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    53: "dns",
    80: "http",
    443: "https",
    9100: "monitor",
    1900: "ssdp",
}


def canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def stable_identifier(prefix: str, value: object, version: str = "1") -> str:
    digest = hashlib.sha256(
        b"intelligent-nids-id\0"
        + prefix.encode("ascii")
        + b"\0"
        + version.encode("ascii")
        + b"\0"
        + canonical_json(value)
    ).hexdigest()
    return f"{prefix}-{digest[:20]}"


def exact_trace_signature(
    packets: Iterable[Packet],
    scope: str,
) -> str:
    digest = hashlib.sha256()
    digest.update(b"intelligent-nids-exact-trace\0")
    digest.update(EXACT_TRACE_SIGNATURE_VERSION.encode("ascii"))
    digest.update(b"\0")
    digest.update(scope.encode("ascii"))
    digest.update(b"\0")
    for packet in packets:
        serialized = bytes(packet)
        digest.update(len(serialized).to_bytes(8, "big"))
        digest.update(serialized)
    return digest.hexdigest()


def _payload_bytes(packet: Packet) -> bytes:
    if TCP in packet:
        return bytes(packet[TCP].payload)
    if UDP in packet:
        return bytes(packet[UDP].payload)
    return b""


def _service_class(port: int) -> str:
    return KNOWN_SERVICE_PORTS.get(port, "other")


def normalized_trace_signature(
    packets: Iterable[Packet],
    scope: str,
) -> str:
    packet_list = list(packets)
    if not packet_list:
        raise ValueError("A trace signature requires at least one packet")

    first_ip = packet_list[0][IP] if IP in packet_list[0] else None
    if first_ip is None:
        raise ValueError("Normalized network trace signatures require IP packets")
    initiator = str(first_ip.src)
    responder = str(first_ip.dst)
    first_timestamp = float(packet_list[0].time)
    previous_timestamp = first_timestamp
    destination_port_ranks: dict[int, int] = {}
    records = []

    for packet in packet_list:
        if IP not in packet:
            raise ValueError("Normalized network trace signatures require IP packets")
        ip = packet[IP]
        source = str(ip.src)
        destination = str(ip.dst)
        direction = (
            "initiator_to_responder"
            if source == initiator and destination == responder
            else "responder_to_initiator"
            if source == responder and destination == initiator
            else "other"
        )
        if TCP in packet:
            transport = packet[TCP]
            protocol = "TCP"
            flags = int(transport.flags)
            transport_length = len(bytes(transport.payload))
            destination_port = int(transport.dport)
        elif UDP in packet:
            transport = packet[UDP]
            protocol = "UDP"
            flags = 0
            transport_length = len(bytes(transport.payload))
            destination_port = int(transport.dport)
        else:
            protocol = f"IP:{int(ip.proto)}"
            flags = 0
            transport_length = len(bytes(ip.payload))
            destination_port = 0

        if destination_port not in destination_port_ranks:
            destination_port_ranks[destination_port] = len(destination_port_ranks)
        dns_qtype = None
        if DNS in packet:
            dns = packet[DNS]
            question = dns.getfieldval("qd")
            if isinstance(question, list):
                question = question[0] if question else None
            if question is not None:
                dns_qtype = int(question.qtype)

        timestamp = float(packet.time)
        delta_ms = max(0, round((timestamp - previous_timestamp) * 1000))
        previous_timestamp = timestamp
        payload = _payload_bytes(packet)
        records.append(
            {
                "direction": direction,
                "protocol": protocol,
                "ip_length": len(bytes(ip)),
                "packet_length": len(bytes(packet)),
                "transport_payload_length": transport_length,
                "flags": flags,
                "service_class": _service_class(destination_port),
                "destination_port_rank": destination_port_ranks[destination_port],
                "dns_qtype": dns_qtype,
                "payload_sha256": hashlib.sha256(payload).hexdigest(),
                "interarrival_ms": delta_ms,
            }
        )

    normalized = {
        "version": NORMALIZED_TRACE_SIGNATURE_VERSION,
        "scope": scope,
        "packets": records,
    }
    return hashlib.sha256(
        b"intelligent-nids-normalized-trace\0" + canonical_json(normalized)
    ).hexdigest()
