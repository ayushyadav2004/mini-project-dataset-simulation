from __future__ import annotations

import hashlib
from dataclasses import dataclass

from scapy.all import IP, TCP, UDP


@dataclass(frozen=True)
class NetworkFlowKey:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str

    def canonical_tuple(self) -> tuple[str, str, int, int, str]:
        forward = (self.src_ip, self.dst_ip, self.src_port, self.dst_port)
        reverse = (self.dst_ip, self.src_ip, self.dst_port, self.src_port)
        endpoints = min(forward, reverse)
        if endpoints == forward:
            return (*forward, self.protocol)
        return (
            reverse[0],
            reverse[1],
            reverse[2],
            reverse[3],
            self.protocol,
        )

    def flow_id(self) -> str:
        canonical = "|".join(str(value) for value in self.canonical_tuple())
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


class FlowInstanceTracker:
    def __init__(self, timeout_seconds: float = 30.0):
        if timeout_seconds < 0:
            raise ValueError("timeout_seconds must be non-negative")
        self.timeout_seconds = float(timeout_seconds)
        self._last_seen: dict[str, float] = {}
        self._active_ids: dict[str, str] = {}

    def observe(
        self,
        key: NetworkFlowKey,
        timestamp: float,
        run_id: str = "",
    ) -> tuple[str, str]:
        canonical = key.canonical_tuple()
        base_key = "|".join(str(value) for value in canonical)
        previous = self._last_seen.get(base_key)
        if previous is None or timestamp - previous > self.timeout_seconds:
            instance_key = f"{run_id}|{base_key}|{timestamp:.6f}"
            self._active_ids[base_key] = hashlib.sha256(
                instance_key.encode("utf-8")
            ).hexdigest()[:16]
        self._last_seen[base_key] = timestamp
        forward = (key.src_ip, key.dst_ip, key.src_port, key.dst_port)
        return self._active_ids[base_key], (
            "forward" if forward == canonical[:4] else "reverse"
        )


def packet_flow_key(packet) -> NetworkFlowKey | None:
    if IP not in packet:
        return None
    ip = packet[IP]
    if TCP in packet:
        transport = packet[TCP]
        protocol = "TCP"
    elif UDP in packet:
        transport = packet[UDP]
        protocol = "UDP"
    else:
        return NetworkFlowKey(
            src_ip=ip.src,
            dst_ip=ip.dst,
            src_port=0,
            dst_port=0,
            protocol=str(ip.proto),
        )
    return NetworkFlowKey(
        src_ip=ip.src,
        dst_ip=ip.dst,
        src_port=int(transport.sport),
        dst_port=int(transport.dport),
        protocol=protocol,
    )

