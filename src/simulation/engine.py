from __future__ import annotations

import hashlib
import ipaddress
import json
import random
from collections import Counter

import numpy as np
from datetime import datetime, timezone
from pathlib import Path

from scapy.all import DHCP, DNS, DNSQR, DNSRR, Ether, IP, Raw, TCP, UDP, wrpcap

from src.features.flow_keys import FlowInstanceTracker, packet_flow_key
from src.simulation.signatures import (
    exact_trace_signature,
    normalized_trace_signature,
    stable_identifier,
)
from src.simulation.home_wifi import (
    HOME_ACTIVITY_SERVICE,
    home_activity_labels,
    home_attack_targets,
    home_device_coverage_activities,
)


PRIVATE_SERVICES = {
    "web": "10.10.0.10",
    "dns": "10.10.0.53",
    "file": "10.10.0.20",
    "monitor": "10.10.0.99",
}
CLIENTS = ["10.10.0.101", "10.10.0.102", "10.10.0.103"]
MAX_PACKETS_PER_RUN = 5000
SIMULATOR_VERSION = "2.4"
SUPPORTED_ATTACK_FAMILIES = {
    "port_scan",
    "dos_burst",
    "failed_auth",
    "connection_spike",
    "udp_anomaly",
    "abnormal_packet_size",
}
REQUIRED_BENIGN_APPLICATIONS = ("dns", "http", "ftp", "tcp", "monitor")


def _mac_for_ip(address: str) -> str:
    octets = ipaddress.IPv4Address(address).packed
    return "02:" + ":".join(f"{value:02x}" for value in octets) + ":01"


def _ethernet(src: str, dst: str):
    return Ether(src=_mac_for_ip(src), dst=_mac_for_ip(dst))


def _scenario_flow_id(run_id: str, scenario_id: str) -> str:
    digest = hashlib.sha256(f"{run_id}|{scenario_id}".encode()).hexdigest()
    return digest[:16]


class PortableSimulationEngine:
    def __init__(
        self,
        data_root: str | Path = "data",
        packet_limit: int = 250,
        flow_timeout_seconds: float = 30.0,
        benign_ratio: float = 0.7,
        benign_activity_weights: dict[str, float] | None = None,
        attack_families: tuple[str, ...] | list[str] | None = None,
        topology_config: dict | None = None,
        traffic_profile: dict | None = None,
        template_catalog: dict | None = None,
        experiment_context: dict | None = None,
        scenario: str = "mixed",
    ):
        self.data_root = Path(data_root)
        self.packet_limit = int(packet_limit)
        supported_scenarios = {"scenario_1", "scenario_2", "scenario_3", "mixed"}
        if scenario not in supported_scenarios:
            raise ValueError(f"Unsupported scenario: {scenario}")
        self.scenario = scenario
        if scenario == "scenario_2":
            flow_timeout_seconds = max(float(flow_timeout_seconds), 61.0)
        self.flow_timeout_seconds = float(flow_timeout_seconds)
        self.topology_config = topology_config or {
            "clients": CLIENTS,
            "services": PRIVATE_SERVICES,
            "client_services": {
                client: list(PRIVATE_SERVICES) for client in CLIENTS
            },
        }
        self.home_wifi = self.topology_config.get("home_wifi")
        self.home_devices_by_ip = (
            self.home_wifi.get("ip_to_device", {}) if self.home_wifi else {}
        )
        self.clients = list(self.topology_config["clients"])
        self.services = dict(self.topology_config["services"])
        self.client_services = {
            client: set(services)
            for client, services in self.topology_config["client_services"].items()
        }
        profile_weights = (
            traffic_profile.get("benign_weights")
            if traffic_profile is not None
            else benign_activity_weights
        )
        self.benign_ratio = float(
            traffic_profile.get("benign_ratio", benign_ratio)
            if traffic_profile is not None
            else benign_ratio
        )
        self.benign_activity_weights = profile_weights or {
            "dns": 0.25,
            "http": 0.35,
            "tcp": 0.2,
            "ftp": 0.1,
            "monitor": 0.1,
        }
        if scenario == "scenario_1":
            self.benign_ratio = 0.90
            self.benign_activity_weights = {
                "dns_resolution": 0.50,
                "iot_background": 0.10,
                "web_browsing": 0.30,
                "video_conferencing": 0.10,
            }
        elif scenario == "scenario_2":
            self.benign_ratio = 0.85
        elif scenario == "scenario_3":
            self.benign_ratio = 0.70
        profile_attack_weights = (
            traffic_profile.get("attack_weights")
            if traffic_profile is not None
            else None
        )
        self.attack_weights = profile_attack_weights or {
            family: 1.0 for family in (attack_families or SUPPORTED_ATTACK_FAMILIES)
        }
        if not self.attack_weights or any(
            float(weight) <= 0 for weight in self.attack_weights.values()
        ):
            raise ValueError("synthetic attack-family weights must be positive")
        self.attack_families = tuple(attack_families or (
            "port_scan",
            "dos_burst",
            "failed_auth",
            "connection_spike",
            "udp_anomaly",
            "abnormal_packet_size",
        ))
        self.attack_families = tuple(
            family for family in self.attack_families if family in self.attack_weights
        )
        self.traffic_profile = traffic_profile or {}
        self.template_catalog = template_catalog or {}
        self.experiment_context = experiment_context or {}
        self.requires_family_coverage = bool(
            self.experiment_context.get(
                "require_family_coverage", bool(self.experiment_context)
            )
        )
        self.requires_benign_application_coverage = bool(
            self.experiment_context.get(
                "require_benign_application_coverage",
                self.requires_family_coverage,
            )
        )
        self.requires_attack_family_coverage = bool(
            self.experiment_context.get(
                "require_attack_family_coverage",
                self.requires_family_coverage,
            )
        )
        self.track_template_provenance = bool(
            self.experiment_context.get("template_set_id")
        )
        interarrival = self.traffic_profile.get(
            "interarrival_seconds", [0.003, 0.015]
        )
        if (
            not isinstance(interarrival, list)
            or len(interarrival) != 2
            or float(interarrival[0]) <= 0
            or float(interarrival[1]) < float(interarrival[0])
        ):
            raise ValueError("interarrival_seconds must be an increasing positive pair")
        self.interarrival_seconds = (
            float(interarrival[0]),
            float(interarrival[1]),
        )
        if not 1 <= self.packet_limit <= MAX_PACKETS_PER_RUN:
            raise ValueError(f"packet_limit must be between 1 and {MAX_PACKETS_PER_RUN}")
        if self.flow_timeout_seconds < 0:
            raise ValueError("flow_timeout_seconds must be non-negative")
        if not 0.0 < self.benign_ratio < 1.0:
            raise ValueError("benign_ratio must be strictly between 0 and 1")
        if not self.benign_activity_weights or any(
            weight <= 0 for weight in self.benign_activity_weights.values()
        ):
            raise ValueError("benign activity weights must be positive")
        if not self.attack_families:
            raise ValueError("at least one synthetic attack pattern must be configured")
        unsupported = set(self.attack_families) - SUPPORTED_ATTACK_FAMILIES
        if unsupported:
            raise ValueError(f"Unsupported synthetic attack patterns: {sorted(unsupported)}")
        if self.requires_family_coverage and set(self.attack_families) != SUPPORTED_ATTACK_FAMILIES:
            raise ValueError(
                "Grouped runs require all six supported synthetic attack families"
            )
        if self.requires_family_coverage and not self.track_template_provenance:
            raise ValueError("Grouped runs require a template_set_id in experiment_context")
        if self.requires_attack_family_coverage and not self.track_template_provenance:
            raise ValueError(
                "Attack-family coverage requires configured scenario templates"
            )
        if self.track_template_provenance:
            if (
                set(self.template_catalog.get("benign", {}))
                != set(self.benign_activity_weights)
                or set(self.template_catalog.get("attacks", {}))
                != set(self.attack_families)
            ):
                raise ValueError(
                    "Template catalog must match the configured traffic families"
                )
            for activity in self.benign_activity_weights:
                self._clients_for_activity(activity)
            if not self.home_wifi:
                self._clients_for_activity("http")
        if self.requires_family_coverage:
            required_benign = (
                set(self.benign_activity_weights)
                if self.home_wifi
                else set(REQUIRED_BENIGN_APPLICATIONS)
            )
            required_template_families = {
                "benign": required_benign,
                "attacks": set(self.attack_families),
            }
            if (
                set(self.template_catalog.get("benign", {}))
                != required_template_families["benign"]
                or set(self.template_catalog.get("attacks", {}))
                != required_template_families["attacks"]
            ):
                raise ValueError("Grouped template catalog is incomplete")
            if set(self.benign_activity_weights) != required_benign:
                raise ValueError(
                    "Grouped runs require coverage of all configured benign applications"
                )
            for activity in self.benign_activity_weights:
                self._clients_for_activity(activity)
        config_fingerprint = {
            "config_version": SIMULATOR_VERSION,
            "packet_limit": self.packet_limit,
            "flow_timeout_seconds": self.flow_timeout_seconds,
            "benign_ratio": self.benign_ratio,
            "benign_activity_weights": self.benign_activity_weights,
            "attack_weights": self.attack_weights,
            "attack_families": self.attack_families,
            "topology_config": self.topology_config,
            "traffic_profile": self.traffic_profile,
            "template_catalog": self.template_catalog,
            "experiment_context": self.experiment_context,
        }
        self.config_sha256 = hashlib.sha256(
            json.dumps(config_fingerprint, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()

    def _ethernet(self, src: str, dst: str):
        if not self.home_wifi:
            return _ethernet(src, dst)
        router_mac = self.home_wifi["router"]["mac_address"]
        source = self.home_devices_by_ip.get(src, {})
        destination = self.home_devices_by_ip.get(dst, {})
        source_mac = source.get("mac_address", router_mac)
        destination_mac = destination.get("mac_address", router_mac)
        return Ether(src=source_mac, dst=destination_mac)

    def _home_provenance(
        self, src: str, dst: str, family: str, label: str
    ) -> dict:
        if not self.home_wifi:
            return {}
        source_device = self.home_devices_by_ip.get(src, {})
        destination_device = self.home_devices_by_ip.get(dst, {})
        source_is_lan = source_device.get("device_role") != "external_service"
        destination_is_lan = (
            destination_device.get("device_role") != "external_service"
        )
        if source_is_lan and not destination_is_lan:
            direction = "lan_to_external"
        elif not source_is_lan and destination_is_lan:
            direction = "external_to_lan"
        else:
            direction = "lan_internal"
        return {
            "traffic_activity": family if label == "benign" else "",
            "application_label": (
                home_activity_labels().get(family, "") if label == "benign" else ""
            ),
            "src_device_id": source_device.get("device_id", ""),
            "src_device_type": source_device.get("device_type", ""),
            "src_device_role": source_device.get("device_role", ""),
            "dst_device_id": destination_device.get("device_id", ""),
            "dst_device_type": destination_device.get("device_type", ""),
            "dst_device_role": destination_device.get("device_role", ""),
            "network_direction": direction,
            "synthetic_wifi": True,
            "telemetry_source": "synthetic_simulator",
        }

    def _tcp_packet(self, src, dst, sport, dport, flags, seq, ack, payload=b""):
        packet = self._ethernet(src, dst) / IP(src=src, dst=dst) / TCP(
            sport=sport,
            dport=dport,
            flags=flags,
            seq=seq,
            ack=ack,
        )
        if payload:
            packet /= Raw(load=payload)
        return packet

    def _clients_for_activity(self, activity):
        if self.home_wifi:
            available = [
                device_ip
                for device_ip, device in self.home_devices_by_ip.items()
                if device_ip in self.clients
                and activity in device.get("supported_activities", [])
            ]
            if not available:
                raise ValueError(
                    f"No configured household device supports activity {activity}"
                )
            return available
        service = {
            "http": "web",
            "ftp": "file",
            "tcp": "monitor",
        }.get(activity, activity)
        available = [
            client
            for client in self.clients
            if service in self.client_services.get(client, set())
        ]
        if not available:
            raise ValueError(f"No topology client can reach service {service}")
        return available

    def _benign_session(
        self,
        rng,
        activity,
        session_index,
        packet_count,
        template=None,
        source_override=None,
    ):
        template = template or {}
        clients = self._clients_for_activity(activity)
        if self.home_wifi:
            activity_weights = self.home_wifi["device_activity_weights"]
            weights = [activity_weights[client].get(activity, 1.0) for client in clients]
            if source_override is not None:
                if source_override not in clients:
                    raise ValueError(
                        f"Device {source_override} cannot generate activity {activity}"
                    )
                src = source_override
            else:
                src = rng.choices(clients, weights=weights, k=1)[0]
        else:
            src = rng.choice(clients)
        session_port = 20000 + session_index
        if activity in {"dns", "dns_resolution"}:
            domain = (
                f"host-{session_index % 97}."
                f"{template.get('domain', 'service.test.')}"
            )
            transaction_id = rng.randrange(0, 65536)
            qtype = int(template.get("qtype", 1))
            dns_server = self.services["dns"]
            query = (
                self._ethernet(src, dns_server)
                / IP(src=src, dst=dns_server)
                / UDP(sport=session_port, dport=53)
                / DNS(
                    id=transaction_id,
                    rd=1,
                    qd=DNSQR(qname=domain, qtype=qtype),
                )
            )
            answer_record = (
                DNSRR(
                    rrname=domain,
                    type="A",
                    ttl=60,
                    rdata=self.services.get("web", "198.51.100.80"),
                )
                if qtype == 1
                else None
            )
            answer = (
                self._ethernet(dns_server, src)
                / IP(src=dns_server, dst=src)
                / UDP(sport=53, dport=session_port)
                / DNS(
                    id=transaction_id,
                    qr=1,
                    aa=1,
                    qd=DNSQR(qname=domain, qtype=qtype),
                    an=answer_record,
                )
            )
            return [query, answer][:packet_count], src, dns_server, "UDP"

        if self.home_wifi and activity in home_activity_labels():
            service_name = HOME_ACTIVITY_SERVICE[activity]
            if self.scenario == "scenario_1" and activity == "video_conferencing":
                dport = int(rng.choice((443, 3478)))
                payload_size = int(np.clip(rng.gauss(1225, 45), 1100, 1350))
            else:
                dport = int(template["port"])
                payload_size = int(template["payload_size"])
            dst = self.services[service_name]
            activity_payload = home_activity_labels()[activity].encode("ascii")
            payload = (activity_payload + b" ")[:payload_size]
            if len(payload) < payload_size:
                payload += b"S" * (payload_size - len(payload))
            response_payload = b"synthetic-response " + payload
            if activity == "web_browsing":
                request = (
                    b"GET /synthetic/home HTTP/1.1\r\n"
                    b"Host: home.example.test\r\n"
                    b"User-Agent: Synthetic-Home-Client/1.0\r\n\r\n"
                )
                response_payload = (
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                    b"synthetic home page"
                )
            elif activity == "file_transfer":
                request = b"TYPE I\r\nRETR synthetic-home-file.bin\r\n"
                response_payload = b"150 synthetic transfer follows\r\n" + payload
            else:
                request = payload

            if str(template["transport"]).lower() == "tcp":
                response_payload = response_payload[:2048]
                sequence = [
                    self._tcp_packet(src, dst, session_port, dport, "S", 1000, 0),
                    self._tcp_packet(dst, src, dport, session_port, "SA", 5000, 1001),
                    self._tcp_packet(src, dst, session_port, dport, "A", 1001, 5001),
                    self._tcp_packet(src, dst, session_port, dport, "PA", 1001, 5001, request),
                    self._tcp_packet(
                        dst,
                        src,
                        dport,
                        session_port,
                        "PA",
                        5001,
                        1001 + len(request),
                        response_payload,
                    ),
                    self._tcp_packet(
                        src,
                        dst,
                        session_port,
                        dport,
                        "FA",
                        1001 + len(request),
                        5001 + len(response_payload),
                    ),
                ]
                return sequence[:packet_count], src, dst, "TCP"

            forward = (
                self._ethernet(src, dst)
                / IP(src=src, dst=dst)
                / UDP(sport=session_port, dport=dport)
                / Raw(load=payload or b"synthetic")
            )
            reverse = (
                self._ethernet(dst, src)
                / IP(src=dst, dst=src)
                / UDP(sport=dport, dport=session_port)
                / Raw(load=(b"synthetic-response " + payload)[:2048])
            )
            packets = [
                (forward if index % 2 == 0 else reverse).copy()
                for index in range(packet_count)
            ]
            return packets, src, dst, "UDP"

        if activity == "http":
            dst, dport = self.services["web"], 80
            method = str(template.get("method", "GET"))
            path = str(template.get("path", "/synthetic/index.html"))
            request = (
                f"{method} {path} HTTP/1.1\r\n"
                "Host: demo.service.test\r\n\r\n"
            ).encode()
            body = b"" if method == "HEAD" or str(template.get("response", "")).startswith("204") else b"synthetic-response"
            response = (
                f"HTTP/1.1 {template.get('response', '200 OK')}\r\n"
                "Content-Type: text/plain\r\n"
                f"Content-Length: {len(body)}\r\n\r\n"
            ).encode() + body
        elif activity == "ftp":
            dst, dport = self.services["file"], 21
            request = f"{template.get('command', 'RETR synthetic-file.txt')}\r\n".encode()
            response = f"{template.get('response', '150 synthetic transfer follows')}\r\n".encode()
        elif activity == "tcp":
            dst, dport = self.services["monitor"], 9100
            request = f"{template.get('request', 'STATUS synthetic-client')}\r\n".encode()
            response = f"{template.get('response', '200 synthetic-status-ok')}\r\n".encode()
        else:
            dst, dport = self.services["monitor"], 9100
            request = f"{template.get('request', 'STATUS synthetic-client')}\r\n".encode()
            response = f"{template.get('response', '200 synthetic-status-ok')}\r\n".encode()

        sequence = [
            self._tcp_packet(src, dst, session_port, dport, "S", 1000, 0),
            self._tcp_packet(dst, src, dport, session_port, "SA", 5000, 1001),
            self._tcp_packet(src, dst, session_port, dport, "A", 1001, 5001),
            self._tcp_packet(src, dst, session_port, dport, "PA", 1001, 5001, request),
            self._tcp_packet(dst, src, dport, session_port, "PA", 5001, 1001 + len(request), response),
            self._tcp_packet(src, dst, session_port, dport, "FA", 1001 + len(request), 5001 + len(response)),
        ]
        return sequence[:packet_count], src, dst, "TCP"

    def _attack_scenario(self, rng, family, scenario_index, packet_count, template=None):
        template = template or {}
        if self.home_wifi:
            src = rng.choice(
                self._clients_for_activity("file_transfer")
                if family == "failed_auth"
                else self.clients
            )
            dst = self.services[home_attack_targets()[family]]
        else:
            src = rng.choice(self._clients_for_activity("http"))
            dst = self.services["web"]
        packets = []
        if family == "port_scan":
            scan_ports = (21, 22, 23, 80, 443, 445, 3389, 8080)
            if self.scenario == "scenario_3":
                sport = 40000 + scenario_index % 20000
                for offset in range(packet_count):
                    dport = scan_ports[offset % len(scan_ports)]
                    packets.append(
                        self._tcp_packet(src, dst, sport, dport, "S", 1000 + offset, 0)
                    )
                    packets.append(
                        self._tcp_packet(dst, src, dport, sport, "R", 0, 1001 + offset)
                    )
            else:
                start_port = 20 + (scenario_index * int(template.get("stride", 37))) % 500
                for offset in range(packet_count):
                    dport = 1 + (
                        (start_port + offset * int(template.get("stride", 31))) % 65534
                    )
                    sport = 40000 + scenario_index % 20000
                    packets.append(self._tcp_packet(src, dst, sport, dport, "S", 1000 + offset, 0))
        elif family == "dos_burst":
            sport = 30000 + scenario_index % 20000
            dport = rng.choice((80, 9999))
            payload = str(template.get("payload_token", "synthetic-burst")).encode()
            packets = [
                self._ethernet(src, dst)
                / IP(src=src, dst=dst)
                / UDP(sport=sport, dport=dport)
                / Raw(load=payload)
                for _ in range(packet_count)
            ]
        elif family == "failed_auth":
            if not self.home_wifi:
                src = rng.choice(self._clients_for_activity("ftp"))
                dst = self.services["file"]
            sport, dport = 30000 + scenario_index % 20000, 21
            token = str(template.get("payload_token", "synthetic-invalid-token"))
            request = f"AUTH synthetic-user {token}\r\n".encode()
            response = f"530 synthetic-auth-rejected {token}\r\n".encode()
            for attempt in range(packet_count):
                if attempt % 2:
                    packets.append(
                        self._tcp_packet(dst, src, dport, sport, "PA", 5000 + attempt, 1000, response)
                    )
                else:
                    packets.append(
                        self._tcp_packet(src, dst, sport, dport, "PA", 1000 + attempt, 5000, request)
                    )
        elif family == "connection_spike":
            sport = 35000 + scenario_index % 25000
            for attempt in range(packet_count):
                payload_size = int(np.clip(rng.gauss(56, 4), 40, 72))
                payload = b"B" * payload_size if self.scenario == "scenario_2" else b""
                dport = rng.choice((443, 8443)) if self.scenario == "scenario_2" else 80
                packets.append(
                    self._tcp_packet(src, dst, sport, dport, "PA", 2000 + attempt, 5000, payload)
                )
        elif family == "udp_anomaly":
            payload = str(
                template.get("payload_token", "synthetic-udp-pattern")
            ).encode()
            packets = [
                self._ethernet(src, dst)
                / IP(src=src, dst=dst)
                / UDP(sport=35000 + scenario_index % 25000, dport=1900)
                / Raw(load=payload)
                for _ in range(packet_count)
            ]
        else:
            payload_size = int(template.get("payload_size", 1400))
            payload = b"S" * payload_size
            packets = [
                self._tcp_packet(
                    src,
                    dst,
                    36000 + scenario_index % 24000,
                    443,
                    "PA",
                    3000 + offset * len(payload),
                    0,
                    payload,
                )
                for offset in range(packet_count)
            ]
        protocol = "UDP" if UDP in packets[0] else "TCP"
        if self.scenario == "scenario_3" and family == "port_scan":
            packets = packets[:packet_count]
        return packets, src, dst, protocol

    def _write_home_telemetry(
        self,
        run_id: str,
        seed: int,
        packet_links: list[dict],
        scenarios: dict[str, dict],
        protocol_statistics: dict[str, int],
    ) -> Path:
        if not self.home_wifi:
            raise ValueError("Home telemetry requires a configured home topology")
        telemetry_path = self.data_root / "telemetry" / f"{run_id}_home_network.jsonl"
        if telemetry_path.exists():
            raise FileExistsError(
                f"Refusing to replace existing telemetry artifact: {telemetry_path}"
            )
        rng = random.Random(seed ^ 0xD4A7A)
        devices = self.home_wifi["devices"]
        household_device_ids = {device["device_id"] for device in devices}
        sent = Counter()
        received = Counter()
        external_flows = set()
        for link in packet_links:
            source_id = link.get("src_device_id")
            destination_id = link.get("dst_device_id")
            if source_id in household_device_ids:
                sent[source_id] += 1
            if destination_id in household_device_ids:
                received[destination_id] += 1
            if link.get("network_direction") == "lan_to_external":
                external_flows.add(
                    (
                        source_id,
                        link["scenario_id"],
                        link["scenario_flow_id"],
                    )
                )

        start_time = min((link["timestamp"] for link in packet_links), default=0.0)
        records = [
            {
                "record_type": "home_network_summary",
                "simulation_run_id": run_id,
                "timestamp": start_time,
                "synthetic": True,
                "source": "synthetic_simulator",
                "household_profile_id": self.home_wifi["household_profile_id"],
                "router_device_id": self.home_wifi["router"]["device_id"],
                "wifi_ssid": self.home_wifi["wifi"]["ssid"],
                "wifi_bssid": self.home_wifi["wifi"]["bssid"],
                "wifi_band": self.home_wifi["wifi"]["band"],
                "wifi_channel": self.home_wifi["wifi"]["channel"],
                "connected_client_count": len(devices),
                "packet_count_from_pcap": len(packet_links),
                "external_scenario_count": len(external_flows),
                "wifi_frames_present_in_pcap": False,
                "dhcp_lease_records_are_synthetic": True,
                "synthetic_dhcp_lease_record_count": len(devices),
                "dhcp_packet_count_from_pcap": protocol_statistics[
                    "dhcp_packet_count"
                ],
                "dns_packet_count_from_pcap": protocol_statistics[
                    "dns_packet_count"
                ],
                "dns_query_packet_count_from_pcap": protocol_statistics[
                    "dns_query_packet_count"
                ],
                "dns_response_packet_count_from_pcap": protocol_statistics[
                    "dns_response_packet_count"
                ],
                "dns_event_count": protocol_statistics["dns_event_count"],
            }
        ]
        for device in devices:
            device_id = device["device_id"]
            records.append(
                {
                    "record_type": "wifi_association",
                    "simulation_run_id": run_id,
                    "timestamp": start_time,
                    "synthetic": True,
                    "source": "synthetic_simulator",
                    "device_id": device_id,
                    "device_type": device["device_type"],
                    "mac_address": device["mac_address"],
                    "ip_address": device["ip_address"],
                    "ssid": self.home_wifi["wifi"]["ssid"],
                    "bssid": self.home_wifi["wifi"]["bssid"],
                    "association_state": "associated",
                    "estimated_rssi_dbm": rng.randint(
                        *self.home_wifi["wifi"]["estimated_rssi_dbm"]
                    ),
                    "estimated_snr_db": rng.randint(
                        *self.home_wifi["wifi"]["estimated_snr_db"]
                    ),
                    "estimated_retransmission_count": rng.randint(
                        0, max(1, sent[device_id] // 50)
                    ),
                    "packet_count_from_pcap": sent[device_id],
                    "radio_measurements_from_pcap": False,
                }
            )
            records.append(
                {
                    "record_type": "dhcp_lease",
                    "simulation_run_id": run_id,
                    "timestamp": start_time,
                    "synthetic": True,
                    "source": "synthetic_simulator",
                    "device_id": device_id,
                    "mac_address": device["mac_address"],
                    "ip_address": device["ip_address"],
                    "dhcp_server_ip": device["dhcp"]["server_ip"],
                    "lease_id": device["dhcp"]["lease_id"],
                    "lease_seconds": device["dhcp"]["lease_seconds"],
                    "credentials_stored": False,
                    "record_semantics": "synthetic_lease_telemetry_not_dhcp_packet",
                    "dhcp_packet_observed": False,
                }
            )
            records.append(
                {
                    "record_type": "device_traffic_summary",
                    "simulation_run_id": run_id,
                    "timestamp": start_time,
                    "synthetic": True,
                    "source": "synthetic_simulator",
                    "device_id": device_id,
                    "device_type": device["device_type"],
                    "packets_sent_from_pcap": sent[device_id],
                    "packets_received_from_pcap": received[device_id],
                    "estimated_retransmissions_not_observed": True,
                }
            )
        for source_id, scenario_id, scenario_flow_id in sorted(external_flows):
            records.append(
                {
                    "record_type": "synthetic_nat_mapping",
                    "simulation_run_id": run_id,
                    "timestamp": start_time,
                    "synthetic": True,
                    "source": "synthetic_simulator",
                    "device_id": source_id,
                    "private_ip": next(
                        item["ip_address"]
                        for item in devices
                        if item["device_id"] == source_id
                    ),
                    "destination_service_ip": scenarios[scenario_id]["dst_host"],
                    "translated_address": self.home_wifi["router"][
                        "synthetic_nat_address"
                    ],
                    "scenario_flow_id": scenario_flow_id,
                    "scenario_id": scenario_id,
                    "credentials_stored": False,
                }
            )
        records.append(
            {
                "record_type": "router_traffic_summary",
                "simulation_run_id": run_id,
                "timestamp": start_time,
                "synthetic": True,
                "source": "synthetic_simulator",
                "router_device_id": self.home_wifi["router"]["device_id"],
                "packet_count_from_pcap": len(packet_links),
                "unique_scenario_flow_count": len(
                    {link["scenario_flow_id"] for link in packet_links}
                ),
                "telemetry_is_not_observed_wifi": True,
            }
        )
        telemetry_path.parent.mkdir(parents=True, exist_ok=True)
        telemetry_path.write_text(
            "".join(json.dumps(record, sort_keys=True) + "\n" for record in records),
            encoding="utf-8",
        )
        return telemetry_path

    def simulate_run(self, run_index: int, seed: int) -> dict:
        rng = random.Random(seed)
        traffic_rng = random.Random(seed ^ 0xA11CE)
        run_id = self.experiment_context.get(
            "run_id", f"run-{seed}-{run_index:04d}"
        )
        raw_dir = self.data_root / "raw"
        truth_dir = self.data_root / "ground_truth"
        pcap_path = raw_dir / f"{run_id}.pcap"
        packet_truth_path = truth_dir / f"{run_id}_packets.jsonl"
        event_path = truth_dir / f"{run_id}_events.jsonl"
        metadata_path = raw_dir / f"{run_id}_metadata.json"
        telemetry_path = (
            self.data_root / "telemetry" / f"{run_id}_home_network.jsonl"
            if self.home_wifi
            else None
        )
        destinations = (pcap_path, packet_truth_path, event_path, metadata_path) + (
            (telemetry_path,) if telemetry_path else ()
        )
        existing = [str(path) for path in destinations if path.exists()]
        if existing:
            raise FileExistsError(
                "Refusing to replace existing simulation artifacts: " + ", ".join(existing)
            )

        benign_packet_target = round(self.packet_limit * self.benign_ratio)
        if (
            set(self.benign_activity_weights) <= {"dns", "dns_resolution"}
            and benign_packet_target % 2
        ):
            # Keep DNS-only allocations as complete query-response pairs.
            benign_packet_target -= 1
        packet_specs = []
        scenarios = {}
        scenario_packet_specs = {}
        scenario_order = []
        synthetic_clock = 1767225600.0 + run_index * 100000
        packet_index = 0

        def append_scenario(label, family, builder, requested_count):
            nonlocal synthetic_clock, packet_index
            scenario_index = len(scenarios)
            scenario_id = (
                f"{run_id}-{label}-{scenario_index:04d}-"
                f"{'benign' if label == 'benign' else family}"
                if not self.requires_family_coverage
                else f"{run_id}-scenario-{scenario_index:04d}"
            )
            category = "benign" if label == "benign" else "attacks"
            template = self.template_catalog.get(category, {}).get(family, {})
            scenario_packets, src, dst, protocol = builder(requested_count, template)
            attack_family = "benign" if label == "benign" else family
            application_family = family if label == "benign" else ""
            scenario_flow_id = _scenario_flow_id(run_id, scenario_id)
            home_metadata = self._home_provenance(src, dst, family, label)
            template_family_id = ""
            scenario_template_id = ""
            if self.track_template_provenance:
                template_family_id = stable_identifier(
                    "template-family",
                    {
                        "template_set": self.experiment_context["template_set_id"],
                        "family": family,
                        "spec": template,
                    },
                )
                scenario_template_id = stable_identifier(
                    "scenario-template",
                    {
                        "template_set": self.experiment_context["template_set_id"],
                        "category": category,
                        "family": family,
                        "spec": template,
                    },
                )
            scenario_packet_specs[scenario_id] = [
                {
                    "packet": packet,
                    "scenario_id": scenario_id,
                    "scenario_flow_id": scenario_flow_id,
                    "label": label,
                    "attack_family": attack_family,
                    "application_family": application_family,
                    "template_family_id": template_family_id,
                    "scenario_template_id": scenario_template_id,
                    **self._home_provenance(
                        packet[IP].src, packet[IP].dst, family, label
                    ),
                }
                for packet in scenario_packets
            ]
            scenario_order.append(scenario_id)
            packet_index += len(scenario_packets)
            scenarios[scenario_id] = {
                "event_id": scenario_id,
                "scenario_id": scenario_id,
                "scenario_flow_id": scenario_flow_id,
                "label": label,
                "attack_family": attack_family,
                "application_family": application_family,
                "template_family_id": template_family_id,
                "scenario_template_id": scenario_template_id,
                **{
                    key: self.experiment_context[key]
                    for key in (
                        "studio_dataset_id",
                        "split",
                        "topology_id",
                        "topology_group_id",
                        "traffic_profile_id",
                        "traffic_profile_group_id",
                        "template_set_id",
                        "template_set_group_id",
                        "cell_id",
                    )
                    if key in self.experiment_context
                },
                "src_host": src,
                "dst_host": dst,
                "protocol": protocol,
                **home_metadata,
                "start_timestamp": 0.0,
                "end_timestamp": 0.0,
                "simulated_packet_count": len(scenario_packets),
            }

        benign_activities = tuple(self.benign_activity_weights)
        benign_weights = tuple(self.benign_activity_weights.values())
        if self.requires_benign_application_coverage:
            required_applications = tuple(self.benign_activity_weights)
            required_packets = sum(
                2 if activity in {"dns", "dns_resolution"} else 6
                for activity in required_applications
            )
            if benign_packet_target < required_packets:
                raise ValueError(
                    "Benign packet budget cannot cover all configured applications"
                )
            for activity in required_applications:
                session_index = len(scenarios)
                count = 2 if activity in {"dns", "dns_resolution"} else 6
                append_scenario(
                    "benign",
                    activity,
                    lambda n, template=None, a=activity, i=session_index: self._benign_session(
                        traffic_rng, a, i, n, template
                    ),
                    count,
                )

        device_coverage_required_ids = []
        if self.home_wifi and self.experiment_context.get(
            "require_device_coverage", False
        ):
            device_coverage = home_device_coverage_activities(
                self.home_wifi,
                benign_activities,
                benign_weights,
            )
            for device, activity in device_coverage:
                count = 2 if activity in {"dns", "dns_resolution"} else 6
                if packet_index + count > benign_packet_target:
                    raise ValueError(
                        "Benign packet budget cannot cover the selected applications "
                        "and active household devices"
                    )
                session_index = len(scenarios)
                device_coverage_required_ids.append(device["device_id"])
                append_scenario(
                    "benign",
                    activity,
                    lambda n, template=None, a=activity, i=session_index, src=device[
                        "ip_address"
                    ]: self._benign_session(
                        traffic_rng,
                        a,
                        i,
                        n,
                        template,
                        src,
                    ),
                    count,
                )

        while packet_index < benign_packet_target:
            remaining = benign_packet_target - packet_index
            dns_activities = [
                activity
                for activity in benign_activities
                if activity in {"dns", "dns_resolution"}
            ]
            non_dns_activities = [
                activity
                for activity in benign_activities
                if activity not in {"dns", "dns_resolution"}
            ]
            if remaining == 1 and dns_activities:
                if not non_dns_activities:
                    raise ValueError(
                        "A one-packet remainder cannot form a complete DNS "
                        "request-response session"
                    )
                activity = non_dns_activities[0]
            elif remaining < 6 and dns_activities:
                activity = dns_activities[0]
            else:
                activity = traffic_rng.choices(
                    benign_activities, weights=benign_weights, k=1
                )[0]
            expected = 2 if activity in {"dns", "dns_resolution"} else 6
            count = min(remaining, expected)
            session_index = len(scenarios)
            append_scenario(
                "benign",
                activity,
                lambda n, template=None, a=activity, i=session_index: self._benign_session(
                    traffic_rng, a, i, n, template
                ),
                count,
            )

        if self.requires_attack_family_coverage:
            for family in self.attack_families:
                remaining = self.packet_limit - packet_index
                minimum_packets = int(
                    self.template_catalog["attacks"][family]["scenario_packets"]
                )
                if remaining < minimum_packets:
                    raise ValueError(
                        f"Packet budget cannot cover required attack family {family}"
                    )
                scenario_index = len(scenarios)
                append_scenario(
                    "malicious",
                    family,
                    lambda n, template=None, f=family, i=scenario_index: self._attack_scenario(
                        traffic_rng,
                        f,
                        i,
                        n,
                        template,
                    ),
                    minimum_packets,
                )

        if self.requires_family_coverage:
            attack_counts = {
                family: int(
                    self.template_catalog["attacks"][family]["scenario_packets"]
                )
                for family in self.attack_families
            }
            attack_budget = self.packet_limit - packet_index
            reachable_attack_totals = {0}
            for total in range(1, attack_budget + 1):
                if any(
                    total >= count and total - count in reachable_attack_totals
                    for count in attack_counts.values()
                ):
                    reachable_attack_totals.add(total)
            if attack_budget not in reachable_attack_totals:
                raise ValueError(
                    "Attack packet budget cannot be filled by complete scenario templates"
                )
            while packet_index < self.packet_limit:
                remaining = self.packet_limit - packet_index
                available_families = [
                    family
                    for family, count in attack_counts.items()
                    if count <= remaining
                    and (remaining - count) in reachable_attack_totals
                ]
                if not available_families:
                    raise ValueError(
                        "No complete synthetic scenario fits remaining packets"
                    )
                family = traffic_rng.choices(
                    available_families,
                    weights=[self.attack_weights[item] for item in available_families],
                    k=1,
                )[0]
                requested = attack_counts[family]
                scenario_index = len(scenarios)
                append_scenario(
                    "malicious",
                    family,
                    lambda n, template=None, f=family, i=scenario_index: self._attack_scenario(
                        traffic_rng,
                        f,
                        i,
                        n,
                        template,
                    ),
                    requested,
                )
        else:
            while packet_index < self.packet_limit:
                remaining = self.packet_limit - packet_index
                family = traffic_rng.choices(
                    self.attack_families,
                    weights=[self.attack_weights[item] for item in self.attack_families],
                    k=1,
                )[0]
                requested = min(remaining, traffic_rng.randint(3, 10))
                scenario_index = len(scenarios)
                append_scenario(
                    "malicious",
                    family,
                    lambda n, template=None, f=family, i=scenario_index: self._attack_scenario(
                        traffic_rng, f, i, n, template
                    ),
                    requested,
                )

        traffic_rng.shuffle(scenario_order)
        for scenario_id in scenario_order:
            event = scenarios[scenario_id]
            if self.home_wifi:
                gap = self.home_wifi.get(
                    "activity_gap_seconds", self.interarrival_seconds
                )
                synthetic_clock += traffic_rng.uniform(*gap)
            event["start_timestamp"] = synthetic_clock
            for spec_index, spec in enumerate(scenario_packet_specs[scenario_id]):
                packet = spec["packet"]
                packet.time = synthetic_clock
                packet_specs.append(spec)
                if self.scenario == "scenario_2" and event["attack_family"] == "connection_spike":
                    synthetic_clock += traffic_rng.gauss(60.0, 0.05)
                elif self.scenario == "scenario_1" and event["application_family"] == "video_conferencing":
                    synthetic_clock += traffic_rng.gauss(0.015, 0.003)
                elif self.scenario == "scenario_3" and event["attack_family"] == "port_scan":
                    synthetic_clock += traffic_rng.uniform(0.0005, 0.0015)
                else:
                    synthetic_clock += traffic_rng.uniform(*self.interarrival_seconds)
            event["end_timestamp"] = synthetic_clock

        tracker = FlowInstanceTracker(self.flow_timeout_seconds)
        packets = []
        packet_links = []
        scenario_flow_ids = {}
        for index, spec in enumerate(packet_specs):
            packet = spec["packet"]
            key = packet_flow_key(packet)
            if key is None:
                raise ValueError(f"Generated packet {index} has no identifiable IP flow")
            flow_id, _ = tracker.observe(key, float(packet.time), run_id)
            packets.append(packet)
            scenario_flow_ids.setdefault(spec["scenario_id"], set()).add(flow_id)
            packet_links.append(
                {
                    "packet_index": index,
                    "flow_id": flow_id,
                    "scenario_flow_id": spec["scenario_flow_id"],
                    "scenario_id": spec["scenario_id"],
                    "label": spec["label"],
                    "attack_family": spec["attack_family"],
                    "application_family": spec["application_family"],
                    "template_family_id": spec["template_family_id"],
                    "scenario_template_id": spec["scenario_template_id"],
                    **{
                        key: spec[key]
                        for key in (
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
                        )
                        if key in spec
                    },
                    **{
                        key: self.experiment_context[key]
                        for key in (
                            "studio_dataset_id",
                            "split",
                            "topology_id",
                            "topology_group_id",
                            "traffic_profile_id",
                            "traffic_profile_group_id",
                            "template_set_id",
                            "template_set_group_id",
                            "cell_id",
                        )
                        if key in self.experiment_context
                    },
                }
            )
        for scenario_id, event in scenarios.items():
            flow_ids = sorted(scenario_flow_ids[scenario_id])
            event["network_flow_ids"] = flow_ids
            event["network_flow_count"] = len(flow_ids)
            event["simulated_packet_count"] = sum(
                link["scenario_id"] == scenario_id for link in packet_links
            )
            event["start_timestamp"] = min(
                float(packet_specs[link["packet_index"]]["packet"].time)
                for link in packet_links
                if link["scenario_id"] == scenario_id
            )
            event["end_timestamp"] = max(
                float(packet_specs[link["packet_index"]]["packet"].time)
                for link in packet_links
                if link["scenario_id"] == scenario_id
            )

        raw_dir.mkdir(parents=True, exist_ok=True)
        truth_dir.mkdir(parents=True, exist_ok=True)
        wrpcap(str(pcap_path), packets)
        from scapy.all import PcapReader

        packet_objects = []
        with PcapReader(str(pcap_path)) as reader:
            packet_objects.extend(reader)
        if len(packet_objects) != len(packet_links):
            raise ValueError("PCAP serialization changed the packet count")
        for link, packet in zip(packet_links, packet_objects):
            packet.time = float(packet.time)
            link["timestamp"] = float(packet.time)
        packets_by_scenario: dict[str, list] = {}
        protocol_statistics = {
            "dhcp_packet_count": sum(DHCP in packet for packet in packet_objects),
            "dns_packet_count": sum(DNS in packet for packet in packet_objects),
            "dns_query_packet_count": sum(
                DNS in packet and int(packet[DNS].qr) == 0
                for packet in packet_objects
            ),
            "dns_response_packet_count": sum(
                DNS in packet and int(packet[DNS].qr) == 1
                for packet in packet_objects
            ),
            "dns_event_count": sum(
                event.get("application_family") == "dns_resolution"
                for event in scenarios.values()
            ),
        }
        dns_statistics_by_scenario: dict[str, Counter] = {}
        for link, packet in zip(packet_links, packet_objects):
            packets_by_scenario.setdefault(link["scenario_id"], []).append(packet)
            if DNS in packet:
                statistics = dns_statistics_by_scenario.setdefault(
                    link["scenario_id"],
                    Counter(
                        {
                            "packet_count": 0,
                            "query_packet_count": 0,
                            "response_packet_count": 0,
                        }
                    ),
                )
                statistics["packet_count"] += 1
                statistics[
                    "query_packet_count"
                    if int(packet[DNS].qr) == 0
                    else "response_packet_count"
                ] += 1
        for scenario_id, event in scenarios.items():
            scenario_packets = packets_by_scenario[scenario_id]
            event["start_timestamp"] = min(float(packet.time) for packet in scenario_packets)
            event["end_timestamp"] = max(float(packet.time) for packet in scenario_packets)
            event["exact_trace_signature"] = exact_trace_signature(
                scenario_packets, "scenario"
            )
            event["normalized_trace_signature"] = normalized_trace_signature(
                scenario_packets, "scenario"
            )
            if event.get("application_family") == "dns_resolution":
                event["dns_packet_statistics"] = dict(
                    dns_statistics_by_scenario.get(scenario_id, Counter())
                )
        if self.home_wifi:
            telemetry_path = self._write_home_telemetry(
                run_id,
                seed,
                packet_links,
                scenarios,
                protocol_statistics,
            )
        event_path.write_text(
            "".join(
                json.dumps(scenarios[scenario_id], sort_keys=True) + "\n"
                for scenario_id in scenario_order
            ),
            encoding="utf-8",
        )
        packet_truth_path.write_text(
            "".join(json.dumps(item, sort_keys=True) + "\n" for item in packet_links),
            encoding="utf-8",
        )
        metadata = {
            "simulation_run_id": run_id,
            "random_seed": seed,
            "config_version": SIMULATOR_VERSION,
            "simulator_version": SIMULATOR_VERSION,
            "simulation_contract_version": 2,
            "topology_version": "home-wifi-1.0" if self.home_wifi else "1.0",
            "seed_streams": ["scenario_and_timing", "traffic_properties"],
            "simulator_config_sha256": self.config_sha256,
            "simulation_mode": "home_wifi" if self.home_wifi else "standard",
            "assignment_manifest_sha256": self.experiment_context.get(
                "assignment_manifest_sha256", ""
            ),
            "packet_limit": self.packet_limit,
            "benign_activity_weights": self.benign_activity_weights,
            "traffic_profile_configuration": self.traffic_profile,
            "attack_families": list(self.attack_families),
            "attack_family_weights": self.attack_weights,
            "scenario": self.scenario,
            "benign_packet_ratio_target": self.benign_ratio,
            "benign_packet_count": benign_packet_target,
            "malicious_packet_count": self.packet_limit - benign_packet_target,
            "packet_count": len(packets),
            "benign_packet_ratio_actual": benign_packet_target / self.packet_limit,
            "event_count": len(scenarios),
            "unique_flow_count": len(set(link["flow_id"] for link in packet_links)),
            "flow_timeout_seconds": self.flow_timeout_seconds,
            "synthetic_clock_start_timestamp": float(packets[0].time),
            "synthetic_clock_end_timestamp": float(packets[-1].time),
            "pcap_path": str(pcap_path),
            "backend": "portable-scapy",
            "safety": "synthetic-private-address-only-no-transmission",
            "attack_pattern_scope": "synthetic patterns; not real-world attacks",
            **(
                {
                    "home_wifi": {
                        "household_profile_id": self.home_wifi[
                            "household_profile_id"
                        ],
                        "household_profile_name": self.home_wifi[
                            "household_profile_name"
                        ],
                        "router": self.home_wifi["router"],
                        "devices": self.home_wifi["devices"],
                        "external_services": self.home_wifi[
                            "external_services"
                        ],
                        "wifi": self.home_wifi["wifi"],
                        "telemetry_source": "synthetic_simulator",
                        "wifi_frames_present_in_pcap": False,
                        "protocol_statistics": protocol_statistics,
                        "device_coverage_required_ids": (
                            device_coverage_required_ids
                        ),
                    },
                    "telemetry_path": str(telemetry_path),
                }
                if self.home_wifi
                else {}
            ),
            "signature_versions": {
                "exact": "1",
                "normalized": "1",
            },
            **{
                key: self.experiment_context[key]
                for key in (
                    "studio_dataset_id",
                    "split",
                    "topology_id",
                    "topology_group_id",
                    "topology_config_sha256",
                    "traffic_profile_id",
                    "traffic_profile_group_id",
                    "traffic_profile_config_sha256",
                    "template_set_id",
                    "template_set_group_id",
                    "cell_id",
                    "replicate",
                )
                if key in self.experiment_context
            },
        }
        metadata_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
        return metadata
