from __future__ import annotations

import hashlib
import ipaddress
from pathlib import Path

from src.config.loader import load_yaml


HOME_ACTIVITY_SERVICE = {
    "web_browsing": "web",
    "youtube_streaming": "streaming",
    "ott_streaming": "streaming",
    "online_gaming": "gaming",
    "video_conferencing": "conferencing",
    "file_transfer": "file",
    "social_media": "social",
    "dns_resolution": "dns",
    "iot_background": "iot",
    "smart_camera": "camera_cloud",
    "smart_speaker": "speaker_cloud",
}

HOME_ATTACK_FAMILIES = (
    "port_scan",
    "connection_spike",
    "dos_burst",
    "failed_auth",
    "udp_anomaly",
    "abnormal_packet_size",
)

_DOCUMENTATION_NETWORKS = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)

_ATTACK_TARGET_SERVICE = {
    "port_scan": "web",
    "connection_spike": "web",
    "dos_burst": "web",
    "failed_auth": "file",
    "udp_anomaly": "iot",
    "abnormal_packet_size": "web",
}

_HOME_BENIGN_TEMPLATES = {
    "web_browsing": {"transport": "tcp", "port": 80, "payload_size": 24, "scenario_packets": 6},
    "youtube_streaming": {"transport": "tcp", "port": 443, "payload_size": 900, "scenario_packets": 6},
    "ott_streaming": {"transport": "tcp", "port": 443, "payload_size": 1100, "scenario_packets": 6},
    "online_gaming": {"transport": "udp", "port": 3074, "payload_size": 48, "scenario_packets": 6},
    "video_conferencing": {"transport": "udp", "port": 5004, "payload_size": 320, "scenario_packets": 6},
    "file_transfer": {"transport": "tcp", "port": 21, "payload_size": 256, "scenario_packets": 6},
    "social_media": {"transport": "tcp", "port": 443, "payload_size": 180, "scenario_packets": 6},
    "dns_resolution": {"transport": "udp", "port": 53, "payload_size": 0, "scenario_packets": 2},
    "iot_background": {"transport": "udp", "port": 1883, "payload_size": 64, "scenario_packets": 6},
    "smart_camera": {"transport": "udp", "port": 8554, "payload_size": 780, "scenario_packets": 6},
    "smart_speaker": {"transport": "udp", "port": 5683, "payload_size": 96, "scenario_packets": 6},
}

_ACTIVITY_LABELS = {
    "web_browsing": "HTTP GET /synthetic/home",
    "youtube_streaming": "synthetic video chunk",
    "ott_streaming": "synthetic OTT chunk",
    "online_gaming": "synthetic game state",
    "video_conferencing": "synthetic conference media",
    "file_transfer": "synthetic file chunk",
    "social_media": "synthetic social update",
    "iot_background": "synthetic IoT heartbeat",
    "smart_camera": "synthetic camera frame",
    "smart_speaker": "synthetic speaker status",
    "dns_resolution": "synthetic DNS query-response",
}


def load_home_wifi_catalog(config_root: str | Path = "configs") -> dict:
    catalog = load_yaml(Path(config_root) / "home_wifi.yaml")
    if not isinstance(catalog.get("household_profiles"), dict):
        raise ValueError("Home Wi-Fi catalog is missing household profiles")
    if set(catalog.get("traffic_profiles", {})) == set():
        raise ValueError("Home Wi-Fi catalog is missing traffic profiles")
    if set(catalog.get("device_types", {})) == set():
        raise ValueError("Home Wi-Fi catalog is missing device types")
    for device_type, definition in catalog["device_types"].items():
        if definition.get("primary_activity") not in definition.get("activities", []):
            raise ValueError(
                f"Home Wi-Fi device type {device_type} has an invalid primary activity"
            )
        if set(definition.get("activities", [])) - set(_ACTIVITY_LABELS):
            raise ValueError(
                f"Home Wi-Fi device type {device_type} has an unknown activity"
            )
    if set(catalog.get("synthetic_attack_templates", {})) != set(
        HOME_ATTACK_FAMILIES
    ):
        raise ValueError("Home Wi-Fi catalog must define all six synthetic patterns")
    if set(catalog.get("external_services", {})) != set(HOME_ACTIVITY_SERVICE.values()):
        raise ValueError("Home Wi-Fi external services do not cover all activities")
    addresses = [
        ipaddress.IPv4Address(item["ip_address"])
        for item in catalog["external_services"].values()
    ]
    if len(addresses) != len(set(addresses)):
        raise ValueError("Home Wi-Fi external service addresses must be unique")
    if any(
        not any(address in network for network in _DOCUMENTATION_NETWORKS)
        for address in addresses
    ):
        raise ValueError("Home Wi-Fi external services must use reserved test ranges")
    nat_address = ipaddress.IPv4Address(catalog["router"]["synthetic_nat_address"])
    if not any(nat_address in network for network in _DOCUMENTATION_NETWORKS):
        raise ValueError("Home Wi-Fi synthetic NAT address must use a reserved test range")
    return catalog


def _stable_mac(identity: str) -> str:
    digest = hashlib.sha256(identity.encode("utf-8")).digest()
    return "02:" + ":".join(f"{part:02x}" for part in digest[:5])


def resolve_home_topology(
    catalog: dict,
    household_profile_id: str,
    device_counts: dict[str, int] | None = None,
) -> dict:
    profiles = catalog["household_profiles"]
    if household_profile_id not in profiles:
        raise ValueError(f"Unknown household profile: {household_profile_id}")
    profile = profiles[household_profile_id]
    device_catalog = catalog["device_types"]
    counts = dict(profile["devices"])
    if device_counts is not None:
        if set(device_counts) - set(device_catalog):
            raise ValueError("Device counts contain an unsupported household device type")
        for device_type, count in device_counts.items():
            if isinstance(count, bool) or not isinstance(count, int) or not 0 <= count <= 8:
                raise ValueError(f"Device count for {device_type} must be an integer from 0 to 8")
            counts[device_type] = count
    if set(counts) - set(device_catalog):
        raise ValueError("Household profile contains an unknown device type")
    if any(isinstance(count, bool) or not isinstance(count, int) or not 0 <= count <= 8 for count in counts.values()):
        raise ValueError("Household device counts must be integers from 0 to 8")
    total_devices = sum(counts.values())
    if not 1 <= total_devices <= 16:
        raise ValueError("A home network must contain between 1 and 16 client devices")

    router = dict(catalog["router"])
    router["mac_address"] = router.get("mac_address") or _stable_mac(
        f"{household_profile_id}|router"
    )
    device_records = []
    clients = []
    client_services = {}
    device_activity_weights = {}
    next_host = int(router["dhcp_pool_start"])
    network = ipaddress.IPv4Network("192.168.50.0/24")
    for device_type in device_catalog:
        definition = device_catalog[device_type]
        for index in range(1, counts.get(device_type, 0) + 1):
            device_id = f"{device_type}-{index:02d}"
            address = str(network.network_address + next_host)
            next_host += 1
            mac = _stable_mac(f"{household_profile_id}|{device_id}")
            activities = list(definition["activities"])
            record = {
                "device_id": device_id,
                "device_type": device_type,
                "device_role": definition["device_role"],
                "primary_activity": definition["primary_activity"],
                "display_name": definition["display_name"],
                "ip_address": address,
                "mac_address": mac,
                "gateway_ip": router["ip_address"],
                "dhcp": {
                    "server_ip": router["ip_address"],
                    "lease_id": hashlib.sha256(
                        f"{household_profile_id}|{device_id}|{address}".encode()
                    ).hexdigest()[:16],
                    "lease_seconds": int(catalog["router"]["dhcp_lease_seconds"]),
                    "assigned_address": address,
                },
                "supported_activities": activities,
            }
            device_records.append(record)
            clients.append(address)
            client_services[address] = [
                HOME_ACTIVITY_SERVICE[activity]
                for activity in activities
            ]
            device_activity_weights[address] = {
                activity: 1.0 for activity in activities
            }

    service_catalog = {
        name: item["ip_address"]
        for name, item in catalog["external_services"].items()
    }
    service_catalog.update(
        {
            "web": catalog["external_services"]["web"]["ip_address"],
            "dns": catalog["external_services"]["dns"]["ip_address"],
            "file": catalog["external_services"]["file"]["ip_address"],
            "monitor": catalog["external_services"]["iot"]["ip_address"],
        }
    )
    ip_to_device = {item["ip_address"]: item for item in device_records}
    external_services = [
        {
            **item,
            "device_type": item["service_type"],
            "device_role": "external_service",
        }
        for item in catalog["external_services"].values()
    ]
    ip_to_device.update({item["ip_address"]: item for item in external_services})
    wifi = dict(catalog["wifi"])
    wifi["ssid"] = f"{wifi['ssid_prefix']}-{household_profile_id.upper()}"
    wifi["bssid"] = _stable_mac(f"{household_profile_id}|bssid")
    wifi["synthetic"] = True
    wifi["source"] = "synthetic_simulator"
    home_wifi = {
        "household_profile_id": household_profile_id,
        "household_profile_name": profile["display_name"],
        "router": router,
        "devices": device_records,
        "external_services": external_services,
        "ip_to_device": ip_to_device,
        "device_activity_weights": device_activity_weights,
        "wifi": wifi,
        "synthetic_telemetry": True,
    }
    return {
        "clients": clients,
        "services": service_catalog,
        "client_services": client_services,
        "home_wifi": home_wifi,
    }


def home_benign_templates() -> dict:
    return {name: dict(spec) for name, spec in _HOME_BENIGN_TEMPLATES.items()}


def home_attack_templates(catalog: dict) -> dict:
    return {
        family: dict(spec)
        for family, spec in catalog["synthetic_attack_templates"].items()
    }


def home_attack_targets() -> dict[str, str]:
    return dict(_ATTACK_TARGET_SERVICE)


def home_activity_labels() -> dict[str, str]:
    return dict(_ACTIVITY_LABELS)


def home_device_coverage_activities(
    home_wifi: dict,
    selected_activities: list[str],
    activity_weights: dict[str, float],
) -> list[tuple[dict, str]]:
    selected = set(selected_activities)
    coverage = []
    for device in home_wifi["devices"]:
        available = selected.intersection(device["supported_activities"])
        if not available:
            continue
        preferred = device.get("primary_activity")
        activity = (
            preferred
            if preferred in available
            else max(
                available,
                key=lambda name: (float(activity_weights.get(name, 0.0)), name),
            )
        )
        coverage.append((device, activity))
    return coverage
