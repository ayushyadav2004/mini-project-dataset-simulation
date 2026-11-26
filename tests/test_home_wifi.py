from __future__ import annotations

import hashlib
import json
from pathlib import Path

from scapy.all import Ether, PcapReader

from src.datasets.freshness import (
    validate_feature_artifacts,
    validate_representation_artifacts,
)
from src.features.pipeline import extract_all_representations
from src.simulation.engine import PortableSimulationEngine
from src.simulation.home_wifi import (
    home_activity_labels,
    home_attack_templates,
    home_benign_templates,
    load_home_wifi_catalog,
    resolve_home_topology,
)
from src.studio import _validate_home_wifi_artifacts, _validate_studio_ground_truth


def _generate_home_run(data_root: Path, run_id: str = "home-run"):
    catalog = load_home_wifi_catalog(Path("configs"))
    profile = catalog["traffic_profiles"]["mixed_household"]
    topology = resolve_home_topology(catalog, "family_home")
    topology["home_wifi"]["activity_gap_seconds"] = profile[
        "activity_gap_seconds"
    ]
    benign_weights = dict(profile["benign_weights"])
    attack_templates = home_attack_templates(catalog)
    template_catalog = {
        "benign": home_benign_templates(),
        "attacks": attack_templates,
    }
    traffic_profile = {
        "benign_ratio": profile["benign_ratio"],
        "benign_weights": benign_weights,
        "attack_weights": {family: 1.0 for family in attack_templates},
        "interarrival_seconds": profile["interarrival_seconds"],
        "activity_gap_seconds": profile["activity_gap_seconds"],
    }
    context = {
        "run_id": run_id,
        "studio_dataset_id": "studio-test",
        "topology_id": "family_home",
        "traffic_profile_id": "mixed_household",
        "template_set_id": "home_synthetic_v1",
        "require_family_coverage": False,
        "require_benign_application_coverage": True,
        "require_attack_family_coverage": True,
        "require_device_coverage": True,
    }
    engine = PortableSimulationEngine(
        data_root=data_root,
        packet_limit=250,
        benign_ratio=profile["benign_ratio"],
        benign_activity_weights=benign_weights,
        attack_families=list(attack_templates),
        topology_config=topology,
        traffic_profile=traffic_profile,
        template_catalog=template_catalog,
        experiment_context=context,
    )
    metadata = engine.simulate_run(0, 481516)
    return catalog, metadata, benign_weights, attack_templates


def test_home_wifi_generates_all_activities_and_five_representations(tmp_path):
    catalog, metadata, benign_weights, attack_templates = _generate_home_run(
        tmp_path
    )
    run_id = metadata["simulation_run_id"]
    ground_truth = tmp_path / "ground_truth"
    packet_links = [
        json.loads(line)
        for line in (ground_truth / f"{run_id}_packets.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    events = [
        json.loads(line)
        for line in (ground_truth / f"{run_id}_events.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    assert len(packet_links) == metadata["packet_count"] == 250
    assert {
        event["application_family"]
        for event in events
        if event["label"] == "benign"
    } == set(benign_weights) == set(home_activity_labels())
    assert {
        event["attack_family"]
        for event in events
        if event["label"] == "malicious"
    } == set(attack_templates)

    config = {
        "benign_applications": sorted(benign_weights),
        "attack_families": sorted(attack_templates),
    }
    ground_truth_result = _validate_studio_ground_truth(
        ground_truth / f"{run_id}_packets.jsonl",
        ground_truth / f"{run_id}_events.jsonl",
        config,
    )
    assert ground_truth_result["packet_link_count"] == 250
    home_result = _validate_home_wifi_artifacts(tmp_path, run_id, metadata)
    assert home_result["packet_device_identity_alignment"] is True
    assert set(home_result["packet_traffic_activities"]) == set(benign_weights)
    assert home_result["wifi_frame_capture"] is False
    assert home_result["dhcp_packets_from_pcap"] == 0
    assert home_result["synthetic_dhcp_lease_records"] == len(
        metadata["home_wifi"]["devices"]
    )
    assert home_result["dns_packets_from_pcap"] == 2 * home_result[
        "dns_event_count"
    ]
    assert home_result["dns_query_packets_from_pcap"] == home_result[
        "dns_response_packets_from_pcap"
    ] == home_result["dns_event_count"]

    frames = extract_all_representations(run_id, tmp_path)
    assert set(frames) == {
        "packet",
        "flow",
        "temporal",
        "host",
        "graph_edges",
        "graph_nodes",
    }
    assert len(frames["packet"]) == 250
    assert int(frames["flow"]["packet_count"].sum()) == 250
    assert int(frames["temporal"].loc[
        frames["temporal"]["scope"] == "global", "packet_count"
    ].sum()) == 250
    assert int(frames["graph_edges"]["packet_count"].sum()) == 250
    assert int(frames["graph_nodes"]["out_packets"].sum()) == 250
    assert "src_device_type" in frames["packet"]
    assert "mean_wifi_rssi_dbm" in frames["flow"]
    assert "unique_household_devices" in frames["temporal"]
    assert "device_type" in frames["host"]
    assert "src_device_type" in frames["graph_edges"]
    assert "device_type" in frames["graph_nodes"]
    gateway = frames["graph_nodes"].loc[
        frames["graph_nodes"]["host_ip"]
        == metadata["home_wifi"]["router"]["ip_address"]
    ].iloc[0]
    assert gateway["device_id"] == "router-gateway"
    assert gateway["device_role"] == "gateway"
    assert gateway["device_mac"] == metadata["home_wifi"]["router"]["mac_address"]
    assert not bool(gateway["node_observed_in_pcap"])
    assert gateway["node_source"] == "topology_metadata"
    assert gateway["in_packets"] == gateway["out_packets"] == 0
    assert not frames["graph_edges"]["src_host"].eq(
        metadata["home_wifi"]["router"]["ip_address"]
    ).any()
    assert not frames["graph_edges"]["dst_host"].eq(
        metadata["home_wifi"]["router"]["ip_address"]
    ).any()

    benign_outbound = frames["packet"].loc[
        (frames["packet"]["label"] == "benign")
        & (frames["packet"]["network_direction"] == "lan_to_external")
    ]
    benign_templates = home_benign_templates()
    device_by_id = {
        device["device_id"]: device for device in metadata["home_wifi"]["devices"]
    }
    activity_signatures = {}
    for activity, group in benign_outbound.groupby("traffic_activity"):
        template = benign_templates[activity]
        assert set(group["protocol"]) == {template["transport"].upper()}
        assert set(group["dst_port"]) == {template["port"]}
        activity_signatures[activity] = (
            template["transport"],
            template["port"],
            int(
                group[
                    "tcp_payload_length"
                    if template["transport"] == "tcp"
                    else "udp_payload_length"
                ].max()
            ),
        )
        assert all(
            activity in device_by_id[device_id]["supported_activities"]
            for device_id in group["src_device_id"]
        )
    assert set(activity_signatures) == set(benign_weights)
    assert len(set(activity_signatures.values())) == len(benign_weights)
    assert {
        device["device_type"] for device in metadata["home_wifi"]["devices"]
    } <= set(benign_outbound["src_device_type"])

    packet_manifest_path = (
        tmp_path / "metadata" / "features" / f"{run_id}_packet_manifest.json"
    )
    packet_manifest = json.loads(packet_manifest_path.read_text(encoding="utf-8"))
    assert "src_device_id" in packet_manifest["provenance_columns"]
    assert "src_device_id" not in packet_manifest["feature_columns"]
    assert {"src_mac", "dst_mac"} <= set(packet_manifest["provenance_columns"])
    assert not {"src_mac", "dst_mac"} & set(packet_manifest["feature_columns"])
    with PcapReader(str(tmp_path / "raw" / f"{run_id}.pcap")) as reader:
        pcap_packets = list(reader)
    assert all(
        frame_row["src_mac"] == packet[Ether].src
        and frame_row["dst_mac"] == packet[Ether].dst
        for (_, frame_row), packet in zip(frames["packet"].iterrows(), pcap_packets)
    )
    telemetry_path = tmp_path / "telemetry" / f"{run_id}_home_network.jsonl"
    assert packet_manifest["source_home_telemetry_sha256"] == hashlib.sha256(
        telemetry_path.read_bytes()
    ).hexdigest()
    graph_node_manifest = json.loads(
        (
            tmp_path
            / "metadata"
            / "features"
            / f"{run_id}_graph_nodes_manifest.json"
        ).read_text(encoding="utf-8")
    )
    assert "attack_families_json" in graph_node_manifest["label_columns"]
    assert "attack_families_json" not in graph_node_manifest["provenance_columns"]
    assert "device_mac" in graph_node_manifest["provenance_columns"]
    assert {"node_observed_in_pcap", "node_source"} <= set(
        graph_node_manifest["metadata_columns"]
    )
    assert validate_representation_artifacts(tmp_path)["run_count"] == 1
    flow_frame = validate_feature_artifacts(tmp_path)
    assert int(flow_frame["packet_count"].sum()) == 250


def test_home_wifi_generation_is_reproducible_for_identical_seed(tmp_path):
    first_root = tmp_path / "first"
    second_root = tmp_path / "second"
    _generate_home_run(first_root, "reproducible-home-run")
    _generate_home_run(second_root, "reproducible-home-run")
    for relative_path in (
        Path("raw/reproducible-home-run.pcap"),
        Path("ground_truth/reproducible-home-run_packets.jsonl"),
        Path("ground_truth/reproducible-home-run_events.jsonl"),
        Path("telemetry/reproducible-home-run_home_network.jsonl"),
    ):
        assert (first_root / relative_path).read_bytes() == (
            second_root / relative_path
        ).read_bytes()


def test_home_wifi_validator_accepts_legacy_1_2_schemas(tmp_path):
    _, metadata, _, _ = _generate_home_run(tmp_path, "legacy-home-run")
    run_id = metadata["simulation_run_id"]
    extract_all_representations(run_id, tmp_path)
    manifest_dir = tmp_path / "metadata" / "features"
    for representation in ("packet", "graph_edges", "graph_nodes"):
        manifest_path = manifest_dir / f"{run_id}_{representation}_manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["schema_version"] = "1.2"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    assert validate_representation_artifacts(tmp_path)["run_count"] == 1
