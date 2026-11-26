import json

import pandas as pd
import pytest
from scapy.all import DNS, DNSQR, Ether, IP, PcapReader, UDP, wrpcap

from src.datasets.freshness import (
    validate_feature_artifacts,
    validate_representation_artifacts,
)
from src.features.packet_features import _dns_feature_values, build_packet_frame
from src.features.pipeline import extract_all_representations
from src.features.representation_io import validate_column_classification
from src.features.temporal_features import build_temporal_frame
from src.simulation.engine import PortableSimulationEngine


def test_session_run_extracts_aligned_representations(tmp_path):
    engine = PortableSimulationEngine(tmp_path, packet_limit=120)
    metadata = engine.simulate_run(0, 2026)
    run_id = metadata["simulation_run_id"]

    frames = extract_all_representations(run_id, tmp_path)

    packets = frames["packet"]
    flows = frames["flow"]
    assert len(packets) == 120
    assert int(flows["packet_count"].sum()) == 120
    assert flows["packet_count"].max() > 1
    assert ((flows["forward_packets"] > 0) & (flows["reverse_packets"] > 0)).any()
    assert set(packets["flow_id"]).issubset(set(flows["flow_id"]))
    assert int(frames["temporal"].query("scope == 'global'")["packet_count"].sum()) == 120
    assert int(frames["host"]["packets_sent"].sum()) == 120
    assert int(frames["host"]["packets_received"].sum()) == 120
    assert int(frames["graph_edges"]["packet_count"].sum()) == 120
    assert int(frames["graph_nodes"]["out_packets"].sum()) == 120
    assert int(frames["graph_nodes"]["in_packets"].sum()) == 120
    assert validate_representation_artifacts(tmp_path)["run_count"] == 1
    assert len(validate_feature_artifacts(tmp_path)) == len(flows)


def test_temporal_windows_are_half_open_and_omit_empty_windows():
    packets = pd.DataFrame(
        [
            {
                "simulation_run_id": "run-window",
                "timestamp": timestamp,
                "packet_size_bytes": 60,
                "protocol": "UDP",
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "src_port": 50000,
                "dst_port": 53,
                "label": "benign",
                "attack_family": "benign",
                "scenario_id": f"scenario-{index}",
            }
            for index, timestamp in enumerate((100.0, 100.9, 102.0))
        ]
    )
    windows = build_temporal_frame(packets, window_seconds=1.0)
    global_windows = windows[windows["scope"] == "global"].sort_values("window_index")
    assert global_windows["window_index"].tolist() == [0, 2]
    assert global_windows["packet_count"].tolist() == [2, 1]


def test_host_temporal_unique_peers_excludes_the_current_host():
    packets = pd.DataFrame(
        [
            {
                "simulation_run_id": "run-peers",
                "timestamp": timestamp,
                "packet_size_bytes": 60,
                "protocol": "TCP",
                "src_ip": src,
                "dst_ip": dst,
                "src_port": 40000 + index,
                "dst_port": 80,
                "label": "benign",
                "attack_family": "benign",
                "scenario_id": f"scenario-{index}",
            }
            for index, (timestamp, src, dst) in enumerate(
                (
                    (100.0, "10.0.0.1", "10.0.0.2"),
                    (100.1, "10.0.0.3", "10.0.0.1"),
                    (100.2, "10.0.0.2", "10.0.0.1"),
                )
            )
        ]
    )
    windows = build_temporal_frame(packets, window_seconds=1.0)
    host_window = windows.query("scope == 'host' and host_ip == '10.0.0.1'")
    assert len(host_window) == 1
    assert int(host_window.iloc[0]["unique_peers"]) == 2
    global_window = windows.query("scope == 'global'").iloc[0]
    assert int(global_window["unique_peers"]) == 3


def test_relative_time_does_not_perfectly_separate_labels_across_seeds(tmp_path):
    engine = PortableSimulationEngine(tmp_path, packet_limit=250)
    for run_index in range(16):
        metadata = engine.simulate_run(run_index, 2026112700 + run_index)
        packets = build_packet_frame(metadata["simulation_run_id"], tmp_path)
        benign = packets.loc[packets["label"] == "benign", "relative_time"]
        malicious = packets.loc[packets["label"] == "malicious", "relative_time"]
        assert benign.max() > malicious.min()
        assert malicious.max() > benign.min()


def test_dns_fields_require_a_parsed_question_and_dos_traffic_is_not_dns(tmp_path):
    engine = PortableSimulationEngine(
        tmp_path,
        packet_limit=40,
        benign_ratio=0.5,
        benign_activity_weights={"dns": 1.0},
        attack_families=("dos_burst",),
    )
    metadata = engine.simulate_run(0, 2026112700)
    run_id = metadata["simulation_run_id"]
    packets = build_packet_frame(run_id, tmp_path)
    events = [
        json.loads(line)
        for line in (tmp_path / "ground_truth" / f"{run_id}_events.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    dos_scenarios = {
        event["scenario_id"]
        for event in events
        if event["attack_family"] == "dos_burst"
    }
    dos_packets = packets[packets["scenario_id"].isin(dos_scenarios)]
    assert not dos_packets.empty
    assert not dos_packets["dst_port"].eq(53).any()
    assert dos_packets[["dns_id", "dns_qr", "dns_rcode"]].eq(-1).all().all()
    dns_packets = packets[packets["dns_id"] != -1]
    assert len(dns_packets) > 0
    assert dns_packets["dns_qname"].str.endswith(".test.").all()
    with PcapReader(str(tmp_path / "raw" / f"{run_id}.pcap")) as reader:
        assert sum(1 for packet in reader if packet.haslayer("DNS")) == len(dns_packets)


def test_questionless_dns_layer_does_not_emit_dns_features(tmp_path):
    pcap_path = tmp_path / "questionless-dns.pcap"
    wrpcap(
        str(pcap_path),
        [
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="10.0.0.1", dst="10.0.0.53")
            / UDP(sport=40000, dport=53)
            / DNS(id=1234, qd=[], qdcount=0),
        ],
    )
    with PcapReader(str(pcap_path)) as reader:
        packet = next(iter(reader))
    assert packet.haslayer(DNS)
    assert _dns_feature_values(packet) == (-1, -1, "", 0, -1)


def test_manifest_classification_rejects_unclassified_or_overlapping_columns():
    classification = {
        "feature_columns": ["packet_count"],
        "auxiliary_feature_columns": [],
        "label_columns": ["label"],
        "provenance_columns": ["flow_id"],
        "metadata_columns": [],
    }
    with pytest.raises(ValueError, match="unclassified"):
        validate_column_classification(
            ["packet_count", "label", "flow_id", "timestamp"],
            classification,
        )

    classification["metadata_columns"] = ["timestamp"]
    validate_column_classification(
        ["packet_count", "label", "flow_id", "timestamp"],
        classification,
    )

    classification["metadata_columns"].append("packet_count")
    with pytest.raises(ValueError, match="overlapping"):
        validate_column_classification(
            ["packet_count", "label", "flow_id", "timestamp"],
            classification,
        )


def test_representation_manifest_rejects_modified_output(tmp_path):
    metadata = PortableSimulationEngine(tmp_path, packet_limit=40).simulate_run(0, 10)
    extract_all_representations(metadata["simulation_run_id"], tmp_path)
    output = (
        tmp_path
        / "processed"
        / "packet_features"
        / f"{metadata['simulation_run_id']}_packets.csv"
    )
    output.write_text(output.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="output"):
        validate_representation_artifacts(tmp_path)


def test_simulator_refuses_to_replace_existing_run_artifacts(tmp_path):
    engine = PortableSimulationEngine(tmp_path, packet_limit=40)
    metadata = engine.simulate_run(0, 10)
    pcap = tmp_path / "raw" / f"{metadata['simulation_run_id']}.pcap"
    original = pcap.read_bytes()
    with pytest.raises(FileExistsError, match="Refusing to replace"):
        engine.simulate_run(0, 10)
    assert pcap.read_bytes() == original
