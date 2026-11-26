import json

from scapy.all import DNS, Ether, IP, PcapReader, Raw, TCP

from src.simulation.experiment import (
    build_pilot_assignments,
    load_experiment_catalogs,
    resolve_topology,
    template_provenance,
    validate_assignment_separation,
)
from src.simulation.signatures import (
    exact_trace_signature,
    normalized_trace_signature,
)
from src.features.pipeline import extract_all_representations
from src.simulation.engine import PortableSimulationEngine


def test_pilot_matrix_has_disjoint_crossed_groups_and_template_families():
    groups, templates, config = load_experiment_catalogs()
    assignments = build_pilot_assignments(groups, templates, config)
    validate_assignment_separation(assignments)

    assert len(assignments) == 12
    assert len({item["cell_id"] for item in assignments}) == 12
    assert {
        split: len({item["topology_group_id"] for item in assignments if item["split"] == split})
        for split in ("train", "validation", "test")
    } == {"train": 2, "validation": 2, "test": 2}
    assert {
        split: len({item["traffic_profile_group_id"] for item in assignments if item["split"] == split})
        for split in ("train", "validation", "test")
    } == {"train": 2, "validation": 2, "test": 2}
    assert len(
        {
            item["template_family_ids"]["port_scan"]
            for item in assignments
        }
    ) == 3
    assert all(
        set(item["template_family_ids"])
        == {
            "dns",
            "http",
            "tcp",
            "ftp",
            "monitor",
            "port_scan",
            "dos_burst",
            "failed_auth",
            "connection_spike",
            "udp_anomaly",
            "abnormal_packet_size",
        }
        for item in assignments
    )


def test_topology_catalogs_resolve_distinct_private_graphs():
    groups, _, _ = load_experiment_catalogs()
    topology_by_id = {item["id"]: item for item in groups["topologies"]}
    first = resolve_topology(topology_by_id["T01"])
    second = resolve_topology(topology_by_id["T02"])

    assert first != second
    assert len(first["clients"]) == 2
    assert len(second["clients"]) == 3
    assert all(address.startswith("10.") for address in first["clients"])
    assert first["client_services"] != second["client_services"]


def test_trace_signatures_are_deterministic_and_normalized_timing_sensitive():
    packets = [
        Ether()
        / IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=40000, dport=80, flags="PA")
        / Raw(load=b"synthetic request"),
        Ether()
        / IP(src="10.0.0.2", dst="10.0.0.1")
        / TCP(sport=80, dport=40000, flags="PA")
        / Raw(load=b"synthetic response"),
    ]
    packets[0].time = 100.0
    packets[1].time = 100.01
    repeated = [packet.copy() for packet in packets]
    repeated[0].time = 200.0
    repeated[1].time = 200.01
    assert exact_trace_signature(packets, "scenario") == exact_trace_signature(
        repeated, "scenario"
    )
    assert normalized_trace_signature(
        packets, "scenario"
    ) == normalized_trace_signature(repeated, "scenario")

    changed_timing = [packet.copy() for packet in packets]
    changed_timing[1].time = 100.02
    assert normalized_trace_signature(
        packets, "scenario"
    ) != normalized_trace_signature(changed_timing, "scenario")


def test_grouped_run_has_all_labels_and_trace_provenance(tmp_path):
    groups, templates, config = load_experiment_catalogs()
    assignment = build_pilot_assignments(groups, templates, config)[0]
    profile = assignment["traffic_profile"]
    context = {
        key: assignment[key]
        for key in (
            "run_id",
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
    }
    engine = PortableSimulationEngine(
        data_root=tmp_path,
        packet_limit=1200,
        topology_config=assignment["topology_config"],
        traffic_profile=profile,
        template_catalog=templates["template_sets"][assignment["template_set_id"]],
        experiment_context=context,
    )
    metadata = engine.simulate_run(assignment["run_order"], assignment["seed"])
    frames = extract_all_representations(metadata["simulation_run_id"], tmp_path)

    packet_labels = {
        "benign" if label == "benign" else family
        for label, family in zip(frames["packet"]["label"], frames["packet"]["attack_family"])
    }
    flow_labels = {"benign"} if (frames["flow"]["label"] == "benign").any() else set()
    for families in frames["flow"].loc[
        frames["flow"]["label"] == "malicious", "attack_families_json"
    ]:
        flow_labels.update(json.loads(families))
    assert packet_labels == flow_labels == {
        "benign",
        "port_scan",
        "dos_burst",
        "failed_auth",
        "connection_spike",
        "udp_anomaly",
        "abnormal_packet_size",
    }
    events = [
        json.loads(line)
        for line in (
            tmp_path
            / "ground_truth"
            / f"{metadata['simulation_run_id']}_events.jsonl"
        )
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    template_set_id = assignment["template_set_id"]
    template_set = templates["template_sets"][template_set_id]
    provenance = template_provenance(template_set_id, templates)
    benign_events = [event for event in events if event["label"] == "benign"]
    assert {
        event["application_family"] for event in benign_events
    } == set(template_set["benign"])
    for event in benign_events:
        activity = event["application_family"]
        assert event["attack_family"] == "benign"
        assert event["template_family_id"] == provenance["template_family_ids"][activity]
        assert event["scenario_template_id"] == provenance["scenario_template_ids"][
            f"benign:{activity}"
        ]

    attack_events = [event for event in events if event["label"] == "malicious"]
    assert {event["attack_family"] for event in attack_events} == {
        "port_scan",
        "dos_burst",
        "failed_auth",
        "connection_spike",
        "udp_anomaly",
        "abnormal_packet_size",
    }
    for event in attack_events:
        family = event["attack_family"]
        assert event["application_family"] == ""
        assert event["template_family_id"] == provenance["template_family_ids"][family]
        assert event["scenario_template_id"] == provenance["scenario_template_ids"][
            f"attacks:{family}"
        ]

    packet_links = [
        json.loads(line)
        for line in (
            tmp_path
            / "ground_truth"
            / f"{metadata['simulation_run_id']}_packets.jsonl"
        )
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    with PcapReader(
        str(tmp_path / "raw" / f"{metadata['simulation_run_id']}.pcap")
    ) as reader:
        pcap_packets = list(reader)
    assert len(pcap_packets) == len(packet_links) == metadata["packet_count"]
    events_by_id = {event["scenario_id"]: event for event in events}
    packets_by_activity = {activity: [] for activity in template_set["benign"]}
    packet_counts = {scenario_id: 0 for scenario_id in events_by_id}
    for packet_index, (packet, link) in enumerate(zip(pcap_packets, packet_links)):
        assert link["packet_index"] == packet_index
        event = events_by_id[link["scenario_id"]]
        packet_counts[link["scenario_id"]] += 1
        assert link["label"] == event["label"]
        assert link["attack_family"] == event["attack_family"]
        assert link["application_family"] == event["application_family"]
        assert link["template_family_id"] == event["template_family_id"]
        assert link["scenario_template_id"] == event["scenario_template_id"]
        if link["application_family"]:
            packets_by_activity[link["application_family"]].append(packet)
    assert all(
        packet_counts[event["scenario_id"]] == event["simulated_packet_count"]
        for event in events
    )
    assert all(packets_by_activity.values())

    benign_catalog = template_set["benign"]
    dns_packets = packets_by_activity["dns"]
    dns_queries = [packet[DNS] for packet in dns_packets if packet.haslayer(DNS)]
    assert dns_queries
    assert any(
        dns.qd is not None
        and dns.qd.qtype == benign_catalog["dns"]["qtype"]
        and dns.qd.qname.decode().endswith(benign_catalog["dns"]["domain"])
        for dns in dns_queries
    )
    expected_requests = {
        "http": f'{benign_catalog["http"]["method"]} {benign_catalog["http"]["path"]} HTTP/1.1\r\n'.encode(),
        "ftp": f'{benign_catalog["ftp"]["command"]}\r\n'.encode(),
        "tcp": f'{benign_catalog["tcp"]["request"]}\r\n'.encode(),
        "monitor": f'{benign_catalog["monitor"]["request"]}\r\n'.encode(),
    }
    expected_responses = {
        "http": f'HTTP/1.1 {benign_catalog["http"]["response"]}\r\n'.encode(),
        "ftp": f'{benign_catalog["ftp"]["response"]}\r\n'.encode(),
        "tcp": f'{benign_catalog["tcp"]["response"]}\r\n'.encode(),
        "monitor": f'{benign_catalog["monitor"]["response"]}\r\n'.encode(),
    }
    destination_ports = {"http": 80, "ftp": 21, "tcp": 9100, "monitor": 9100}
    for activity, prefix in expected_requests.items():
        requests = [
            bytes(packet[Raw].load)
            for packet in packets_by_activity[activity]
            if packet.haslayer(TCP)
            and packet[TCP].dport == destination_ports[activity]
            and packet.haslayer(Raw)
        ]
        responses = [
            bytes(packet[Raw].load)
            for packet in packets_by_activity[activity]
            if packet.haslayer(TCP)
            and packet[TCP].sport == destination_ports[activity]
            and packet.haslayer(Raw)
        ]
        assert any(payload.startswith(prefix) for payload in requests), activity
        assert any(
            payload.startswith(expected_responses[activity])
            for payload in responses
        ), activity

    assert all(event["exact_trace_signature"] for event in events)
    assert all(event["normalized_trace_signature"] for event in events)
    assert all(event["template_family_id"] for event in events)
    assert frames["packet"]["template_family_id"].ne("").all()
    assert set(frames) == {
        "packet",
        "flow",
        "temporal",
        "host",
        "graph_nodes",
        "graph_edges",
    }

    repeat_root = tmp_path / "repeat"
    repeated = PortableSimulationEngine(
        data_root=repeat_root,
        packet_limit=1200,
        topology_config=assignment["topology_config"],
        traffic_profile=profile,
        template_catalog=templates["template_sets"][assignment["template_set_id"]],
        experiment_context=context,
    )
    repeated_metadata = repeated.simulate_run(
        assignment["run_order"], assignment["seed"]
    )
    assert (
        (tmp_path / "raw" / f"{metadata['simulation_run_id']}.pcap").read_bytes()
        == (
            repeat_root
            / "raw"
            / f"{repeated_metadata['simulation_run_id']}.pcap"
        ).read_bytes()
    )
    assert (
        (
            tmp_path
            / "ground_truth"
            / f"{metadata['simulation_run_id']}_events.jsonl"
        ).read_bytes()
        == (
            repeat_root
            / "ground_truth"
            / f"{repeated_metadata['simulation_run_id']}_events.jsonl"
        ).read_bytes()
    )
    assert (
        (
            tmp_path
            / "ground_truth"
            / f"{metadata['simulation_run_id']}_packets.jsonl"
        ).read_bytes()
        == (
            repeat_root
            / "ground_truth"
            / f"{repeated_metadata['simulation_run_id']}_packets.jsonl"
        ).read_bytes()
    )
