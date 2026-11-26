import json

from src.capture.integrity import validate_capture_contract
from src.simulation.engine import PortableSimulationEngine


def test_full_run_contract_and_malicious_alignment(tmp_path):
    engine = PortableSimulationEngine(tmp_path, packet_limit=250)
    metadata = engine.simulate_run(0, 42)
    run_id = metadata["simulation_run_id"]
    result = validate_capture_contract(
        tmp_path / "raw" / f"{run_id}.pcap",
        tmp_path / "ground_truth" / f"{run_id}_packets.jsonl",
        tmp_path / "ground_truth" / f"{run_id}_events.jsonl",
        tmp_path / "raw" / f"{run_id}_metadata.json",
    )
    assert result["packet_count"] == 250
    assert result["packet_link_count"] == 250
    assert 0 < result["event_count"] < 250

    events = [
        json.loads(line)
        for line in (tmp_path / "ground_truth" / f"{run_id}_events.jsonl").read_text().splitlines()
        if line
    ]
    malicious = [event for event in events if event["label"] == "malicious"]
    assert sum(event["simulated_packet_count"] for event in malicious) == 75
    assert all(event["attack_family"] != "benign" for event in malicious)
    assert all(event["attack_family"] in {
        "port_scan",
        "dos_burst",
        "failed_auth",
        "connection_spike",
        "udp_anomaly",
        "abnormal_packet_size",
    } for event in malicious)
    links = [
        json.loads(line)
        for line in (tmp_path / "ground_truth" / f"{run_id}_packets.jsonl").read_text().splitlines()
    ]
    assert len(links) == 250
    assert sum(item["label"] == "malicious" for item in links) == 75
    assert sum(item["label"] == "benign" for item in links) == 175


def test_mismatched_packet_index_is_rejected(tmp_path):
    engine = PortableSimulationEngine(tmp_path, packet_limit=20)
    metadata = engine.simulate_run(0, 10)
    run_id = metadata["simulation_run_id"]
    link_path = tmp_path / "ground_truth" / f"{run_id}_packets.jsonl"
    lines = link_path.read_text().splitlines()
    first = json.loads(lines[0])
    first["packet_index"] = 99
    lines[0] = json.dumps(first)
    link_path.write_text("\n".join(lines) + "\n")
    try:
        validate_capture_contract(
            tmp_path / "raw" / f"{run_id}.pcap",
            link_path,
            tmp_path / "ground_truth" / f"{run_id}_events.jsonl",
            tmp_path / "raw" / f"{run_id}_metadata.json",
        )
    except ValueError:
        return
    raise AssertionError("Mismatched packet indexes must be rejected")
