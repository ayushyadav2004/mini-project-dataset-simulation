import json
from pathlib import Path

from src.capture.capture_validator import validate_pcap
from src.simulation.engine import PortableSimulationEngine


def test_pcap_count_and_truth(tmp_path):
    engine = PortableSimulationEngine(tmp_path, packet_limit=40)
    metadata = engine.simulate_run(0, 7)
    run_id = metadata["simulation_run_id"]
    result = validate_pcap(metadata["pcap_path"], tmp_path / "raw" / f"{run_id}_metadata.json")
    assert result["packet_count"] == 40
    events = [json.loads(line) for line in (tmp_path / "ground_truth" / f"{run_id}_events.jsonl").read_text().splitlines()]
    assert any(item["label"] == "benign" for item in events)
    assert any(item["label"] == "malicious" for item in events)
