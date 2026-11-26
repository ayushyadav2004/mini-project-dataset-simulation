import json
from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap

from src.features.flow_features import extract_run_features


def _write_run(tmp_path, packets, links, events):
    run_id = "run-test-0000"
    (tmp_path / "raw").mkdir(parents=True)
    (tmp_path / "ground_truth").mkdir(parents=True)
    wrpcap(str(tmp_path / "raw" / f"{run_id}.pcap"), packets)
    (tmp_path / "ground_truth" / f"{run_id}_packets.jsonl").write_text(
        "".join(json.dumps(item) + "\n" for item in links),
        encoding="utf-8",
    )
    (tmp_path / "ground_truth" / f"{run_id}_events.jsonl").write_text(
        "".join(json.dumps(item) + "\n" for item in events),
        encoding="utf-8",
    )
    (tmp_path / "raw" / f"{run_id}_metadata.json").write_text(
        json.dumps({
            "simulation_run_id": run_id,
            "packet_count": len(packets),
            "event_count": len(events),
            "flow_timeout_seconds": 30.0,
        }),
        encoding="utf-8",
    )
    return run_id


def test_timeout_boundary_and_mixed_label_flow(tmp_path):
    packets = []
    links = []
    events = []
    packets.append(
        Ether()/IP(src="10.10.0.101", dst="10.10.0.10")/TCP(sport=40000, dport=80)
    )
    packets[-1].time = 100.0
    packets.append(
        Ether()/IP(src="10.10.0.10", dst="10.10.0.101")/TCP(sport=80, dport=40000)/Raw(b"x")
    )
    packets[-1].time = 130.0
    packets.append(
        Ether()/IP(src="10.10.0.101", dst="10.10.0.10")/TCP(sport=40000, dport=80)
    )
    packets[-1].time = 160.0001
    for index, label in enumerate(("benign", "malicious", "malicious")):
        scenario_id = f"scenario-{index}"
        family = "benign" if label == "benign" else "port_scan"
        links.append({
            "packet_index": index,
            "flow_id": f"flow-{index}",
            "scenario_id": scenario_id,
            "label": label,
            "attack_family": family,
        })
        events.append({
            "event_id": scenario_id,
            "scenario_id": scenario_id,
            "flow_id": f"flow-{index}",
            "label": label,
            "attack_family": family,
            "protocol": "TCP",
        })

    run_id = _write_run(tmp_path, packets, links, events)
    frame = extract_run_features(run_id, tmp_path)
    assert len(frame) == 2
    mixed = frame[frame["mixed_label_flow"] == 1]
    assert len(mixed) == 1
    assert mixed.iloc[0]["label"] == "malicious"
    assert "port_scan" in mixed.iloc[0]["attack_families_json"]
