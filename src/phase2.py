from __future__ import annotations

import json
import time
from pathlib import Path

from src.capture.integrity import validate_capture_contract
from src.config.loader import load_yaml
from src.datasets.exporter import build_phase2_dataset
from src.datasets.freshness import (
    validate_feature_artifacts,
    validate_representation_artifacts,
)
from src.datasets.validator import validate_dataset
from src.features.pipeline import extract_all_representations
from src.simulation.engine import MAX_PACKETS_PER_RUN, PortableSimulationEngine


def run_phase2_development(
    data_root: str | Path = "data/phase2_development_v2",
    seed_start: int = 2026112600,
    packet_limit: int = 1200,
) -> dict:
    data_root = Path(data_root)
    if data_root.exists() and any(data_root.iterdir()):
        raise FileExistsError(
            f"Refusing to overwrite non-empty Phase 2 output root: {data_root}"
        )
    simulation_config = load_yaml(Path("configs") / "simulation.yaml")
    traffic_config = load_yaml(Path("configs") / "traffic_profiles.yaml")
    hard_maximum = min(
        MAX_PACKETS_PER_RUN,
        int(simulation_config.get("maximum_packet_limit_per_run", MAX_PACKETS_PER_RUN)),
    )
    if not 1 <= packet_limit <= hard_maximum:
        raise ValueError(f"packet_limit must be between 1 and {hard_maximum}")
    session_weights = traffic_config["benign"]["session_weights"]
    attack_families = tuple(traffic_config["attack_families"])
    engine = PortableSimulationEngine(
        data_root=data_root,
        packet_limit=packet_limit,
        flow_timeout_seconds=float(simulation_config["flow_timeout_seconds"]),
        benign_ratio=float(simulation_config["benign_activity_ratio"]),
        benign_activity_weights={
            name: float(weight) for name, weight in session_weights.items()
        },
        attack_families=attack_families,
    )

    runs = []
    elapsed_seconds = 0.0
    pcap_sizes = 0
    for run_index in range(16):
        seed = seed_start + run_index
        started = time.perf_counter()
        metadata = engine.simulate_run(run_index, seed)
        run_id = metadata["simulation_run_id"]
        validate_capture_contract(
            data_root / "raw" / f"{run_id}.pcap",
            data_root / "ground_truth" / f"{run_id}_packets.jsonl",
            data_root / "ground_truth" / f"{run_id}_events.jsonl",
            data_root / "raw" / f"{run_id}_metadata.json",
        )
        representations = extract_all_representations(
            run_id,
            data_root,
            float(simulation_config.get("temporal_window_seconds", 1.0)),
        )
        elapsed = time.perf_counter() - started
        elapsed_seconds += elapsed
        pcap_size = (data_root / "raw" / f"{run_id}.pcap").stat().st_size
        pcap_sizes += pcap_size
        runs.append(
            {
                "run_id": run_id,
                "seed": seed,
                "packet_count": metadata["packet_count"],
                "event_count": metadata["event_count"],
                "flow_count": len(representations["flow"]),
                "benign_packets": metadata["benign_packet_count"],
                "malicious_packets": metadata["malicious_packet_count"],
                "pcap_size_bytes": pcap_size,
                "elapsed_seconds": elapsed,
            }
        )

    representation_validation = validate_representation_artifacts(data_root)
    flow_frame = validate_feature_artifacts(data_root)
    if len(flow_frame["simulation_run_id"].unique()) != 16:
        raise ValueError("Phase 2 output must contain exactly 16 independent runs")
    split_report = build_phase2_dataset(data_root, (10, 3, 3))
    dataset_validation = validate_dataset(data_root)
    run_counts = {
        split: len(ids) for split, ids in dataset_validation["run_ids"].items()
    }
    if run_counts != {"train": 10, "validation": 3, "test": 3}:
        raise ValueError(f"Unexpected run-level split counts: {run_counts}")
    if dataset_validation["run_overlap"]:
        raise ValueError("Simulation run IDs overlap across splits")

    benchmark = {
        "status": "initial-development-data-not-final-research-evidence",
        "packet_limit_per_run": packet_limit,
        "run_count": len(runs),
        "total_packets": sum(item["packet_count"] for item in runs),
        "total_pcap_size_bytes": pcap_sizes,
        "average_pcap_size_bytes": pcap_sizes / len(runs),
        "total_elapsed_seconds": elapsed_seconds,
        "average_elapsed_seconds_per_run": elapsed_seconds / len(runs),
        "runs": runs,
        "representation_validation": representation_validation,
        "dataset_validation": dataset_validation,
        "dataset_report": split_report,
    }
    (data_root / "metadata").mkdir(parents=True, exist_ok=True)
    (data_root / "metadata" / "phase2_benchmark.json").write_text(
        json.dumps(benchmark, indent=2),
        encoding="utf-8",
    )
    return benchmark
