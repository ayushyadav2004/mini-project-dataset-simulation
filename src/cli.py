from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import joblib
import pandas as pd
from scapy.all import PcapReader

from src.capture.capture_validator import validate_pcap
from src.datasets.exporter import build_dataset
from src.datasets.validator import validate_dataset
from src.features.flow_features import extract_run_features
from src.models.evaluate import evaluate_models
from src.models.train import train_models
from src.adaptive.sufficiency import assess_sufficiency
from src.adaptive.gap_detector import detect_gaps
from src.adaptive.evidence_controller import select_representations
from src.adaptive.reassessment import reassess
from src.features.schemas import MODEL_COLUMNS
from src.simulation.engine import PortableSimulationEngine
from src.phase2 import run_phase2_development
from src.phase2_topology_profile import run_topology_profile_pilot
from src.studio import serve_studio


def cmd_check(args: argparse.Namespace) -> int:
    import platform
    import sklearn
    import scapy
    print(json.dumps({
        "python": platform.python_version(),
        "platform": platform.platform(),
        "scapy": scapy.__version__,
        "sklearn": sklearn.__version__,
        "backend": "portable-scapy",
        "status": "ready",
    }, indent=2))
    return 0


def cmd_simulate(args: argparse.Namespace) -> int:
    engine = PortableSimulationEngine(packet_limit=args.packet_limit)
    for run_index in range(args.runs):
        metadata = engine.simulate_run(run_index, args.seed + run_index)
        print(json.dumps(metadata))
    return 0


def cmd_inspect_pcap(args: argparse.Namespace) -> int:
    pcap_path = Path(args.input)
    if not pcap_path.exists():
        raise FileNotFoundError(pcap_path)
    count = 0
    times = []
    with PcapReader(str(pcap_path)) as reader:
        for packet in reader:
            count += 1
            times.append(float(packet.time))
    ordered = all(a <= b for a, b in zip(times, times[1:]))
    print(json.dumps({"pcap": str(pcap_path), "packet_count": count, "timestamp_ordered": ordered}))
    return 0


def cmd_extract_features(args: argparse.Namespace) -> int:
    frame = extract_run_features(args.run_id)
    print(json.dumps({"run_id": args.run_id, "flow_records": len(frame)}))
    return 0


def cmd_build_dataset(args: argparse.Namespace) -> int:
    report = build_dataset()
    print(json.dumps(report, indent=2))
    return 0


def cmd_validate_dataset(args: argparse.Namespace) -> int:
    print(json.dumps(validate_dataset(), indent=2))
    return 0


def cmd_train(args: argparse.Namespace) -> int:
    print(json.dumps(train_models(), indent=2))
    return 0


def cmd_evaluate(args: argparse.Namespace) -> int:
    print(json.dumps(evaluate_models(), indent=2))
    return 0


def cmd_live(args: argparse.Namespace) -> int:
    engine = PortableSimulationEngine(packet_limit=args.packet_limit)
    metadata = engine.simulate_run(0, args.seed)
    print(json.dumps({"mode": "bounded-simulated-clock-playback", "episode": metadata}))
    return 0


def cmd_detect(args: argparse.Namespace) -> int:
    input_path = Path(args.input)
    if not input_path.exists():
        raise FileNotFoundError(input_path)
    frame = pd.read_csv(input_path) if input_path.suffix.lower() == ".csv" else pd.read_json(input_path, lines=True)
    artifact = joblib.load(Path("artifacts") / "random_forest.joblib")
    missing = set(MODEL_COLUMNS) - set(frame.columns)
    if missing:
        raise ValueError(f"Missing model features: {sorted(missing)}")
    X = artifact["imputer"].transform(frame[MODEL_COLUMNS])
    probabilities = artifact["model"].predict_proba(X)[:, 1]
    events = []
    log_path = Path("logs") / "adaptive_decisions.jsonl"
    for index, probability in enumerate(probabilities):
        row = frame.iloc[index].to_dict()
        sufficiency = assess_sufficiency(float(probability))
        gaps = detect_gaps(row)
        representations = select_representations(gaps, sufficiency)
        reassessed = reassess(float(probability), representations, row, log_path)
        risk_score = reassessed["reassessed_probability"]
        events.append({
            "simulation_run_id": row.get("simulation_run_id"),
            "flow_id": row.get("flow_id"),
            "timestamp": row.get("timestamp"),
            "risk_score": risk_score,
            "risk_category": "high" if risk_score >= 0.8 else "medium" if risk_score >= 0.5 else "low",
            "sufficiency": sufficiency,
            "gaps": gaps,
            "representations_used": representations,
            "before": reassessed["initial_decision"],
            "after": reassessed["reassessed_decision"],
        })
    print(json.dumps(events, indent=2))
    return 0


def cmd_smoke(args: argparse.Namespace) -> int:
    data_root = Path(args.data_root)
    engine = PortableSimulationEngine(data_root=data_root, packet_limit=40)
    metadata = []
    for index in range(3):
        metadata.append(engine.simulate_run(index, 42 + index))
    for item in metadata:
        run_id = item["simulation_run_id"]
        extract_run_features(run_id, data_root)
        pcap_path = item["pcap_path"]
        metadata_path = data_root / "raw" / f"{run_id}_metadata.json"
        validate_pcap(pcap_path, metadata_path)
    print(json.dumps(build_dataset(data_root), indent=2))
    print(json.dumps(validate_dataset(data_root), indent=2))
    return 0


def cmd_phase2(args: argparse.Namespace) -> int:
    report = run_phase2_development(
        data_root=args.data_root,
        seed_start=args.seed_start,
        packet_limit=args.packet_limit,
    )
    print(json.dumps(report, indent=2))
    return 0


def cmd_topology_profile_pilot(args: argparse.Namespace) -> int:
    report = run_topology_profile_pilot(args.config_directory)
    print(json.dumps(report, indent=2))
    return 0


def cmd_studio(args: argparse.Namespace) -> int:
    serve_studio(
        host=args.host,
        port=args.port,
        data_root=args.data_root,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m src.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check")
    simulate = sub.add_parser("simulate")
    simulate.add_argument("--runs", type=int, default=2)
    simulate.add_argument("--seed", type=int, default=42)
    simulate.add_argument("--packet-limit", type=int, default=250)
    inspect = sub.add_parser("inspect-pcap")
    inspect.add_argument("--input", required=True)
    extract = sub.add_parser("extract-features")
    extract.add_argument("--run-id", required=True)
    sub.add_parser("build-dataset")
    sub.add_parser("validate-dataset")
    sub.add_parser("train")
    sub.add_parser("evaluate")
    live = sub.add_parser("live")
    live.add_argument("--seed", type=int, default=42)
    live.add_argument("--packet-limit", type=int, default=100)
    smoke = sub.add_parser("smoke")
    smoke.add_argument("--data-root", default="data/smoke_output")
    phase2 = sub.add_parser("phase2")
    phase2.add_argument("--data-root", default="data/phase2_development_v2")
    phase2.add_argument("--seed-start", type=int, default=2026112700)
    phase2.add_argument("--packet-limit", type=int, default=1200)
    pilot = sub.add_parser("phase2-topology-profile-pilot")
    pilot.add_argument("--config-directory", default="configs")
    studio = sub.add_parser("studio")
    studio.add_argument("--host", default="127.0.0.1")
    studio.add_argument("--port", type=int, default=8765)
    studio.add_argument("--data-root", default="data/simulation_studio")
    detect = sub.add_parser("detect")
    detect.add_argument("--input", required=True)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.command == "check":
        return cmd_check(args)
    if args.command == "simulate":
        return cmd_simulate(args)
    if args.command == "inspect-pcap":
        return cmd_inspect_pcap(args)
    if args.command == "extract-features":
        return cmd_extract_features(args)
    if args.command == "build-dataset":
        return cmd_build_dataset(args)
    if args.command == "validate-dataset":
        return cmd_validate_dataset(args)
    if args.command == "train":
        return cmd_train(args)
    if args.command == "evaluate":
        return cmd_evaluate(args)
    if args.command == "live":
        return cmd_live(args)
    if args.command == "smoke":
        return cmd_smoke(args)
    if args.command == "phase2":
        return cmd_phase2(args)
    if args.command == "phase2-topology-profile-pilot":
        return cmd_topology_profile_pilot(args)
    if args.command == "studio":
        return cmd_studio(args)
    if args.command == "detect":
        return cmd_detect(args)
    parser.error("Unknown command")
    return 2


if __name__ == "__main__":
    sys.exit(main())
