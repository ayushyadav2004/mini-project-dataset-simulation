from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

import pandas as pd

from src.capture.integrity import validate_capture_contract
from src.config.loader import load_yaml
from src.datasets.freshness import (
    validate_feature_artifacts,
    validate_representation_artifacts,
)
from src.features.grouped_export import write_split_representations
from src.features.pipeline import extract_all_representations
from src.features.representation_io import validate_column_classification
from src.simulation.engine import MAX_PACKETS_PER_RUN, PortableSimulationEngine
from src.simulation.experiment import (
    build_pilot_assignments,
    load_experiment_catalogs,
    validate_assignment_separation,
)


SUPPORTED_LABELS = {
    "benign",
    "port_scan",
    "dos_burst",
    "failed_auth",
    "connection_spike",
    "udp_anomaly",
    "abnormal_packet_size",
}
HISTORICAL_ROOTS = (
    Path("data/phase2_development_final"),
    Path("data/phase2_development_v2"),
)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _tree_fingerprint(root: Path) -> dict:
    if not root.exists():
        return {"exists": False, "files": 0, "bytes": 0, "sha256": ""}
    digest = hashlib.sha256()
    file_count = 0
    byte_count = 0
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        relative = str(path.relative_to(root)).replace("\\", "/")
        content_hash = _sha256(path)
        size = path.stat().st_size
        digest.update(relative.encode("utf-8") + b"\0")
        digest.update(content_hash.encode("ascii") + b"\0")
        file_count += 1
        byte_count += size
    return {
        "exists": True,
        "files": file_count,
        "bytes": byte_count,
        "sha256": digest.hexdigest(),
    }


def _read_jsonl(path: Path) -> list[dict]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _validate_split_signatures(
    assignments: list[dict], data_root: Path
) -> dict:
    signatures: dict[str, dict[str, set[str]]] = {
        "exact_trace_signature": {},
        "normalized_trace_signature": {},
    }
    counts = {key: {} for key in signatures}
    for assignment in assignments:
        events = _read_jsonl(
            data_root
            / "ground_truth"
            / f"{assignment['run_id']}_events.jsonl"
        )
        for event in events:
            for key in signatures:
                signature = event.get(key)
                if not signature:
                    raise ValueError(f"Scenario is missing {key}")
                signatures[key].setdefault(assignment["split"], set()).add(signature)
                counts[key][assignment["split"]] = (
                    counts[key].get(assignment["split"], 0) + 1
                )
    overlap_report = {}
    splits = ("train", "validation", "test")
    for signature_type, by_split in signatures.items():
        overlap_report[signature_type] = {}
        for index, left in enumerate(splits):
            for right in splits[index + 1 :]:
                overlap = by_split.get(left, set()) & by_split.get(right, set())
                if overlap:
                    raise ValueError(
                        f"{signature_type} overlap between {left} and {right}: "
                        f"{len(overlap)}"
                    )
                overlap_report[signature_type][f"{left}_{right}"] = 0
    return {
        "scope": "scenario trace",
        "distinct_signature_counts": {
            key: {split: len(values) for split, values in by_split.items()}
            for key, by_split in signatures.items()
        },
        "signature_record_counts": counts,
        "cross_split_overlaps": overlap_report,
    }


def _validate_classes(
    assignments: list[dict], data_root: Path
) -> dict:
    report = {}
    for assignment in assignments:
        run_id = assignment["run_id"]
        packet_links = _read_jsonl(
            data_root / "ground_truth" / f"{run_id}_packets.jsonl"
        )
        packet_labels = {
            "benign"
            if item["label"] == "benign"
            else item["attack_family"]
            for item in packet_links
        }
        flow_csv = (
            data_root
            / "processed"
            / "flow_features"
            / f"{run_id}_flow.csv"
        )
        flows = pd.read_csv(flow_csv)
        flow_labels = {"benign"} if (flows["label"] == "benign").any() else set()
        for value in flows.loc[flows["label"] == "malicious", "attack_families_json"]:
            flow_labels.update(json.loads(value))
        if packet_labels != SUPPORTED_LABELS:
            raise ValueError(
                f"Packet class coverage failed for {assignment['cell_id']}: "
                f"{sorted(packet_labels)}"
            )
        if flow_labels != SUPPORTED_LABELS:
            raise ValueError(
                f"Flow class coverage failed for {assignment['cell_id']}: "
                f"{sorted(flow_labels)}"
            )
        report[assignment["cell_id"]] = {
            "packet_labels": sorted(packet_labels),
            "flow_labels": sorted(flow_labels),
            "packet_count": len(packet_links),
            "flow_count": len(flows),
        }
    return report


def _validate_grouped_outputs(
    data_root: Path, assignments: list[dict], expected_assignment_hash: str
) -> dict:
    assignment_path = data_root / "metadata" / "split_assignment_manifest.json"
    assignment_manifest = json.loads(assignment_path.read_text(encoding="utf-8"))
    stored_hash = assignment_manifest.pop("assignment_manifest_sha256", None)
    recomputed_hash = hashlib.sha256(
        json.dumps(
            assignment_manifest, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()
    if stored_hash != expected_assignment_hash or recomputed_hash != expected_assignment_hash:
        raise ValueError("Frozen assignment manifest is stale or modified")
    report = {}
    for split in ("train", "validation", "test"):
        split_directory = data_root / "processed" / "splits" / split
        report[split] = {}
        for representation in (
            "packet",
            "flow",
            "temporal",
            "host",
            "graph_edges",
            "graph_nodes",
        ):
            output_path = split_directory / f"{representation}.csv"
            manifest_path = split_directory / f"{representation}.manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if manifest["assignment_manifest_sha256"] != expected_assignment_hash:
                raise ValueError(f"Stale assignment link in {manifest_path}")
            if manifest["output_csv_sha256"] != _sha256(output_path):
                raise ValueError(f"Stale split representation {output_path}")
            for source in manifest["source_files"]:
                if _sha256(Path(source["path"])) != source["sha256"]:
                    raise ValueError(f"Stale source representation {source['path']}")
            run_assignment_by_id = {item["run_id"]: item for item in assignments}
            for source in manifest["source_manifests"]:
                run_manifest_path = _manifest_path_for_run(
                    data_root, source["run_id"], representation
                )
                if _sha256(run_manifest_path) != source["manifest_sha256"]:
                    raise ValueError(f"Stale run manifest {run_manifest_path}")
                if run_assignment_by_id[source["run_id"]]["split"] != split:
                    raise ValueError("Split manifest references a run assigned elsewhere")
            frame = pd.read_csv(output_path)
            validate_column_classification(
                frame.columns.tolist(),
                {
                    group: manifest[group]
                    for group in (
                        "feature_columns",
                        "auxiliary_feature_columns",
                        "label_columns",
                        "provenance_columns",
                        "metadata_columns",
                    )
                },
            )
            if manifest["output_row_count"] != len(frame):
                raise ValueError(f"Split representation row-count mismatch: {output_path}")
            expected_run_ids = {
                item["run_id"] for item in assignments if item["split"] == split
            }
            if set(frame["simulation_run_id"].astype(str)) != expected_run_ids:
                raise ValueError(f"Run assignment mismatch in {output_path}")
            for assignment in assignments:
                if assignment["split"] != split:
                    continue
                run_rows = frame[
                    frame["simulation_run_id"].astype(str) == assignment["run_id"]
                ]
                if not run_rows.empty and (
                    set(run_rows["topology_group_id"])
                    != {assignment["topology_group_id"]}
                    or set(run_rows["traffic_profile_group_id"])
                    != {assignment["traffic_profile_group_id"]}
                    or set(run_rows["template_set_group_id"])
                    != {assignment["template_set_group_id"]}
                    or set(run_rows["cell_id"]) != {assignment["cell_id"]}
                ):
                    raise ValueError(f"Group provenance mismatch in {output_path}")
            report[split][representation] = manifest["output_row_count"]
    return report


def _manifest_path_for_run(
    data_root: Path, run_id: str, representation: str
) -> Path:
    if representation == "flow":
        return data_root / "metadata" / "features" / f"{run_id}_feature_manifest.json"
    return data_root / "metadata" / "features" / f"{run_id}_{representation}_manifest.json"


def run_topology_profile_pilot(
    config_directory: str | Path = "configs",
) -> dict:
    group_catalog, template_catalog, pilot_config = load_experiment_catalogs(
        config_directory
    )
    data_root = Path(pilot_config["output_root"])
    if data_root.exists():
        raise FileExistsError(
            f"Pilot output root already exists; refusing to overwrite: {data_root}"
        )
    packet_limit = int(pilot_config["packet_limit_per_run"])
    if not 1 <= packet_limit <= MAX_PACKETS_PER_RUN:
        raise ValueError(f"packet_limit_per_run must be between 1 and {MAX_PACKETS_PER_RUN}")
    simulation_config = load_yaml(Path(config_directory) / "simulation.yaml")
    assignments = build_pilot_assignments(
        group_catalog, template_catalog, pilot_config
    )
    validate_assignment_separation(assignments)
    pre_generation_historical = {
        str(root): _tree_fingerprint(root) for root in HISTORICAL_ROOTS
    }
    config_files = [
        Path(config_directory) / "topology_profile_groups.yaml",
        Path(config_directory) / "scenario_templates.yaml",
        Path(config_directory) / "phase2_topology_profile_pilot.yaml",
        Path(config_directory) / "simulation.yaml",
    ]
    config_hashes = {str(path): _sha256(path) for path in config_files}
    assignment_manifest = {
        "schema_version": "1.0",
        "experiment_id": pilot_config["experiment_id"],
        "status": "pilot-only-not-full-225-run-dataset",
        "master_seed": pilot_config["master_seed"],
        "packet_limit_per_run": packet_limit,
        "flow_timeout_seconds": float(simulation_config["flow_timeout_seconds"]),
        "temporal_window_seconds": float(
            pilot_config.get(
                "temporal_window_seconds",
                simulation_config.get("temporal_window_seconds", 1.0),
            )
        ),
        "config_sha256": config_hashes,
        "signature_policy": {
            "exact_version": pilot_config["signatures"]["exact_version"],
            "normalized_version": pilot_config["signatures"]["normalized_version"],
            "scope": "scenario trace in chronological packet order",
            "exact_fields": "ordered serialized packet bytes from the generated PCAP",
            "normalized_fields": (
                "direction, protocol, packet/IP/payload lengths, TCP flags, service "
                "class, destination-port rank, DNS qtype, payload hash, and "
                "millisecond-quantized interarrival"
            ),
            "labels_and_provenance_excluded": True,
        },
        "assignments": assignments,
    }
    assignment_bytes = json.dumps(
        assignment_manifest, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    assignment_hash = hashlib.sha256(assignment_bytes).hexdigest()
    assignment_manifest["assignment_manifest_sha256"] = assignment_hash

    data_root.mkdir(parents=True, exist_ok=False)
    metadata_directory = data_root / "metadata"
    metadata_directory.mkdir(parents=True)
    assignment_path = metadata_directory / "split_assignment_manifest.json"
    assignment_path.write_text(
        json.dumps(assignment_manifest, indent=2), encoding="utf-8"
    )
    frames_by_run = {}
    run_reports = []
    started_all = time.perf_counter()
    for assignment in assignments:
        profile = assignment["traffic_profile"]
        template_set = template_catalog["template_sets"][
            assignment["template_set_id"]
        ]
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
        context["assignment_manifest_sha256"] = assignment_hash
        engine = PortableSimulationEngine(
            data_root=data_root,
            packet_limit=packet_limit,
            flow_timeout_seconds=float(simulation_config["flow_timeout_seconds"]),
            topology_config=assignment["topology_config"],
            traffic_profile=profile,
            template_catalog=template_set,
            experiment_context=context,
        )
        run_started = time.perf_counter()
        metadata = engine.simulate_run(assignment["run_order"], assignment["seed"])
        run_id = assignment["run_id"]
        if metadata["simulation_run_id"] != run_id:
            raise ValueError("Simulator run ID differs from frozen assignment")
        validate_capture_contract(
            data_root / "raw" / f"{run_id}.pcap",
            data_root / "ground_truth" / f"{run_id}_packets.jsonl",
            data_root / "ground_truth" / f"{run_id}_events.jsonl",
            data_root / "raw" / f"{run_id}_metadata.json",
        )
        frames = extract_all_representations(
            run_id,
            data_root,
            float(assignment_manifest["temporal_window_seconds"]),
        )
        frames_by_run[run_id] = frames
        run_reports.append(
            {
                "run_id": run_id,
                "split": assignment["split"],
                "cell_id": assignment["cell_id"],
                "seed": assignment["seed"],
                "packet_count": metadata["packet_count"],
                "event_count": metadata["event_count"],
                "flow_count": len(frames["flow"]),
                "pcap_size_bytes": (
                    data_root / "raw" / f"{run_id}.pcap"
                ).stat().st_size,
                "elapsed_seconds": time.perf_counter() - run_started,
            }
        )

    class_coverage = _validate_classes(assignments, data_root)
    signature_validation = _validate_split_signatures(assignments, data_root)
    split_outputs = write_split_representations(
        data_root, assignments, frames_by_run, assignment_hash
    )
    split_output_validation = _validate_grouped_outputs(
        data_root, assignments, assignment_hash
    )
    representation_validation = validate_representation_artifacts(data_root)
    flow_frame = validate_feature_artifacts(data_root)
    if int(flow_frame["packet_count"].sum()) != packet_limit * len(assignments):
        raise ValueError("Flow packet totals do not reconcile to generated PCAP packets")
    post_generation_historical = {
        str(root): _tree_fingerprint(root) for root in HISTORICAL_ROOTS
    }
    if pre_generation_historical != post_generation_historical:
        raise ValueError("A historical dataset changed during pilot generation")

    report = {
        "status": "pilot-complete-not-full-scale-data",
        "experiment_id": pilot_config["experiment_id"],
        "run_count": len(assignments),
        "cell_count": len({item["cell_id"] for item in assignments}),
        "packet_limit_per_run": packet_limit,
        "total_packets": packet_limit * len(assignments),
        "total_pcap_size_bytes": sum(item["pcap_size_bytes"] for item in run_reports),
        "total_elapsed_seconds": time.perf_counter() - started_all,
        "runs": run_reports,
        "class_coverage_by_cell": class_coverage,
        "signature_validation": signature_validation,
        "split_outputs": split_outputs,
        "split_output_validation": split_output_validation,
        "representation_validation": representation_validation,
        "flow_validation": {
            "flow_record_count": len(flow_frame),
            "packet_count_sum": int(flow_frame["packet_count"].sum()),
        },
        "historical_datasets_unchanged": post_generation_historical,
        "assignment_manifest": str(assignment_path),
        "assignment_manifest_sha256": assignment_hash,
        "full_225_run_dataset_generated": False,
        "models_trained": False,
    }
    (metadata_directory / "pilot_implementation_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    return report
