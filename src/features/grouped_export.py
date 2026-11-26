from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pandas as pd

from src.features.representation_io import validate_column_classification


PROVENANCE_COLUMNS = [
    "split",
    "topology_group_id",
    "traffic_profile_group_id",
    "template_set_group_id",
    "cell_id",
]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _manifest_for_run(data_root: Path, run_id: str, representation: str) -> Path:
    if representation == "flow":
        return data_root / "metadata" / "features" / f"{run_id}_feature_manifest.json"
    return (
        data_root
        / "metadata"
        / "features"
        / f"{run_id}_{representation}_manifest.json"
    )


def write_split_representations(
    data_root: str | Path,
    assignments: list[dict],
    frames_by_run: dict[str, dict[str, pd.DataFrame]],
    assignment_manifest_sha256: str,
) -> dict:
    data_root = Path(data_root)
    representation_keys = (
        "packet",
        "flow",
        "temporal",
        "host",
        "graph_edges",
        "graph_nodes",
    )
    output_report = {}
    for split in ("train", "validation", "test"):
        split_assignments = [
            item for item in assignments if item["split"] == split
        ]
        if not split_assignments:
            raise ValueError(f"No assignments exist for {split}")
        split_directory = data_root / "processed" / "splits" / split
        split_directory.mkdir(parents=True, exist_ok=True)
        output_report[split] = {}
        for representation in representation_keys:
            frames = []
            source_manifests = []
            source_files = []
            base_classification = None
            for assignment in split_assignments:
                run_id = assignment["run_id"]
                frame = frames_by_run[run_id][representation].copy()
                for column, value in (
                    ("split", split),
                    ("topology_group_id", assignment["topology_group_id"]),
                    ("traffic_profile_group_id", assignment["traffic_profile_group_id"]),
                    ("template_set_group_id", assignment["template_set_group_id"]),
                    ("cell_id", assignment["cell_id"]),
                ):
                    frame[column] = value
                manifest_path = _manifest_for_run(
                    data_root, run_id, representation
                )
                if not manifest_path.is_file():
                    raise FileNotFoundError(manifest_path)
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                if base_classification is None:
                    base_classification = {
                        group: list(manifest.get(group, []))
                        for group in (
                            "feature_columns",
                            "auxiliary_feature_columns",
                            "label_columns",
                            "provenance_columns",
                            "metadata_columns",
                        )
                    }
                elif any(
                    set(manifest.get(group, [])) != set(base_classification[group])
                    for group in base_classification
                ):
                    raise ValueError(
                        f"Column classification changes within {representation}"
                    )
                source_manifests.append(
                    {
                        "run_id": run_id,
                        "manifest_sha256": _sha256(manifest_path),
                    }
                )
                if representation == "packet":
                    source_files.append(
                        data_root
                        / "processed"
                        / "packet_features"
                        / f"{run_id}_packets.csv"
                    )
                elif representation == "flow":
                    source_files.append(
                        data_root
                        / "processed"
                        / "flow_features"
                        / f"{run_id}_flow.csv"
                    )
                elif representation == "temporal":
                    source_files.append(
                        data_root
                        / "processed"
                        / "temporal_features"
                        / f"{run_id}_windows.csv"
                    )
                elif representation == "host":
                    source_files.append(
                        data_root
                        / "processed"
                        / "host_features"
                        / f"{run_id}_hosts.csv"
                    )
                elif representation == "graph_edges":
                    source_files.append(
                        data_root
                        / "processed"
                        / "graph_features"
                        / f"{run_id}_edges.csv"
                    )
                else:
                    source_files.append(
                        data_root
                        / "processed"
                        / "graph_features"
                        / f"{run_id}_nodes.csv"
                    )
                frames.append(frame)
            classification = {
                group: list(values)
                for group, values in base_classification.items()
            }
            classification["provenance_columns"].extend(PROVENANCE_COLUMNS)
            for group in classification:
                classification[group] = list(dict.fromkeys(classification[group]))
            combined = pd.concat(frames, ignore_index=True)
            validate_column_classification(
                combined.columns.tolist(), classification
            )
            output_path = split_directory / f"{representation}.csv"
            combined.to_csv(output_path, index=False)
            manifest_path = split_directory / f"{representation}.manifest.json"
            manifest = {
                "schema_version": "1.0",
                "representation": representation,
                "split": split,
                "assignment_manifest_sha256": assignment_manifest_sha256,
                "source_manifests": source_manifests,
                "source_files": [
                    {"path": str(path), "sha256": _sha256(path)}
                    for path in source_files
                ],
                "output_csv": str(output_path),
                "output_csv_sha256": _sha256(output_path),
                "output_csv_size_bytes": output_path.stat().st_size,
                "output_row_count": len(combined),
                **classification,
            }
            manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
            output_report[split][representation] = {
                "row_count": len(combined),
                "output_csv": str(output_path),
                "sha256": manifest["output_csv_sha256"],
            }
    return output_report
