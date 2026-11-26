from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping, Sequence

import pandas as pd


CLASSIFICATION_COLUMNS = (
    "feature_columns",
    "auxiliary_feature_columns",
    "label_columns",
    "provenance_columns",
    "metadata_columns",
)


def validate_column_classification(
    columns: Sequence[str],
    classification: Mapping[str, object],
) -> None:
    if len(columns) != len(set(columns)):
        raise ValueError("Representation contains duplicate column names")

    missing_groups = [name for name in CLASSIFICATION_COLUMNS if name not in classification]
    if missing_groups:
        raise ValueError(
            f"Manifest column classification is missing groups: {missing_groups}"
        )

    assignments: dict[str, list[str]] = {}
    for group_name in CLASSIFICATION_COLUMNS:
        values = classification[group_name]
        if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
            raise ValueError(f"Manifest {group_name} must be a list of column names")
        if len(values) != len(set(values)):
            raise ValueError(f"Manifest {group_name} contains duplicate columns")
        assignments[group_name] = values

    owners: dict[str, list[str]] = {}
    for group_name, values in assignments.items():
        for value in values:
            owners.setdefault(value, []).append(group_name)

    expected = set(columns)
    declared = set(owners)
    unclassified = sorted(expected - declared)
    unknown = sorted(declared - expected)
    overlaps = {
        column: groups for column, groups in owners.items() if len(groups) > 1
    }
    if unclassified or unknown or overlaps:
        raise ValueError(
            "Invalid manifest column classification: "
            f"unclassified={unclassified}, unknown={unknown}, overlapping={overlaps}"
        )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _backup_existing(path: Path, data_root: Path) -> None:
    if not path.exists():
        return
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup = data_root / "backups" / "pre-phase2" / stamp / path.relative_to(data_root)
    backup.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(path, backup)


def write_representation(
    frame: pd.DataFrame,
    data_root: Path,
    run_id: str,
    representation: str,
    schema_version: str,
    output_path: Path,
    pcap_path: Path,
    packet_truth_path: Path,
    event_path: Path,
    source_packet_count: int,
    extra_manifest: dict | None = None,
) -> Path:
    classification = extra_manifest or {}
    validate_column_classification(frame.columns.tolist(), classification)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    _backup_existing(output_path, data_root)
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        newline="",
        suffix=".csv.tmp",
        prefix=f"{run_id}_",
        dir=output_path.parent,
        delete=False,
    ) as handle:
        temporary_csv = Path(handle.name)
    try:
        frame.to_csv(temporary_csv, index=False)
        os.replace(temporary_csv, output_path)
    finally:
        if temporary_csv.exists():
            temporary_csv.unlink()

    manifest_path = (
        data_root
        / "metadata"
        / "features"
        / f"{run_id}_{representation}_manifest.json"
    )
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    metadata_path = data_root / "raw" / f"{run_id}_metadata.json"
    run_metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    home_telemetry_path = None
    if isinstance(run_metadata.get("home_wifi"), dict):
        home_telemetry_path = (
            data_root / "telemetry" / f"{run_id}_home_network.jsonl"
        )
        if not home_telemetry_path.is_file():
            raise FileNotFoundError(
                f"Home Wi-Fi telemetry is missing for {run_id}: {home_telemetry_path}"
            )
    manifest = {
        "run_id": run_id,
        "representation": representation,
        "schema_version": schema_version,
        "random_seed": run_metadata.get("random_seed"),
        "simulator_config_sha256": run_metadata.get("simulator_config_sha256"),
        "feature_extractor_version": "2.0",
        "column_classification_version": "1.0",
        "source_pcap": str(pcap_path),
        "source_pcap_sha256": sha256_file(pcap_path),
        "source_pcap_size_bytes": pcap_path.stat().st_size,
        "source_metadata": str(metadata_path),
        "source_metadata_sha256": sha256_file(metadata_path),
        "source_packet_count": source_packet_count,
        "source_packet_truth": str(packet_truth_path),
        "source_packet_truth_sha256": sha256_file(packet_truth_path),
        "source_event_truth": str(event_path),
        "source_event_truth_sha256": sha256_file(event_path),
        "output_csv": str(output_path),
        "output_csv_sha256": sha256_file(output_path),
        "output_csv_size_bytes": output_path.stat().st_size,
        "output_row_count": len(frame),
    }
    if extra_manifest:
        manifest.update(extra_manifest)
    if home_telemetry_path is not None:
        manifest.update(
            {
                "source_home_telemetry": str(home_telemetry_path),
                "source_home_telemetry_sha256": sha256_file(home_telemetry_path),
                "source_home_telemetry_size_bytes": home_telemetry_path.stat().st_size,
                "telemetry_provenance": "synthetic_simulator",
            }
        )
    _backup_existing(manifest_path, data_root)
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest_path
