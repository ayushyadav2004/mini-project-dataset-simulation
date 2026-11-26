from __future__ import annotations

import json
import shutil
import hashlib
from datetime import datetime, timezone
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

from src.features.schemas import MODEL_COLUMNS
from src.datasets.freshness import validate_feature_artifacts


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_dataset(data_root: str | Path = "data") -> dict:
    data_root = Path(data_root)
    frame = validate_feature_artifacts(data_root)
    run_ids = sorted(frame["simulation_run_id"].unique())
    if len(run_ids) < 3:
        raise ValueError("At least three simulation runs are required for train/validation/test splits")
    train_ids = set(run_ids[: max(1, len(run_ids) // 2)])
    remaining = [run_id for run_id in run_ids if run_id not in train_ids]
    validation_ids = set(remaining[: max(1, len(remaining) // 2)])
    test_ids = set(run_ids) - train_ids - validation_ids
    if train_ids & validation_ids or train_ids & test_ids or validation_ids & test_ids:
        raise AssertionError("Simulation run leakage detected")
    split_by_ids = {
        "train": train_ids,
        "validation": validation_ids,
        "test": test_ids,
    }
    dataset_dir = data_root / "datasets"
    metadata_dir = data_root / "metadata"
    dataset_dir.mkdir(parents=True, exist_ok=True)
    metadata_dir.mkdir(parents=True, exist_ok=True)
    backup_dir = data_root / "backups" / (
        "datasets-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    )
    existing_outputs = [
        *(dataset_dir.glob("*.csv")),
        metadata_dir / "dataset_report.json",
    ]
    if existing_outputs:
        backup_dir.mkdir(parents=True, exist_ok=True)
        for existing in existing_outputs:
            if existing.exists():
                destination = backup_dir / existing.name
                shutil.copy2(existing, destination)
    counts = {}
    for split, ids in split_by_ids.items():
        subset = frame[frame["simulation_run_id"].isin(ids)].copy()
        subset.to_csv(dataset_dir / f"{split}.csv", index=False)
        counts[split] = {
            "records": int(len(subset)),
            "benign": int((subset["label"] == "benign").sum()),
            "malicious": int((subset["label"] == "malicious").sum()),
            "simulation_run_ids": sorted(ids),
            "attack_families": subset["attack_family"].value_counts().to_dict(),
            "missing_values": int(subset.isna().sum().sum()),
            "infinite_values": int(np.isinf(subset[MODEL_COLUMNS].to_numpy(dtype=float)).sum()),
            "duplicate_records": int(subset.duplicated().sum()),
        }
    report = {"schema_version": "1.0", "splits": counts}
    (metadata_dir / "dataset_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def build_phase2_dataset(
    data_root: str | Path,
    split_run_counts: tuple[int, int, int] = (10, 3, 3),
) -> dict:
    data_root = Path(data_root)
    frame = validate_feature_artifacts(data_root)
    run_ids = sorted(frame["simulation_run_id"].unique())
    if len(run_ids) != sum(split_run_counts):
        raise ValueError(
            f"Expected {sum(split_run_counts)} independent runs, found {len(run_ids)}"
        )
    train_end = split_run_counts[0]
    validation_end = train_end + split_run_counts[1]
    assignments = {
        "train": run_ids[:train_end],
        "validation": run_ids[train_end:validation_end],
        "test": run_ids[validation_end:],
    }
    if any(not ids for ids in assignments.values()):
        raise ValueError("Every dataset split must contain at least one run")
    if (
        set(assignments["train"]) & set(assignments["validation"])
        or set(assignments["train"]) & set(assignments["test"])
        or set(assignments["validation"]) & set(assignments["test"])
    ):
        raise AssertionError("Simulation run leakage detected")

    dataset_dir = data_root / "datasets"
    metadata_dir = data_root / "metadata"
    dataset_dir.mkdir(parents=True, exist_ok=True)
    metadata_dir.mkdir(parents=True, exist_ok=True)
    backup_root = data_root / "backups" / (
        "phase2-datasets-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    )
    report = {
        "schema_version": "2.0",
        "status": "initial-development-data-not-final-research-evidence",
        "split_run_counts": dict(zip(("train", "validation", "test"), split_run_counts)),
        "splits": {},
    }
    for split, ids in assignments.items():
        path = dataset_dir / f"{split}.csv"
        if path.exists():
            destination = backup_root / path.name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, destination)
        subset = frame[frame["simulation_run_id"].isin(ids)].copy()
        subset.to_csv(path, index=False)
        family_counts: Counter[str] = Counter()
        for value in subset["attack_family"].fillna("unknown").astype(str):
            family_counts.update(part for part in value.split("|") if part)
        report["splits"][split] = {
            "records": int(len(subset)),
            "packets": int(subset["packet_count"].sum()),
            "class_counts": {
                "benign": int((subset["label"] == "benign").sum()),
                "malicious": int((subset["label"] == "malicious").sum()),
            },
            "attack_family_counts": dict(sorted(family_counts.items())),
            "packet_label_counts": {"benign": 0, "malicious": 0},
            "packet_attack_pattern_counts": {},
            "simulation_run_ids": ids,
            "duplicate_records": int(subset.duplicated().sum()),
            "dataset_csv": {
                "path": str(path),
                "row_count": len(subset),
                "size_bytes": path.stat().st_size,
                "sha256": _sha256_file(path),
            },
        }
        packet_labels: Counter[str] = Counter()
        packet_families: Counter[str] = Counter()
        for run_id in ids:
            packet_truth_path = (
                data_root / "ground_truth" / f"{run_id}_packets.jsonl"
            )
            for line in packet_truth_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                link = json.loads(line)
                packet_labels[link["label"]] += 1
                packet_families[link.get("attack_family", "unknown")] += 1
        report["splits"][split]["packet_label_counts"] = {
            "benign": packet_labels["benign"],
            "malicious": packet_labels["malicious"],
        }
        report["splits"][split]["packet_attack_pattern_counts"] = dict(
            sorted(packet_families.items())
        )
    report_path = metadata_dir / "phase2_dataset_report.json"
    if report_path.exists():
        destination = backup_root / report_path.name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(report_path, destination)
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report

