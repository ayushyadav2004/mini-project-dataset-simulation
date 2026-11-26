from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

from src.features.schemas import MODEL_COLUMNS


def validate_dataset(data_root: str | Path = "data") -> dict:
    data_root = Path(data_root)
    datasets = {}
    run_sets = {}
    class_counts = {}
    for split in ("train", "validation", "test"):
        path = data_root / "datasets" / f"{split}.csv"
        if not path.exists():
            raise FileNotFoundError(path)
        frame = pd.read_csv(path)
        missing = set(MODEL_COLUMNS) - set(frame.columns)
        if missing:
            raise ValueError(f"{split} missing columns: {sorted(missing)}")
        if np.isinf(frame[MODEL_COLUMNS].to_numpy(dtype=float)).any():
            raise ValueError(f"{split} contains infinite model features")
        run_sets[split] = set(frame["simulation_run_id"].unique())
        datasets[split] = len(frame)
        if "label" in frame.columns:
            class_counts[split] = {
                "benign": int((frame["label"] == "benign").sum()),
                "malicious": int((frame["label"] == "malicious").sum()),
            }
    if run_sets["train"] & run_sets["validation"] or run_sets["train"] & run_sets["test"] or run_sets["validation"] & run_sets["test"]:
        raise AssertionError("Training, validation, and test run IDs overlap")
    return {
        "records": datasets,
        "run_ids": {split: sorted(ids) for split, ids in run_sets.items()},
        "class_counts": class_counts,
        "run_overlap": False,
    }

