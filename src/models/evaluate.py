from __future__ import annotations

import json
import time
from pathlib import Path

import joblib
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from src.features.schemas import MODEL_COLUMNS


def evaluate_models(data_root: str | Path = "data") -> dict:
    data_root = Path(data_root)
    test = pd.read_csv(data_root / "datasets" / "test.csv")
    artifact_dir = data_root.parent / "artifacts"
    rf_artifact = joblib.load(artifact_dir / "random_forest.joblib")
    X = rf_artifact["imputer"].transform(test[MODEL_COLUMNS])
    y = (test["label"] == "malicious").astype(int)
    started = time.perf_counter()
    predictions = rf_artifact["model"].predict(X)
    probabilities = rf_artifact["model"].predict_proba(X)[:, 1]
    latency_ms = (time.perf_counter() - started) * 1000 / max(1, len(test))
    report = {
        "accuracy": float(accuracy_score(y, predictions)),
        "precision": float(precision_score(y, predictions, zero_division=0)),
        "recall": float(recall_score(y, predictions, zero_division=0)),
        "f1": float(f1_score(y, predictions, zero_division=0)),
        "pr_auc": float(average_precision_score(y, probabilities)),
        "roc_auc": float(roc_auc_score(y, probabilities)) if len(y.unique()) > 1 else None,
        "confusion_matrix": confusion_matrix(y, predictions).tolist(),
        "inference_latency_ms_per_record": latency_ms,
        "test_simulation_run_ids": sorted(test["simulation_run_id"].unique()),
    }
    (artifact_dir / "evaluation_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report
