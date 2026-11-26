from __future__ import annotations

import json
from pathlib import Path
import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer

from src.features.schemas import MODEL_COLUMNS


def train_models(data_root: str | Path = "data") -> dict:
    data_root = Path(data_root)
    train = pd.read_csv(data_root / "datasets" / "train.csv")
    imputer = SimpleImputer(strategy="median")
    X = imputer.fit_transform(train[MODEL_COLUMNS])
    y = (train["label"] == "malicious").astype(int)
    rf = RandomForestClassifier(
        n_estimators=200,
        max_depth=12,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    rf.fit(X, y)
    benign = train[train["label"] == "benign"]
    benign_X = imputer.transform(benign[MODEL_COLUMNS])
    iso = IsolationForest(n_estimators=150, contamination=0.10, random_state=42, n_jobs=-1)
    iso.fit(benign_X)
    artifact_dir = data_root.parent / "artifacts"
    artifact_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": rf, "imputer": imputer, "features": MODEL_COLUMNS}, artifact_dir / "random_forest.joblib")
    joblib.dump({"model": iso, "imputer": imputer, "features": MODEL_COLUMNS}, artifact_dir / "isolation_forest.joblib")
    metadata = {
        "random_forest": {"train_records": len(train), "features": MODEL_COLUMNS},
        "isolation_forest": {"benign_train_records": len(benign), "features": MODEL_COLUMNS},
        "training_run_ids": sorted(train["simulation_run_id"].unique()),
    }
    (artifact_dir / "training_metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata

