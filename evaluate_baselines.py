from __future__ import annotations

import time
from pathlib import Path

import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split


DATA_DIR = Path("data/scenarios_vectorized")

FLOW_FEATURES = [
    "duration",
    "packet_count",
    "byte_rate",
    "dst_port",
]

TEMPORAL_FEATURES = [
    "flow_iat_mean",
    "flow_iat_std",
    "packets_per_sec",
    "active_time",
]

PACKET_FEATURES = [
    "pkt_len_mean",
    "pkt_len_std",
    "syn_flag_count",
    "ack_flag_count",
    "rst_flag_count",
    "tcp_flag_syn",
    "tcp_flag_ack",
    "tcp_flag_rst",
    "dst_port",
    "protocol",
]

ALL_FEATURES = list(dict.fromkeys(FLOW_FEATURES + TEMPORAL_FEATURES + PACKET_FEATURES))


def encode_features(frame: pd.DataFrame, features: list[str]) -> pd.DataFrame:
    encoded = frame[features].copy()
    for column in encoded.select_dtypes(include=["object", "string"]).columns:
        encoded[column] = pd.Categorical(encoded[column]).codes
    return encoded


def evaluate_baseline(frame: pd.DataFrame, features: list[str], random_state: int):
    encoded_frame = frame.copy()
    for column in features:
        if encoded_frame[column].dtype == "object" or str(encoded_frame[column].dtype).startswith("string"):
            encoded_frame[column] = pd.Categorical(encoded_frame[column]).codes

    y = (encoded_frame["label"] == "malicious").astype(int)
    unique_classes = y.nunique()

    train_frame, test_frame = train_test_split(
        encoded_frame,
        test_size=0.20,
        random_state=random_state,
        stratify=y if unique_classes > 1 else None,
    )

    y_train = (train_frame["label"] == "malicious").astype(int)
    y_test = (test_frame["label"] == "malicious").astype(int)

    X_train = encode_features(train_frame, features)
    X_test = encode_features(test_frame, features)

    model = RandomForestClassifier(
        n_estimators=200,
        max_depth=None,
        min_samples_leaf=1,
        class_weight="balanced",
        random_state=random_state,
        n_jobs=-1,
    )
    model.fit(X_train, y_train)

    started = time.perf_counter()
    predictions = model.predict(X_test)
    elapsed_ms = (time.perf_counter() - started) * 1000.0

    tn, fp, fn, tp = confusion_matrix(y_test, predictions, labels=[0, 1]).ravel()

    return {
        "Accuracy": accuracy_score(y_test, predictions),
        "Precision": precision_score(y_test, predictions, zero_division=0),
        "Recall": recall_score(y_test, predictions, zero_division=0),
        "F1-Score": f1_score(y_test, predictions, zero_division=0),
        "FPR": fp / (fp + tn) if (fp + tn) else 0.0,
        "Inference ms": elapsed_ms,
        "Train Rows": len(train_frame),
        "Test Rows": len(test_frame),
    }


def run_evaluations() -> pd.DataFrame:
    numbered = {"scenario_1": "Scenario 1", "scenario_2": "Scenario 2", "scenario_3": "Scenario 3"}
    final_records = []
    for scenario, label in numbered.items():
        frame = pd.read_csv(DATA_DIR / f"{scenario}_flow.csv")
        for baseline_name, features in (("Baseline A - Flow-only RF", FLOW_FEATURES), ("Baseline B - All-features RF", ALL_FEATURES)):
            result = evaluate_baseline(frame, features, random_state=42)
            final_records.append({
                "Scenario": label,
                "Baseline": baseline_name,
                "Accuracy": result["Accuracy"],
                "Precision": result["Precision"],
                "Recall": result["Recall"],
                "F1-Score": result["F1-Score"],
                "FPR": result["FPR"],
                "Total Inference Time (ms)": result["Inference ms"],
            })

    return pd.DataFrame(final_records)


if __name__ == "__main__":
    table = run_evaluations()
    print("Stage 2 Baseline Evaluation")
    print("80% train / 20% test; stratified mixed split for classes present in each scenario")
    print(table.to_string(index=False, float_format=lambda value: f"{value:.6f}"))
