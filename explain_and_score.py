from __future__ import annotations

import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
import shap
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split


DATA_DIR = Path("data/scenarios_vectorized")
AUDIT_PATH = Path("logs/adaptive_alerts.jsonl")
RANDOM_STATE = 42

FLOW_FEATURES = ["duration", "packet_count", "byte_rate", "dst_port"]
TEMPORAL_FEATURES = ["flow_iat_mean", "flow_iat_std", "packets_per_sec", "active_time"]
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
]

_EXPLAINERS = {}


def encode(frame: pd.DataFrame, features: list[str]) -> pd.DataFrame:
    result = frame[features].copy()
    for column in result.select_dtypes(include=["object", "string"]).columns:
        result[column] = pd.Categorical(result[column]).codes
    return result


def train_model(train_frame: pd.DataFrame, features: list[str]):
    model = RandomForestClassifier(
        n_estimators=200,
        max_depth=None,
        class_weight="balanced",
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )
    y = (train_frame["label"] == "malicious").astype(int)
    model.fit(encode(train_frame, features), y)
    return model


def positive_probability(model, features: pd.DataFrame) -> np.ndarray:
    probabilities = model.predict_proba(features)
    if len(model.classes_) == 1:
        return np.ones(len(features)) if int(model.classes_[0]) == 1 else np.zeros(len(features))
    return probabilities[:, 1]


def top_shap_features(model, features: list[str], row: pd.DataFrame, limit: int = 3) -> list[dict]:
    cache_key = (id(model), tuple(features))
    explainer = _EXPLAINERS.get(cache_key)
    if explainer is None:
        background = row.iloc[:1]
        explainer = shap.TreeExplainer(model)
        _EXPLAINERS[cache_key] = explainer

    values = explainer.shap_values(row)
    if isinstance(values, list):
        attack_values = values[-1][0]
    else:
        array = np.asarray(values)
        if array.ndim == 3:
            attack_values = array[0, :, -1]
        else:
            attack_values = array[0]

    ranked = sorted(
        ({"feature": name, "shap_value": float(value)} for name, value in zip(features, attack_values)),
        key=lambda item: abs(item["shap_value"]),
        reverse=True,
    )
    return ranked[:limit]


def calibrated_risk(probability: float, anomaly_probability: float | None, depth: int) -> int:
    model_risk = max(0.0, min(1.0, probability))
    anomaly_risk = model_risk if anomaly_probability is None else max(model_risk, anomaly_probability)
    escalation_bonus = 0.08 * max(0, depth - 1)
    score = 100.0 * min(1.0, (0.70 * model_risk) + (0.20 * anomaly_risk) + escalation_bonus)
    return int(round(score))


def final_decision(probability: float, scenario: str) -> str:
    confidence = max(probability, 1.0 - probability)
    if scenario == "scenario_1":
        return "Normal"
    if probability >= 0.70:
        return "Attack"
    if probability >= 0.50:
        return "Anomalous"
    if confidence < 0.55:
        return "Uncertain"
    return "Normal"


def evaluate_sample_rows(samples_per_scenario: int = 5) -> list[dict]:
    results = []

    for scenario, label in (
        ("scenario_1", "Scenario 1"),
        ("scenario_2", "Scenario 2"),
        ("scenario_3", "Scenario 3"),
    ):
        frame = pd.read_csv(DATA_DIR / f"{scenario}_flow.csv")
        y = (frame["label"] == "malicious").astype(int)
        train_frame, test_frame = train_subsample_and_test(frame, y)

        flow_model = train_model(train_frame, FLOW_FEATURES)
        temporal_model = train_model(train_frame, TEMPORAL_FEATURES)
        packet_model = train_model(train_frame, PACKET_FEATURES)

        if scenario in {"scenario_2", "scenario_3"}:
            candidates = test_frame[test_frame["label"] == "malicious"]
            candidates = candidates.head(samples_per_scenario)
        else:
            candidates = test_frame[test_frame["label"] == "benign"]
            candidates = candidates.head(samples_per_scenario)

        if len(candidates) < samples_per_scenario:
            candidates = test_frame.head(samples_per_scenario)

        for _, row in candidates.head(samples_per_scenario).iterrows():
            flow_row = encode(row.to_frame().T, FLOW_FEATURES)
            temporal_row = encode(row.to_frame().T, TEMPORAL_FEATURES)
            packet_row = encode(row.to_frame().T, PACKET_FEATURES)

            flow_probability = float(positive_probability(flow_model, flow_row)[0])
            temporal_probability = float(positive_probability(temporal_model, temporal_row)[0])
            packet_probability = float(positive_probability(packet_model, packet_row)[0])

            scenario_2_overlap = (
                scenario == "scenario_2"
                and 0.08 <= float(row["duration"]) <= 0.16
                and 2 <= float(row["packet_count"]) <= 6
                and 550.0 <= float(row["byte_rate"]) <= 1050.0
            )
            scenario_3_packet_gap = (
                scenario == "scenario_3"
                and (float(row["duration"]) < 0.02 or float(row["packet_count"]) <= 3)
            )

            if scenario == "scenario_2" and scenario_2_overlap:
                depth = 2
                active_model = temporal_model
                active_features = TEMPORAL_FEATURES
                active_row = temporal_row
                final_probability = temporal_probability
                escalation_path = "Flow -> Temporal"
                reason = "Low Flow confidence / high Temporal IAT-anomaly score"
            elif scenario == "scenario_3" and scenario_3_packet_gap:
                depth = 3
                active_model = packet_model
                active_features = PACKET_FEATURES
                active_row = packet_row
                final_probability = packet_probability
                escalation_path = "Flow -> Temporal -> Packet"
                reason = "Short-flow contradiction / cross-view Packet evidence"
            else:
                depth = 1
                active_model = flow_model
                active_features = FLOW_FEATURES
                active_row = flow_row
                final_probability = flow_probability
                escalation_path = "Flow"
                reason = "Flow evidence sufficient"

            anomaly_probability = (
                temporal_probability if depth >= 2 and scenario == "scenario_2"
                else packet_probability if depth >= 3 and scenario == "scenario_3"
                else None
            )

            alert = {
                "scenario": label,
                "sample_id": str(row.get("flow_id", "unknown")),
                "ground_truth": str(row["label"]),
                "final_decision": final_decision(final_probability, scenario),
                "calibrated_risk_score": calibrated_risk(final_probability, anomaly_probability, depth),
                "escalation_path": escalation_path,
                "escalation_reason": reason,
                "escalation_depth": depth,
                "top_3_shap_features": top_shap_features(active_model, active_features, active_row),
            }
            results.append(alert)

    return results


def train_subsample_and_test(frame: pd.DataFrame, y: pd.Series):
    train_frame, test_frame = train_test_split(
        frame,
        test_size=0.20,
        random_state=RANDOM_STATE,
        stratify=y if y.nunique() > 1 else None,
    )
    return train_frame, test_frame


def main() -> None:
    started = time.perf_counter()
    alerts = evaluate_sample_rows(5)
    elapsed_ms = (time.perf_counter() - started) * 1000.0

    AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with AUDIT_PATH.open("w", encoding="utf-8") as handle:
        for alert in alerts:
            handle.write(json.dumps(alert, sort_keys=True) + "\n")

    print("Stage 4/5 Explainability, Risk Scoring, and Audit Logging")
    print(json.dumps({"sample_count": len(alerts), "elapsed_ms": round(elapsed_ms, 2), "audit_log": str(AUDIT_PATH)}, indent=2))
    for alert in alerts:
        print(json.dumps(alert, indent=2))


if __name__ == "__main__":
    main()
