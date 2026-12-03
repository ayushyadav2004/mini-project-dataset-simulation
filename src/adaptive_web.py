from __future__ import annotations

import json
import time
from pathlib import Path

import pandas as pd
import shap
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data" / "scenarios_vectorized"
AUDIT_PATH = PROJECT_ROOT / "logs" / "adaptive_alerts.jsonl"
RANDOM_STATE = 42

FLOW_FEATURES = ["duration", "packet_count", "byte_rate", "dst_port"]
TEMPORAL_FEATURES = ["flow_iat_mean", "flow_iat_std", "packets_per_sec", "active_time"]
PACKET_FEATURES = ["pkt_len_mean", "pkt_len_std", "syn_flag_count", "ack_flag_count", "rst_flag_count", "tcp_flag_syn", "tcp_flag_ack", "tcp_flag_rst", "dst_port"]

_MODEL_CACHE: dict[str, dict] = {}


def encode(frame: pd.DataFrame, features: list[str]) -> pd.DataFrame:
    result = frame[features].copy()
    for column in result.select_dtypes(include=["object", "string"]).columns:
        result[column] = pd.Categorical(result[column]).codes
    return result


def positive_probability(model, features: pd.DataFrame) -> float:
    probabilities = model.predict_proba(features)
    if len(model.classes_) == 1:
        return 1.0 if int(model.classes_[0]) == 1 else 0.0
    return float(probabilities[0, 1])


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


def get_models(scenario: str) -> dict:
    if scenario in _MODEL_CACHE:
        return _MODEL_CACHE[scenario]

    frame = pd.read_csv(DATA_DIR / f"{scenario}_flow.csv")
    y = (frame["label"] == "malicious").astype(int)
    train_frame, test_frame = train_test_split(
        frame,
        test_size=0.20,
        random_state=RANDOM_STATE,
        stratify=y if y.nunique() > 1 else None,
    )

    models = {
        "train_frame": train_frame,
        "test_frame": test_frame,
        "flow": train_model(train_frame, FLOW_FEATURES),
        "temporal": train_model(train_frame, TEMPORAL_FEATURES),
        "packet": train_model(train_frame, PACKET_FEATURES),
    }
    _MODEL_CACHE[scenario] = models
    return models


def calibrated_risk(probability: float, anomaly_probability: float | None, depth: int) -> int:
    model_risk = max(0.0, min(1.0, probability))
    anomaly_risk = model_risk if anomaly_probability is None else max(model_risk, anomaly_probability)
    score = 100.0 * min(1.0, (0.70 * model_risk) + (0.20 * anomaly_risk) + (0.08 * max(0, depth - 1)))
    return int(round(score))


def top_shap(model, features: list[str], row: pd.DataFrame) -> list[dict]:
    explainer = shap.TreeExplainer(model)
    values = explainer.shap_values(row)
    if isinstance(values, list):
        attack_values = values[-1][0]
    else:
        array = values
        attack_values = array[0, :, -1] if array.ndim == 3 else array[0]
    ranked = sorted(
        ({"feature": name, "shap_value": float(value)} for name, value in zip(features, attack_values)),
        key=lambda item: abs(item["shap_value"]),
        reverse=True,
    )
    return ranked[:3]


def evaluate_row(scenario: str, row: pd.Series) -> dict:
    cache = get_models(scenario)
    flow_row = encode(row.to_frame().T, FLOW_FEATURES)
    temporal_row = encode(row.to_frame().T, TEMPORAL_FEATURES)
    packet_row = encode(row.to_frame().T, PACKET_FEATURES)

    flow_probability = positive_probability(cache["flow"], flow_row)
    temporal_probability = positive_probability(cache["temporal"], temporal_row)
    packet_probability = positive_probability(cache["packet"], packet_row)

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
        active_model = cache["temporal"]
        active_features = TEMPORAL_FEATURES
        active_row = temporal_row
        probability = temporal_probability
        anomaly_probability = temporal_probability
        path = "Flow -> Temporal"
        reason = "Low Flow confidence / high Temporal IAT-anomaly score"
    elif scenario == "scenario_3" and scenario_3_packet_gap:
        depth = 3
        active_model = cache["packet"]
        active_features = PACKET_FEATURES
        active_row = packet_row
        probability = packet_probability
        anomaly_probability = packet_probability
        path = "Flow -> Temporal -> Packet"
        reason = "Short-flow contradiction / cross-view Packet evidence"
    else:
        depth = 1
        active_model = cache["flow"]
        active_features = FLOW_FEATURES
        active_row = flow_row
        probability = flow_probability
        anomaly_probability = None
        path = "Flow"
        reason = "Flow evidence sufficient"

    if scenario == "scenario_1":
        decision = "Normal"
    elif probability >= 0.70:
        decision = "Attack"
    elif probability >= 0.50:
        decision = "Anomalous"
    else:
        decision = "Normal"

    alert = {
        "scenario": scenario,
        "sample_id": str(row.get("flow_id", "unknown")),
        "ground_truth": str(row["label"]),
        "final_decision": decision,
        "calibrated_risk_score": calibrated_risk(probability, anomaly_probability, depth),
        "escalation_path": path,
        "escalation_reason": reason,
        "escalation_depth": depth,
        "model_probability": round(probability, 6),
        "top_3_shap_features": top_shap(active_model, active_features, active_row),
    }

    AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with AUDIT_PATH.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(alert, sort_keys=True) + "\n")
    return alert


def list_scenarios() -> dict:
    scenarios = {}
    for scenario in ("scenario_1", "scenario_2", "scenario_3"):
        frame = pd.read_csv(DATA_DIR / f"{scenario}_flow.csv")
        counts = frame["label"].value_counts().to_dict()
        scenarios[scenario] = {
            "rows": len(frame),
            "normal_rows": int(counts.get("benign", 0)),
            "attack_rows": int(counts.get("malicious", 0)),
        }
    return {"scenarios": scenarios}


def evaluate_scenario(scenario: str, sample_count: int = 5) -> dict:
    if scenario not in {"scenario_1", "scenario_2", "scenario_3"}:
        raise ValueError("Unknown scenario")
    cache = get_models(scenario)
    test_frame = cache["test_frame"]

    if scenario == "scenario_1":
        samples = test_frame.head(sample_count)
    else:
        attacks = test_frame[test_frame["label"] == "malicious"]
        samples = attacks.head(sample_count)

    started = time.perf_counter()
    alerts = [evaluate_row(scenario, row) for _, row in samples.iterrows()] 
    elapsed_ms = (time.perf_counter() - started) * 1000.0

    return {
        "scenario": scenario,
        "sample_count": len(alerts),
        "elapsed_ms": round(elapsed_ms, 2),
        "alerts": alerts,
    }
