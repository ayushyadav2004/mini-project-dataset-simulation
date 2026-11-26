from src.features.schemas import MODEL_COLUMNS
from src.features.flow_features import extract_run_features
from src.simulation.engine import PortableSimulationEngine


def test_feature_schema_and_extraction(tmp_path):
    engine = PortableSimulationEngine(tmp_path, packet_limit=30)
    metadata = engine.simulate_run(0, 123)
    frame = extract_run_features(metadata["simulation_run_id"], tmp_path)
    assert set(MODEL_COLUMNS).issubset(frame.columns)
    assert len(frame) > 0
