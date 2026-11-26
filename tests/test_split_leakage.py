from src.datasets.validator import validate_dataset


def test_split_overlap_reports_clean(tmp_path):
    import pandas as pd
    dataset_dir = tmp_path / "datasets"
    dataset_dir.mkdir()
    for split, run_id in (("train", "train-run"), ("validation", "val-run"), ("test", "test-run")):
        row = {"simulation_run_id": run_id}
        row.update({name: 0.0 for name in [
            "packet_count", "total_bytes", "duration", "mean_packet_size",
            "min_packet_size", "max_packet_size", "packet_rate", "byte_rate",
            "mean_interarrival", "tcp_flag_syn", "tcp_flag_ack", "tcp_flag_fin",
            "udp_packet_ratio", "src_port_diversity", "dst_port_diversity",
        ]})
        pd.DataFrame([row]).to_csv(dataset_dir / f"{split}.csv", index=False)
    result = validate_dataset(tmp_path)
    assert result["run_overlap"] is False
