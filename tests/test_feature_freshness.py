import hashlib
import json

from src.datasets.freshness import validate_feature_artifacts


def test_feature_manifest_rejects_changed_pcap(tmp_path):
    pcap = tmp_path / "run.pcap"
    pcap.write_bytes(b"pcap-data")
    manifest_dir = tmp_path / "metadata" / "features"
    manifest_dir.mkdir(parents=True)
    manifest = {
        "run_id": "run-test",
        "schema_version": "2.0",
        "source_pcap": str(pcap),
        "source_pcap_sha256": hashlib.sha256(b"original").hexdigest(),
        "source_pcap_size_bytes": len(b"pcap-data"),
        "source_packet_count": 1,
        "unique_flow_count": 1,
        "feature_csv": str(tmp_path / "flow.csv"),
    }
    (manifest_dir / "run-test_feature_manifest.json").write_text(json.dumps(manifest))
    try:
        validate_feature_artifacts(tmp_path)
    except ValueError:
        return
    raise AssertionError("Changed PCAP fingerprint must be rejected")
