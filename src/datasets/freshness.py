from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pandas as pd

from src.features.representation_io import validate_column_classification

FLOW_SCHEMA_VERSION = "2.1"
HOME_FLOW_SCHEMA_VERSION = "2.2"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_feature_artifacts(data_root: str | Path) -> pd.DataFrame:
    data_root = Path(data_root)
    manifest_dir = data_root / "metadata" / "features"
    if not manifest_dir.exists():
        raise FileNotFoundError("Feature artifact manifest directory is missing")

    frames = []
    manifests = sorted(manifest_dir.glob("*_feature_manifest.json"))
    if not manifests:
        raise ValueError("No feature artifact manifests found")

    for manifest_path in manifests:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest["schema_version"] not in {
            FLOW_SCHEMA_VERSION,
            HOME_FLOW_SCHEMA_VERSION,
        }:
            raise ValueError(
                f"Unsupported feature schema in {manifest_path}: "
                f"{manifest['schema_version']}"
            )
        pcap_path = Path(manifest["source_pcap"])
        if not pcap_path.exists():
            raise FileNotFoundError(f"Missing source PCAP: {pcap_path}")
        if pcap_path.stat().st_size != int(manifest["source_pcap_size_bytes"]):
            raise ValueError(f"Stale feature artifact: PCAP size changed for {manifest['run_id']}")
        if _sha256(pcap_path) != manifest["source_pcap_sha256"]:
            raise ValueError(f"Stale feature artifact: PCAP fingerprint changed for {manifest['run_id']}")

        for manifest_key, path_key in (
            ("source_packet_truth_sha256", "source_packet_truth"),
            ("source_event_truth_sha256", "source_event_truth"),
            ("source_metadata_sha256", "source_metadata"),
            ("source_home_telemetry_sha256", "source_home_telemetry"),
        ):
            expected_hash = manifest.get(manifest_key)
            source_path = manifest.get(path_key)
            if expected_hash is not None:
                if source_path is None or not Path(source_path).exists():
                    raise FileNotFoundError(
                        f"Missing ground-truth source for {manifest['run_id']}: {source_path}"
                    )
                if (
                    manifest_key == "source_home_telemetry_sha256"
                    and manifest.get("source_home_telemetry_size_bytes")
                    is not None
                    and Path(source_path).stat().st_size
                    != int(manifest["source_home_telemetry_size_bytes"])
                ):
                    raise ValueError(
                        f"Stale feature artifact: Home Wi-Fi telemetry size changed "
                        f"for {manifest['run_id']}"
                    )
                if _sha256(Path(source_path)) != expected_hash:
                    raise ValueError(
                        f"Stale feature artifact: ground-truth fingerprint changed "
                        f"for {manifest['run_id']}"
                    )
        metadata = json.loads(
            Path(manifest["source_metadata"]).read_text(encoding="utf-8")
        )
        home_enabled = isinstance(metadata.get("home_wifi"), dict)
        if home_enabled != ("source_home_telemetry" in manifest):
            raise ValueError(
                f"Home Wi-Fi telemetry provenance is incomplete for {manifest['run_id']}"
            )
        expected_schema = (
            HOME_FLOW_SCHEMA_VERSION if home_enabled else FLOW_SCHEMA_VERSION
        )
        if manifest["schema_version"] != expected_schema:
            raise ValueError(
                f"Feature schema does not match simulation mode for {manifest['run_id']}"
            )

        csv_path = Path(manifest["feature_csv"])
        if not csv_path.exists():
            raise FileNotFoundError(f"Missing feature CSV: {csv_path}")
        if manifest.get("feature_csv_size_bytes") is not None:
            if csv_path.stat().st_size != int(manifest["feature_csv_size_bytes"]):
                raise ValueError(f"Stale feature artifact: feature CSV size changed for {manifest['run_id']}")
        if manifest.get("feature_csv_sha256") is not None:
            if _sha256(csv_path) != manifest["feature_csv_sha256"]:
                raise ValueError(f"Stale feature artifact: feature CSV fingerprint changed for {manifest['run_id']}")
        frame = pd.read_csv(csv_path)
        if len(frame) == 0:
            raise ValueError(f"Feature CSV is empty: {csv_path}")
        if manifest.get("column_classification_version") != "1.0":
            raise ValueError(
                f"Unsupported column classification in {manifest_path}"
            )
        validate_column_classification(frame.columns.tolist(), manifest)
        if int(frame["packet_count"].sum()) != int(manifest["source_packet_count"]):
            raise ValueError(
                f"Feature packet total mismatch for {manifest['run_id']}: "
                f"{frame['packet_count'].sum()} != {manifest['source_packet_count']}"
            )
        if len(frame) != int(manifest["unique_flow_count"]):
            raise ValueError(
                f"Unique flow count mismatch for {manifest['run_id']}: "
                f"{len(frame)} != {manifest['unique_flow_count']}"
            )
        if manifest.get("feature_row_count") is not None:
            if len(frame) != int(manifest["feature_row_count"]):
                raise ValueError(
                    f"Feature row count mismatch for {manifest['run_id']}: "
                    f"{len(frame)} != {manifest['feature_row_count']}"
                )
        frames.append(frame)
    return pd.concat(frames, ignore_index=True)


def validate_representation_artifacts(data_root: str | Path) -> dict:
    data_root = Path(data_root)
    manifest_dir = data_root / "metadata" / "features"
    supported_schemas = {
        "packet": {"standard": {"1.1"}, "home": {"1.2", "1.3"}},
        "temporal": {"standard": {"1.1"}, "home": {"1.2"}},
        "host": {"standard": {"1.1"}, "home": {"1.2"}},
        "graph_edges": {"standard": {"1.1"}, "home": {"1.2", "1.3"}},
        "graph_nodes": {"standard": {"1.1"}, "home": {"1.2", "1.3"}},
    }
    manifests = sorted(manifest_dir.glob("*_manifest.json"))
    validated: dict[str, dict[str, int]] = {}
    for manifest_path in manifests:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        representation = manifest.get("representation")
        if representation not in supported_schemas:
            continue
        schema_version = manifest.get("schema_version")
        if not any(
            schema_version in versions
            for versions in supported_schemas[representation].values()
        ):
            raise ValueError(f"Unsupported {representation} schema in {manifest_path}")
        pcap_path = Path(manifest["source_pcap"])
        packet_truth_path = Path(manifest["source_packet_truth"])
        event_path = Path(manifest["source_event_truth"])
        metadata_path = Path(manifest["source_metadata"])
        for path, label in (
            (pcap_path, "PCAP"),
            (packet_truth_path, "packet ground truth"),
            (event_path, "event ground truth"),
            (metadata_path, "run metadata"),
        ):
            if not path.exists():
                raise FileNotFoundError(f"Missing {label} for {manifest['run_id']}: {path}")
        if pcap_path.stat().st_size != int(manifest["source_pcap_size_bytes"]):
            raise ValueError(f"Stale {representation} artifact: PCAP size changed")
        if _sha256(pcap_path) != manifest["source_pcap_sha256"]:
            raise ValueError(f"Stale {representation} artifact: PCAP fingerprint changed")
        for path, hash_key, label in (
            (packet_truth_path, "source_packet_truth_sha256", "packet ground truth"),
            (event_path, "source_event_truth_sha256", "event ground truth"),
            (metadata_path, "source_metadata_sha256", "run metadata"),
        ):
            if _sha256(path) != manifest[hash_key]:
                raise ValueError(f"Stale {representation} artifact: {label} changed")
        telemetry_path = manifest.get("source_home_telemetry")
        run_metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        home_enabled = isinstance(run_metadata.get("home_wifi"), dict)
        if home_enabled != (telemetry_path is not None):
            raise ValueError(
                f"Home Wi-Fi telemetry provenance is incomplete for {manifest['run_id']}"
            )
        mode = "home" if home_enabled else "standard"
        if schema_version not in supported_schemas[representation][mode]:
            raise ValueError(
                f"{representation} schema does not match simulation mode"
            )
        if telemetry_path is not None:
            telemetry_path = Path(telemetry_path)
            if not telemetry_path.is_file():
                raise FileNotFoundError(
                    f"Missing Home Wi-Fi telemetry for {manifest['run_id']}"
                )
            if (
                manifest.get("source_home_telemetry_size_bytes") is not None
                and telemetry_path.stat().st_size
                != int(manifest["source_home_telemetry_size_bytes"])
            ):
                raise ValueError(
                    f"Stale {representation} artifact: Home Wi-Fi telemetry size changed"
                )
            if _sha256(telemetry_path) != manifest["source_home_telemetry_sha256"]:
                raise ValueError(
                    f"Stale {representation} artifact: Home Wi-Fi telemetry changed"
                )
        output_path = Path(manifest["output_csv"])
        if not output_path.exists():
            raise FileNotFoundError(f"Missing {representation} CSV: {output_path}")
        if output_path.stat().st_size != int(manifest["output_csv_size_bytes"]):
            raise ValueError(f"Stale {representation} artifact: output size changed")
        if _sha256(output_path) != manifest["output_csv_sha256"]:
            raise ValueError(f"Stale {representation} artifact: output fingerprint changed")
        frame = pd.read_csv(output_path)
        if len(frame) != int(manifest["output_row_count"]):
            raise ValueError(f"Stale {representation} artifact: row count changed")
        if frame.empty:
            raise ValueError(f"{representation} feature CSV is empty: {output_path}")
        if manifest.get("column_classification_version") != "1.0":
            raise ValueError(
                f"Unsupported column classification in {manifest_path}"
            )
        validate_column_classification(frame.columns.tolist(), manifest)
        run_id = manifest["run_id"]
        run_representations = validated.setdefault(run_id, {})
        if representation in run_representations:
            raise ValueError(
                f"Duplicate {representation} manifests for run {run_id}"
            )
        run_representations[representation] = len(frame)

    required = set(supported_schemas)
    for run_id, found in validated.items():
        missing = required - set(found)
        extra = set(found) - required
        if missing or extra:
            raise ValueError(
                f"Run {run_id} representation manifest mismatch: "
                f"missing={sorted(missing)}, extra={sorted(extra)}"
            )
    return {
        "run_count": len(validated),
        "representations": sorted(required),
        "validated_runs": sorted(validated),
        "validated_rows": {
            run_id: dict(sorted(rows.items()))
            for run_id, rows in sorted(validated.items())
        },
    }
