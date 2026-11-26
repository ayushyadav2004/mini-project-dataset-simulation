from __future__ import annotations

import base64
import hashlib
import json
import threading
import time
import urllib.error
import urllib.request
import zipfile
from io import BytesIO
from pathlib import Path
from urllib.parse import quote

import pytest

from src.studio import (
    PROJECT_ROOT,
    StudioHTTPServer,
    StudioJobManager,
    StudioRequestError,
    _DatasetRootLock,
    serve_studio,
)


def _config(**overrides):
    value = {
        "topology_ids": ["T01"],
        "traffic_profile_ids": ["P01"],
        "template_set_id": "A",
        "benign_applications": ["dns", "http", "ftp", "tcp", "monitor"],
        "attack_families": [
            "port_scan",
            "dos_burst",
            "failed_auth",
            "connection_spike",
            "udp_anomaly",
            "abnormal_packet_size",
        ],
        "seed": 2026112600,
        "runs": 1,
        "packet_limit": 250,
    }
    value.update(overrides)
    return value


class _StudioServer:
    def __init__(self, manager, auth_credentials=None, allowed_hosts=()):
        self.server = StudioHTTPServer(
            ("127.0.0.1", 0),
            manager,
            auth_credentials=auth_credentials,
            allowed_hosts=allowed_hosts,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


def _get(url, headers=None):
    request = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(request, timeout=5) as response:
        return response.status, response.headers, response.read()


def _post_json(url, payload):
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        return response.status, json.loads(response.read())


def test_studio_options_include_standard_and_home_wifi_dropdown_catalogs(tmp_path):
    manager = StudioJobManager(
        data_root=tmp_path / "studio",
        config_root=PROJECT_ROOT / "configs",
    )
    server = _StudioServer(manager)
    try:
        status, _, options_payload = _get(server.url + "/api/options")
        options = json.loads(options_payload)
        assert status == 200
        assert options["simulation_modes"] == ["standard", "home_wifi"]
        assert options["topologies"]
        assert options["traffic_profiles"]
        assert set(options["template_sets"]) == {"A", "B", "C"}

        home = options["home_wifi"]
        assert home["template_set_id"] == "home_synthetic_v1"
        assert {
            profile["id"] for profile in home["household_profiles"]
        } == {"small_home", "family_home", "iot_heavy_home"}
        assert {
            profile["id"] for profile in home["traffic_profiles"]
        } == {"mixed_household", "streaming_household", "iot_household"}
        assert home["benign_applications"]
        assert home["attack_families"]
        family_home = next(
            profile
            for profile in home["household_profiles"]
            if profile["id"] == "family_home"
        )
        assert set(family_home["supported_applications"]) == set(
            home["benign_applications"]
        )
    finally:
        server.close()


def test_studio_api_generates_and_exports_real_dataset(tmp_path):
    manager = StudioJobManager(
        data_root=tmp_path / "studio",
        config_root=PROJECT_ROOT / "configs",
    )
    server = _StudioServer(manager)
    try:
        status, _, page = _get(server.url + "/")
        assert status == 200
        assert b"Intelligent-NIDS Simulation Studio" in page
        status, _, css = _get(server.url + "/static/app.css")
        assert status == 200
        assert b"--panel" in css
        status, _, script = _get(server.url + "/static/app.js")
        assert status == 200
        assert b"renderApplicationChoices" in script
        status, _, favicon = _get(server.url + "/static/favicon.svg")
        assert status == 200
        assert b"<svg" in favicon
        status, _, health = _get(server.url + "/api/health")
        assert status == 200
        assert json.loads(health) == {"status": "ready", "local_only": True}

        status, _, options_payload = _get(server.url + "/api/options")
        options = json.loads(options_payload)
        assert status == 200
        assert len(options["topologies"]) == 15
        assert len(options["traffic_profiles"]) == 15
        assert set(options["benign_applications"]) == {
            "dns",
            "http",
            "ftp",
            "tcp",
            "monitor",
        }
        assert set(options["attack_families"]) == {
            "port_scan",
            "dos_burst",
            "failed_auth",
            "connection_spike",
            "udp_anomaly",
            "abnormal_packet_size",
        }

        with pytest.raises(urllib.error.HTTPError) as invalid:
            _post_json(
                server.url + "/api/jobs",
                _config(packet_limit=5001),
            )
        assert invalid.value.code == 400
        invalid.value.close()
        with pytest.raises(urllib.error.HTTPError) as insufficient:
            _post_json(
                server.url + "/api/jobs",
                _config(packet_limit=40),
            )
        assert insufficient.value.code == 400
        insufficient.value.close()

        status, queued = _post_json(server.url + "/api/jobs", _config())
        assert status == 202
        assert queued["status"] in {"queued", "running"}
        job_id = queued["job_id"]

        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            _, _, job_payload = _get(
                server.url + f"/api/jobs/{job_id}"
            )
            job = json.loads(job_payload)
            if job["status"] in {"completed", "failed"}:
                break
            time.sleep(0.1)
        assert job["status"] == "completed", job.get("error")
        assert job["completed_runs"] == 1
        assert job["progress"] == 100

        status, _, detail_payload = _get(
            server.url + f"/api/datasets/{job_id}"
        )
        detail = json.loads(detail_payload)
        manifest = detail["manifest"]
        assert status == 200
        assert manifest["status"] == "completed"
        assert detail["integrity"]["status"] == "verified"
        assert manifest["total_packets"] == 250
        assert manifest["validation"]["packet_and_flow_counts_reconciled"] is True
        assert manifest["validation"]["representations"]["run_count"] == 1
        assert set(manifest["validation"]["representations"]["representations"]) == {
            "packet",
            "temporal",
            "host",
            "graph_edges",
            "graph_nodes",
        }
        assert set(manifest["source_config_files"]) == {
            "topology_profile_groups.yaml",
            "scenario_templates.yaml",
            "simulation.yaml",
        }
        assert manifest["resolved_configuration"]["template_set_id"] == "A"
        assert len(manifest["runs"][0]["simulator_config_sha256"]) == 64
        assert manifest["runs"][0]["topology_id"] == "T01"
        assert manifest["runs"][0]["traffic_profile_id"] == "P01"
        assert sum(manifest["class_counts"].values()) == 250
        assert manifest["models_trained"] is False
        assert len(manifest["configuration_sha256"]) == 64
        run_id = manifest["runs"][0]["run_id"]
        dataset_root = tmp_path / "studio" / job_id
        metadata = json.loads(
            (dataset_root / "raw" / f"{run_id}_metadata.json").read_text(
                encoding="utf-8"
            )
        )
        assert metadata["studio_dataset_id"] == job_id
        assert metadata["random_seed"] == _config()["seed"]
        assert metadata["topology_id"] == "T01"
        assert metadata["traffic_profile_id"] == "P01"
        assert metadata["template_set_id"] == "A"
        events = [
            json.loads(line)
            for line in (
                dataset_root / "ground_truth" / f"{run_id}_events.jsonl"
            )
            .read_text(encoding="utf-8")
            .splitlines()
        ]
        packet_links = [
            json.loads(line)
            for line in (
                dataset_root / "ground_truth" / f"{run_id}_packets.jsonl"
            )
            .read_text(encoding="utf-8")
            .splitlines()
        ]
        assert {
            event["application_family"]
            for event in events
            if event["label"] == "benign"
        } == set(_config()["benign_applications"])
        assert {
            event["attack_family"]
            for event in events
            if event["label"] == "malicious"
        } == set(_config()["attack_families"])
        assert all(event["template_family_id"] for event in events)
        assert all(event["scenario_template_id"] for event in events)
        assert set(manifest["runs"][0]["ground_truth_validation"]["benign_applications"]) == set(
            _config()["benign_applications"]
        )
        assert set(manifest["runs"][0]["ground_truth_validation"]["attack_families"]) == set(
            _config()["attack_families"]
        )
        assert all(link["template_family_id"] for link in packet_links)
        assert all(link["scenario_template_id"] for link in packet_links)
        assert {item["path"] for item in detail["files"]} >= {
            manifest["runs"][0]["pcap_path"],
            "ground_truth/" + manifest["runs"][0]["run_id"] + "_packets.jsonl",
            "processed/packet_features/"
            + manifest["runs"][0]["run_id"]
            + "_packets.csv",
            "processed/flow_features/"
            + manifest["runs"][0]["run_id"]
            + "_flow.csv",
        }
        assert all(item["sha256"] for item in detail["files"])

        for representation in (
            "packet",
            "temporal",
            "host",
            "graph_edges",
            "graph_nodes",
        ):
            assert any(
                item["path"].endswith(f"_{representation}_manifest.json")
                for item in detail["files"]
            )

        pcap_relative = manifest["runs"][0]["pcap_path"]
        status, headers, pcap_bytes = _get(
            server.url
            + f"/api/datasets/{job_id}/download?path={quote(pcap_relative)}"
        )
        assert status == 200
        assert headers.get("Content-Disposition", "").startswith("attachment;")
        assert len(pcap_bytes) > 24
        with pytest.raises(urllib.error.HTTPError) as traversal:
            _get(
                server.url
                + f"/api/datasets/{job_id}/download?path={quote('../../outside.txt')}"
            )
        assert traversal.value.code == 400
        traversal.value.close()

        status, _, archive_bytes = _get(
            server.url + f"/api/datasets/{job_id}/export.zip"
        )
        assert status == 200
        with zipfile.ZipFile(BytesIO(archive_bytes)) as archive:
            names = set(archive.namelist())
            assert archive.testzip() is None
        assert f"{job_id}/metadata/studio_dataset_manifest.json" in names
        assert f"{job_id}/{pcap_relative}" in names
        assert names == {
            f"{job_id}/{item['path']}" for item in detail["files"]
        } | {f"{job_id}/metadata/studio_dataset_manifest.json"}

        status, _, dashboard_payload = _get(server.url + "/api/dashboard")
        dashboard = json.loads(dashboard_payload)
        assert status == 200
        assert dashboard["totals"] == {
            "simulations": 1,
            "generated_packets": 250,
            "datasets": 1,
        }
        assert dashboard["recent_runs"][0]["run_id"] == manifest["runs"][0]["run_id"]
    finally:
        server.close()


def test_studio_home_wifi_mode_generates_validated_dataset(tmp_path):
    manager = StudioJobManager(
        data_root=tmp_path / "studio",
        config_root=PROJECT_ROOT / "configs",
    )
    server = _StudioServer(manager)
    try:
        _, _, page = _get(server.url + "/")
        _, _, script = _get(server.url + "/static/app.js")
        assert b"Home Wi-Fi network simulation" in page
        assert b"home_wifi" in script
        _, _, options_payload = _get(server.url + "/api/options")
        options = json.loads(options_payload)
        home = options["home_wifi"]
        family_home = next(
            item
            for item in home["household_profiles"]
            if item["id"] == "family_home"
        )
        assert set(family_home["supported_applications"]) == set(
            home["benign_applications"]
        )
        config = {
            "mode": "home_wifi",
            "topology_ids": ["family_home"],
            "traffic_profile_ids": ["mixed_household"],
            "device_counts": {
                **family_home["device_counts"],
                "smartphone": family_home["device_counts"]["smartphone"] + 1,
            },
            "template_set_id": home["template_set_id"],
            "benign_applications": sorted(home["benign_applications"]),
            "attack_families": home["attack_families"],
            "seed": 890123,
            "runs": 1,
            "packet_limit": 250,
        }
        status, queued = _post_json(server.url + "/api/jobs", config)
        assert status == 202
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            _, _, job_payload = _get(
                server.url + f"/api/jobs/{queued['job_id']}"
            )
            job = json.loads(job_payload)
            if job["status"] in {"completed", "failed"}:
                break
            time.sleep(0.1)
        assert job["status"] == "completed", job.get("error")
        _, _, detail_payload = _get(
            server.url + f"/api/datasets/{queued['job_id']}"
        )
        detail = json.loads(detail_payload)
        manifest = detail["manifest"]
        assert manifest["configuration"]["mode"] == "home_wifi"
        assert manifest["validation"]["home_wifi_telemetry"] == "passed"
        assert manifest["runs"][0]["home_wifi_validation"][
            "packet_device_identity_alignment"
        ] is True
        run_metadata = json.loads(
            (
                tmp_path
                / "studio"
                / queued["job_id"]
                / "raw"
                / f"{manifest['runs'][0]['run_id']}_metadata.json"
            ).read_text(encoding="utf-8")
        )
        assert len(run_metadata["home_wifi"]["devices"]) == sum(
            config["device_counts"].values()
        )
        assert detail["integrity"]["status"] == "verified"
        telemetry_path = next(
            file["path"]
            for file in detail["files"]
            if file["path"].endswith("_home_network.jsonl")
        )
        assert telemetry_path.startswith("telemetry/")
        assert manifest["total_packets"] == 250
        assert all(
            manifest["runs"][0]["representation_rows"][name] > 0
            for name in (
                "packet",
                "flow",
                "temporal",
                "host",
                "graph_edges",
                "graph_nodes",
            )
        )
        _, _, archive_bytes = _get(
            server.url
            + f"/api/datasets/{queued['job_id']}/export.zip"
        )
        with zipfile.ZipFile(BytesIO(archive_bytes)) as archive:
            assert archive.testzip() is None
            assert f"{queued['job_id']}/{telemetry_path}" in archive.namelist()
    finally:
        server.close()


def test_studio_home_wifi_configuration_preserves_500_packet_limit(tmp_path):
    manager = StudioJobManager(
        data_root=tmp_path / "studio",
        config_root=PROJECT_ROOT / "configs",
    )
    home = manager.options()["home_wifi"]
    config = {
        "mode": "home_wifi",
        "topology_ids": ["family_home"],
        "traffic_profile_ids": ["mixed_household"],
        "template_set_id": home["template_set_id"],
        "benign_applications": sorted(home["benign_applications"]),
        "attack_families": home["attack_families"],
        "seed": 890123,
        "runs": 1,
        "packet_limit": 500,
    }

    validated = manager.validate_configuration(config)

    assert validated["packet_limit"] == 500
    assert validated["topology_ids"] == ["family_home"]
    assert validated["traffic_profile_ids"] == ["mixed_household"]


def test_studio_rejects_duplicate_active_jobs_and_reports_failure(tmp_path):
    started = threading.Event()
    release = threading.Event()

    class PausedJobManager(StudioJobManager):
        def _execute_job(self, job_id, config):
            started.set()
            release.wait(timeout=5)
            raise RuntimeError("controlled worker failure")

    manager = PausedJobManager(
        data_root=tmp_path / "studio",
        config_root=PROJECT_ROOT / "configs",
    )
    queued = manager.submit(_config())
    assert started.wait(timeout=3)
    with pytest.raises(StudioRequestError) as duplicate:
        manager.submit(_config(seed=2026112601))
    assert duplicate.value.status == 409

    release.set()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        job = manager.job(queued["job_id"])
        if job["status"] == "failed":
            break
        time.sleep(0.05)
    assert job["status"] == "failed"
    assert "controlled worker failure" in job["error"]
    failed_manifest = json.loads(
        manager._manifest_path(manager.data_root / queued["job_id"]).read_text(
            encoding="utf-8"
        )
    )
    assert failed_manifest["status"] == "failed"
    with pytest.raises(StudioRequestError) as incomplete_download:
        manager.download_path(queued["job_id"], "raw/missing.pcap")
    assert incomplete_download.value.status == 409


def test_studio_is_loopback_only(tmp_path):
    with pytest.raises(ValueError, match="authentication"):
        serve_studio(host="0.0.0.0", data_root=tmp_path / "studio")

    server = _StudioServer(
        StudioJobManager(
            data_root=tmp_path / "studio",
            config_root=PROJECT_ROOT / "configs",
        )
    )
    try:
        request = urllib.request.Request(
            server.url + "/api/health",
            headers={"Host": "example.invalid"},
        )
        with pytest.raises(urllib.error.HTTPError) as forbidden:
            urllib.request.urlopen(request, timeout=5)
        assert forbidden.value.code == 403
        forbidden.value.close()
        cross_origin = urllib.request.Request(
            server.url + "/api/jobs",
            data=b"{}",
            headers={
                "Content-Type": "application/json",
                "Origin": "http://example.invalid",
            },
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as rejected_origin:
            urllib.request.urlopen(cross_origin, timeout=5)
        assert rejected_origin.value.code == 403
        rejected_origin.value.close()
    finally:
        server.close()


def test_studio_allows_authenticated_non_loopback_startup(monkeypatch, tmp_path):
    observed = {}

    class _StubHTTPServer:
        def __init__(self, address, manager, auth_credentials, allowed_hosts):
            observed["address"] = address
            observed["auth_credentials"] = auth_credentials
            observed["allowed_hosts"] = allowed_hosts

        def serve_forever(self):
            return None

        def server_close(self):
            return None

    monkeypatch.setattr("src.studio.StudioHTTPServer", _StubHTTPServer)
    serve_studio(
        host="0.0.0.0",
        port=10000,
        data_root=tmp_path / "studio",
        auth_username="studio-operator",
        auth_password="test-only-deployment-password",
        allowed_hosts=("studio.example.test",),
    )

    assert observed["address"] == ("0.0.0.0", 10000)
    assert observed["auth_credentials"] == (
        "studio-operator",
        "test-only-deployment-password",
    )
    assert observed["allowed_hosts"] == ("studio.example.test",)


def test_studio_authentication_protects_dashboard_api_datasets_and_generation(
    tmp_path,
):
    credentials = ("studio-test-user", "test-only-password-for-studio-auth")
    manager = StudioJobManager(
        data_root=tmp_path / "studio",
        config_root=PROJECT_ROOT / "configs",
    )
    server = _StudioServer(
        manager,
        auth_credentials=credentials,
        allowed_hosts=("studio.example.test",),
    )
    encoded_credentials = base64.b64encode(
        f"{credentials[0]}:{credentials[1]}".encode("utf-8")
    ).decode("ascii")
    authorized_headers = {"Authorization": f"Basic {encoded_credentials}"}
    try:
        for path in (
            "/",
            "/static/app.js",
            "/api/health",
            "/api/options",
            "/api/dashboard",
            "/api/datasets",
            "/api/datasets/unknown",
            "/api/datasets/unknown/export.zip",
        ):
            request = urllib.request.Request(server.url + path)
            with pytest.raises(urllib.error.HTTPError) as unauthorized:
                urllib.request.urlopen(request, timeout=5)
            assert unauthorized.value.code == 401
            assert unauthorized.value.headers["WWW-Authenticate"].startswith("Basic ")
            unauthorized.value.close()

        assert _get(server.url + "/healthz")[0] == 200
        assert _get(server.url + "/", authorized_headers)[0] == 200
        status, _, health = _get(server.url + "/api/health", authorized_headers)
        assert status == 200
        assert json.loads(health)["local_only"] is True
        assert _get(
            server.url + "/api/health",
            {
                **authorized_headers,
                "Host": "studio.example.test",
            },
        )[0] == 200

        unauthorized_post = urllib.request.Request(
            server.url + "/api/jobs",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as rejected_generation:
            urllib.request.urlopen(unauthorized_post, timeout=5)
        assert rejected_generation.value.code == 401
        rejected_generation.value.close()

        authorized_post = urllib.request.Request(
            server.url + "/api/jobs",
            data=b"{}",
            headers={
                **authorized_headers,
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as invalid_configuration:
            urllib.request.urlopen(authorized_post, timeout=5)
        assert invalid_configuration.value.code == 400
        invalid_configuration.value.close()

        disallowed_host = urllib.request.Request(
            server.url + "/",
            headers={
                **authorized_headers,
                "Host": "unlisted.example.test",
            },
        )
        with pytest.raises(urllib.error.HTTPError) as rejected_host:
            urllib.request.urlopen(disallowed_host, timeout=5)
        assert rejected_host.value.code == 403
        rejected_host.value.close()
    finally:
        server.close()


def test_studio_runs_every_selected_topology_profile_pair(tmp_path):
    manager = StudioJobManager(
        data_root=tmp_path / "studio",
        config_root=PROJECT_ROOT / "configs",
    )
    config = _config(
        topology_ids=["T01", "T02"],
        traffic_profile_ids=["P01", "P02"],
        benign_applications=["dns"],
        attack_families=["port_scan"],
        runs=4,
    )
    with pytest.raises(StudioRequestError, match="cover every"):
        manager.validate_configuration({**config, "runs": 3})
    queued = manager.submit(config)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        job = manager.job(queued["job_id"])
        if job["status"] in {"completed", "failed"}:
            break
        time.sleep(0.1)

    assert job["status"] == "completed", job.get("error")
    manifest = json.loads(
        (
            tmp_path
            / "studio"
            / queued["job_id"]
            / "metadata"
            / "studio_dataset_manifest.json"
        ).read_text(encoding="utf-8")
    )
    assert {
        (run["topology_id"], run["traffic_profile_id"])
        for run in manifest["runs"]
    } == {
        ("T01", "P01"),
        ("T01", "P02"),
        ("T02", "P01"),
        ("T02", "P02"),
    }
    assert [run["seed"] for run in manifest["runs"]] == [
        config["seed"] + index for index in range(config["runs"])
    ]
    assert manifest["total_packets"] == config["runs"] * config["packet_limit"]
    for run in manifest["runs"]:
        metadata = json.loads(
            (
                tmp_path
                / "studio"
                / queued["job_id"]
                / "raw"
                / f"{run['run_id']}_metadata.json"
            ).read_text(encoding="utf-8")
        )
        assert metadata["topology_id"] == run["topology_id"]
        assert metadata["traffic_profile_id"] == run["traffic_profile_id"]
        assert metadata["random_seed"] == run["seed"]


def test_completed_dataset_integrity_blocks_corrupt_files_and_exports(tmp_path):
    manager = StudioJobManager(data_root=tmp_path / "studio")
    dataset_id = manager._new_dataset_id()
    dataset_root = manager.data_root / dataset_id
    artifact = dataset_root / "raw" / "sample.pcap"
    artifact.parent.mkdir(parents=True)
    artifact.write_bytes(b"pcap")
    manifest_path = manager._manifest_path(dataset_root)
    manifest_path.parent.mkdir(parents=True)
    manifest_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "dataset_id": dataset_id,
                "status": "completed",
                "configuration": {"runs": 1},
                "completed_runs": 1,
                "total_packets": 1,
                "files": [
                    {
                        "path": "raw/sample.pcap",
                        "size_bytes": artifact.stat().st_size,
                        "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    data = manager._read_dataset(dataset_id)
    assert data is not None
    assert manager.dataset_details(dataset_id)["integrity"]["status"] == "verified"
    assert manager.download_path(dataset_id, "raw/sample.pcap") == artifact.resolve()

    artifact.write_bytes(b"bad!")
    assert manager.dataset_details(dataset_id)["integrity"]["status"] == "invalid"
    listed = next(item for item in manager.datasets() if item["dataset_id"] == dataset_id)
    assert listed["status"] == "corrupt"
    assert listed["downloadable"] is False
    with pytest.raises(StudioRequestError, match="integrity verification failed") as download:
        manager.download_path(dataset_id, "raw/sample.pcap")
    assert download.value.status == 409
    with pytest.raises(StudioRequestError, match="integrity verification failed") as export:
        manager.export_archive(dataset_id)
    assert export.value.status == 409


def test_studio_reports_missing_manifest_and_recovers_interrupted_jobs(tmp_path):
    manager = StudioJobManager(data_root=tmp_path / "studio")
    missing_manifest_id = manager._new_dataset_id()
    (manager.data_root / missing_manifest_id).mkdir(parents=True)
    corrupt_manifest_id = manager._new_dataset_id()
    corrupt_manifest_path = manager._manifest_path(
        manager.data_root / corrupt_manifest_id
    )
    corrupt_manifest_path.parent.mkdir(parents=True)
    corrupt_manifest_path.write_text("{", encoding="utf-8")
    interrupted_id = manager._new_dataset_id()
    interrupted_root = manager.data_root / interrupted_id
    manifest_path = manager._manifest_path(interrupted_root)
    manifest_path.parent.mkdir(parents=True)
    manifest_path.write_text(
        json.dumps({"dataset_id": interrupted_id, "status": "running"}),
        encoding="utf-8",
    )

    assert manager.recover_interrupted_jobs() == [interrupted_id]
    recovered = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert recovered["status"] == "failed"
    assert "partial artifacts are preserved" in recovered["error"]
    recovered_job = manager.job(interrupted_id)
    assert recovered_job["status"] == "failed"
    assert recovered_job["error"] == recovered["error"]
    listed = {item["dataset_id"]: item for item in manager.datasets()}
    assert listed[missing_manifest_id]["status"] == "invalid"
    assert listed[missing_manifest_id]["downloadable"] is False
    assert listed[corrupt_manifest_id]["status"] == "invalid"
    assert listed[interrupted_id]["status"] == "failed"
    with pytest.raises(StudioRequestError, match="manifest is missing") as detail:
        manager.dataset_details(missing_manifest_id)
    assert detail.value.status == 422
    with pytest.raises(StudioRequestError, match="cannot be read") as corrupt:
        manager.dataset_details(corrupt_manifest_id)
    assert corrupt.value.status == 422


def test_studio_output_protects_historical_dataset_roots_and_locks_server_root(tmp_path):
    with pytest.raises(ValueError, match="protected dataset directory"):
        StudioJobManager(
            data_root=PROJECT_ROOT / "data" / "phase2_development_v2" / "new-output"
        )

    output_root = tmp_path / "studio"
    first = _DatasetRootLock(output_root)
    second = _DatasetRootLock(output_root)
    first.acquire()
    try:
        with pytest.raises(RuntimeError, match="Another Simulation Studio server"):
            second.acquire()
    finally:
        first.release()
    second.acquire()
    second.release()
