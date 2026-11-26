# Intelligent-NIDS Simulation Studio Completion Report

## Summary

The existing local Simulation Studio was audited and strengthened in place. The
backend continues to reuse the existing simulator, capture validator, feature
extractors, and manifest formats; no simulator logic was duplicated. The completed
application is running at `http://127.0.0.1:8766/`.

No ML models were trained, no 225-run research dataset was generated, and no
historical dataset or frozen assignment was modified.

Final verification was repeated on 2026-11-26 and extended with the Home Wi-Fi mode.
The complete pytest suite passed, and focused Studio API tests generated and validated
fresh small datasets in test-managed temporary directories.

## Audit checklist

| Area | Result | Evidence / outcome |
| --- | --- | --- |
| Dashboard and configuration UI | Complete | Overview, configuration, execution, dataset history and detail sections load in the browser. Multi-select guidance and dynamic application-template choices are shown. |
| Backend routes | Complete | Homepage, favicon, CSS, JS, health, options, dashboard, jobs, dataset detail, download and ZIP routes are implemented. |
| Simulator integration | Complete | Uses `PortableSimulationEngine` and `extract_all_representations`; no model training or packet transmission. |
| Configuration and pairing | Complete | Validates catalog IDs, template compatibility, selected application/attack coverage, seed and packet bounds, and that run count covers every topology/profile pair. |
| Job lifecycle | Complete | Queued/running/completed/failed status, run-based progress, activity logs, single-active-job protection, persisted failures, and interrupted-job recovery. |
| Artifact validation | Complete | PCAP readability/count, packet/event ground truth, selected-label/provenance coverage, flow reconciliation, all five representation families, row counts, source freshness and hashes are checked before completion. |
| Dataset management/export | Complete | Lists and inspects bundles, reports per-run distributions and representation rows, verifies bundle hashes, blocks corrupt/incomplete downloads, and validates ZIP members and CRCs. |
| Local safety and preservation | Complete | Loopback-only bind and Host/Origin checks; no shell route; protected historical output roots are rejected. Existing data was fingerprint-compared after the test generation. |
| Failure/corruption behavior | Complete | Missing/corrupt manifests are surfaced as invalid; tampered or missing files make completed bundles non-downloadable and non-exportable. |
| Home Wi-Fi mode | Complete for the bounded synthetic MVP | Adds household profiles, configurable device counts, compatible benign activities, synthetic telemetry, mode-specific features and provenance, and API/UI validation without replacing standard mode. |

## Changes made

- `src/studio.py`
  - Added exclusive output-root server locking and startup recovery of abandoned
    queued/running jobs. Interrupted partial files are retained but are not downloadable.
  - Added output-root protection for existing research and historical dataset folders.
  - Added packet/event label and provenance checks, selected application and attack
    family coverage checks, and verification that run metadata matches the submitted
    seed, topology, profile, template set, packet limit and weights.
  - Requires final representation manifests to cover exactly the requested runs and
    verifies each representation’s row count against the per-run record.
  - Verifies completed bundle file lists, sizes and SHA-256 values before listing as
    downloadable, inspecting, downloading or exporting. Rejects unsafe, missing,
    unmanifested and symlinked artifacts.
  - Validates ZIP CRCs, exact member names and each exported artifact’s manifest hash.
- `src/datasets/freshness.py`
  - Rejects empty/duplicate representation artifacts and reports per-run representation
    row counts for final reconciliation.
- `src/web/app.js`, `src/web/index.html`, `src/web/app.css`
  - Displays the resolved configuration and bundle-integrity state, surfaces persisted
    failure messages, updates benign application choices when the template set changes,
    clarifies multi-selection, and keeps submission state safe if a dashboard refresh
    fails after a job is accepted.
  - Styles corrupt/invalid dataset status.
- `src/web/favicon.svg`
  - Added a local favicon and route to eliminate the prior favicon 404.
- `tests/test_studio.py`
  - Expanded tests for full API generation/export, template coverage, four-way
    topology/profile pairing, metadata/seed consistency, corruption handling,
    interrupted recovery, root locking, historical-root protection, local-only
    behavior, ZIP contents, and the Home Wi-Fi API-to-bundle workflow.
- `configs/home_wifi.yaml`, `src/simulation/home_wifi.py`
  - Added validated household/device/application catalogs and deterministic synthetic
    topology and template helpers.
- `src/simulation/engine.py`, `src/studio.py`
  - Integrated Home Wi-Fi run configuration, traffic generation, device provenance,
    synthetic telemetry, validation, manifests and output handling.
- `src/features/packet_features.py`, `src/features/flow_features.py`,
  `src/features/temporal_features.py`, `src/features/host_features.py`,
  `src/features/graph_features.py`, `src/features/representation_io.py`,
  `src/datasets/freshness.py`
  - Added mode-specific features and telemetry freshness checks while keeping device
    identities and application provenance outside model-feature columns.
- `src/web/index.html`, `src/web/app.js`, `src/web/app.css`
  - Added Home Wi-Fi selection, household profiles, editable device counts, and
    compatible application choices.
- `tests/test_home_wifi.py`
  - Added Home Wi-Fi generation, ground-truth, representation, telemetry-manifest and
    determinism checks.
- `README.md`
  - Documents the port-8766 launch command, validation behavior, Home Wi-Fi
    limitations, and focused/full test commands.

## Verification

### Automated tests

Command:

```powershell
python -m pytest -q
```

Latest result: **37 passed, 0 failed** in 25.02 seconds. Pytest reported two Scapy DNS
field deprecation warnings. A direct fresh-instance API check also confirmed invalid
topology requests return HTTP 400 with `Select only available topology groups`, and
unsafe download paths return HTTP 400 with `Invalid dataset file path`.

No dependency was installed. A separate Node.js syntax check was not available, but
the updated JavaScript was loaded and exercised in the browser.

### Earlier browser-to-dataset run

Previously generated through the dashboard using a **new versioned output root**:

`data/studio_completion_test_v1_20261126T150000/studio-20261126T092104Z-8c258bd1/`

- Status: completed; 1 run; 250 packets; seed `2026112600`; topology `T01`; profile
  `P01`; template set `A`.
- Class counts: benign 170, malicious 80.
- Benign applications: DNS, FTP, HTTP, monitor, TCP status (all five configured).
- Synthetic attack-pattern families: all six configured and present.
- Ground truth: 250 packet links, 48 events; packet indices reconciled to the PCAP.
- Representation rows: packet 250; flow 72; temporal 14; host 6; graph edges 12;
  graph nodes 6.
- The independent capture and freshness validators passed; all 16 manifested
  artifact hashes matched.
- ZIP export returned HTTP 200; **17 exact entries**, 47,114 bytes, CRC validation
  passed, and each archived artifact matched its manifest hash.

The automated backend test completed a four-run pairing across
`T01/T02 × P01/P02`, with one run per pair and consecutive deterministic seeds.

### Final isolated API verification

A fresh Studio instance was started with the CLI on loopback port 8768 and a new
output root under `%TEMP%`:

```powershell
python -m src.cli studio --host 127.0.0.1 --port 8768 --data-root "$env:TEMP\IntelligentNIDS_Studio_Final_Verification_20261126T154010"
```

The root did not exist before startup. The dashboard homepage and `/api/health`
returned HTTP 200; health returned `{"status":"ready","local_only":true}`. The API
accepted a one-run `T01`/`P01`, template-set `A` configuration with seed `2026112600`
and packet limit 250. Job
`studio-20261126T101210Z-04ce8e20` completed successfully.

- PCAP: **250 packets**. Packet ground truth: **250 records**, packet indices exactly
  `0..249`, each represented once. Event ground truth: **48 events**; event packet
  totals and packet/event label and provenance fields reconciled.
- Seven semantic traffic classes were present: benign plus all six synthetic attack
  families (`port_scan`, `dos_burst`, `failed_auth`, `connection_spike`, `udp_anomaly`,
  `abnormal_packet_size`). The packet `label` field correctly uses the two values
  `benign`/`malicious`; attack-family identity is separately recorded. Packet counts
  were benign 170 and malicious 80.
- Benign event and packet provenance covered all five configured applications:
  `dns`, `ftp`, `http`, `monitor`, `tcp`. Template-family and scenario-template IDs
  were present and packet/event provenance matched.
- All five representation families were present for the generated run (six CSVs
  because graph output has edge and node files). Rows: packet 250; flow 72; temporal
  14; host 6; graph edges 12; graph nodes 6. Flow packet counts summed to 250, and
  flow labels/family metadata included benign and all six attack families.
- All **6 representation manifests** independently passed source PCAP, packet-truth,
  event-truth, metadata, output CSV hash/size, and row-count checks. Column
  classifications covered every column exactly once and kept provenance columns
  separate from model feature columns. The source PCAP SHA-256 recorded by each
  representation manifest was
  `95f277a9329a32eed09d23e69bb6166b2a80a7aca888dada4d6b3fea46e48b9b`.
- The dataset manifest covered **16 artifacts**; every listed path, size, and SHA-256
  matched. Manifest SHA-256:
  `ff07d6714e572a0961916a1b6c023232db876a3b3383be8222757d4f1ede391b`.
- Dataset listing, dashboard totals, and inspection all returned the completed dataset
  with verified integrity. ZIP export returned HTTP 200 and **17 exact entries**;
  CRC, member list, and each archived artifact hash passed. Archive size: **47,141
  bytes**.
- The generated evidence remains at
  `%TEMP%\IntelligentNIDS_Studio_Final_Verification_20261126T154010\studio-20261126T101210Z-04ce8e20`.

### Home Wi-Fi mode verification

The latest focused command was:

```powershell
python -m pytest -q tests/test_studio.py::test_studio_home_wifi_mode_generates_validated_dataset tests/test_home_wifi.py::test_home_wifi_generates_all_activities_and_five_representations
```

Result: **2 passed** in 5.32 seconds. Both tests used fresh pytest-managed temporary
output roots; they did not write into historical datasets or frozen assignments.

- The API workflow submitted `mode=home_wifi`, `family_home`, the `mixed_household`
  profile, a custom device-count override, seed `890123`, one run and a 250-packet
  limit. The job reached `completed`; the returned bundle integrity was `verified`.
- Generated run metadata's household-device count matched the submitted counts. Home
  telemetry validation passed, packet device identities aligned, a
  `telemetry/*_home_network.jsonl` artifact was present, and all six representation
  outputs (packet, flow, temporal, host, graph edges and graph nodes) had rows.
- The standalone generation test verified 250 packet-ground-truth links for 250
  packets, all 11 benign home activities, and all six synthetic attack families.
  Packet, flow, temporal, graph-edge and graph-node packet totals reconciled to 250;
  host features were also present. The telemetry SHA-256 matched the packet feature
  manifest, and device IDs were classified as provenance rather than model features.
- The generated ZIP passed CRC validation and included the Home Wi-Fi telemetry file.
- In the live browser on loopback port 8767, the homepage and its CSS, JavaScript,
  options and dashboard requests returned HTTP 200. Switching modes exposed the
  household selector and editable device counts; selecting `family_home` exposed all
  11 compatible benign activities. The temporary server was stopped after this check.

### Historical data and live UI

- Fingerprinted **1,462 pre-existing files** under `data/` before the isolated API
  generation and compared them afterward: **0 changed, 0 added, 0 missing**. The
  active `.studio-server.lock` runtime sidecar was excluded from both fingerprints;
  no dataset or assignment files were excluded.
- The final server creates a one-byte `.studio-server.lock` sidecar in its configured
  output root to prevent a second server from sharing that root. It is not inside a
  dataset and is not included in dataset manifests or exports.
- The existing Studio datasets remain hash-verified and downloadable:
  - `studio-20261126T085657Z-a1c6228d`: 1 run, 250 packets.
  - `studio-20261126T090541Z-9fec8393`: 5 runs, 6,000 packets.
- The documented server command is
  `python -m src.cli studio --host 127.0.0.1 --port 8766`. The live process is the
  same CLI on `127.0.0.1:8766` with its default output root made explicit as
  `data/simulation_studio`; `/api/health` returned HTTP 200 with
  `{"status":"ready","local_only":true}`. The browser displayed both existing
  datasets and the five-run dataset’s “Bundle integrity: verified” status.
- Homepage, favicon, CSS, JavaScript, health and dashboard endpoints returned HTTP
  200. Health returned `{"status":"ready","local_only":true}`.

## Remaining limitations

- Traffic and attack patterns are synthetic development data, not representative
  real-world traffic or real attacks. TCP traces do not model a complete operating
  system TCP stack.
- Interactive datasets are not leakage-safe train/validation/test data. The Studio
  intentionally does not train or evaluate models.
- One job runs at a time. Progress is reported at run boundaries; the simulator does
  not expose packet-level progress. There is no in-page cancel control; stopping the
  server marks unfinished work failed on shutdown/restart and preserves partial files.
- The Home Wi-Fi catalog is a bounded synthetic MVP, not a realistic 802.11 stack.
  Its router/radio telemetry is generated metadata and estimated values; PCAPs are
  Ethernet/IP, not 802.11 captures. The UI was exercised for mode switching and
  catalog rendering; browser developer-console diagnostics were not separately
  collected.
- Scapy emits a “No libpcap provider available” warning in this environment. It does
  not prevent local PCAP generation or dashboard operation; the independent PCAP
  reader also warned that it used a Raw-packet fallback for the link type, while
  successfully reading and counting all 250 packets. No live capture is used.

## Start and use

From the project root, run:

```powershell
python -m src.cli studio --host 127.0.0.1 --port 8766
```

Open `http://127.0.0.1:8766/`. Select topology groups and traffic profiles (use
Ctrl+click for multiple selections), choose a template set and benign applications,
select synthetic attack patterns, set the seed/run count/packet limit, then start the
simulation. Run count must cover every selected topology/profile pairing; limits are
1–16 runs and 40–5,000 packets per run, subject to the selected templates’ packet
budgets.

After completion, use **Inspect** to review configuration, distributions, integrity,
run-level representation counts and files. Use **Export** or **Download dataset ZIP**
to export the verified bundle. Outputs are created in a new directory under
`data/simulation_studio/`; existing dataset directories are not overwritten. Stop the
server with Ctrl+C. Run all tests with `python -m pytest -q`.

## Final Home Wi-Fi correction and fresh smoke verification

The earlier audited Home Wi-Fi bundle was configured with `packet_limit: 250`; its
stored metadata did not support the claim that the backend had received 500. No
250-packet clamp was present in the current request path. The current dashboard
submission was independently captured with `packet_limit: 500`, and the API response,
dataset configuration, run metadata, UI completion message and PCAP all reported 500.
The UI now displays the actual generated count and reports a mismatch instead of
showing success if actual and requested totals differ.

### Changes in this follow-up

- Home device catalogs now declare a primary activity. Runs cover every configured
  household device that supports at least one selected benign activity, using its
  primary activity where available. Packet-budget validation includes this coverage.
- DNS packet counts are derived from the serialized PCAP and reconciled with DNS event
  and telemetry counts. Odd one-packet leftovers cannot create a partial DNS-only
  exchange; DNS-only benign budgets round down by one packet when needed.
- DHCP lease telemetry explicitly states that it is synthetic and is not a DHCP
  packet. Actual DHCP packet counts are separately validated against the PCAP.
- Home graph nodes include a metadata-sourced router/gateway row when its IP is not an
  observed packet endpoint. It has zero packet/degree values and adds no graph edge.
- Home packet features include source/destination Ethernet MAC addresses as provenance,
  not model features. Graph-node attack-family aggregates are classified as labels.
- Home packet and graph schema versions were advanced to 1.3. The UI displays simulator
  version 2.4.

Files changed: `configs/home_wifi.yaml`, `src/simulation/home_wifi.py`,
`src/simulation/engine.py`, `src/studio.py`, `src/features/packet_features.py`,
`src/features/graph_features.py`, `src/datasets/freshness.py`, `src/web/app.js`,
`src/web/index.html`, `tests/test_home_wifi.py`, `tests/test_studio.py`, and `README.md`.

### Fresh browser-to-dataset run

- New isolated output root:
  `data/home_wifi_smoke_v1_20261126T113528Z/`
- Dataset/run:
  `studio-20261126T113632Z-8aab0a0f` /
  `studio-20261126T113632Z-8aab0a0f-run-001`
- The browser submitted one run, 500 packets, seed `2026112613`, `family_home`,
  `mixed_household`, all 11 benign applications and all six synthetic attack families.
  The captured POST body contained `packet_limit: 500`.
- UI state: completed, 100%; job log reported 500 packets and 101 flows. Dataset
  inspection reported verified bundle integrity, benign 350 / malicious 150, the
  selected configuration, and all representation row counts.
- PCAP, packet ground truth and packet feature CSV each contain 500 records. Packet
  indices are exactly `0..499`, once each; event ground truth contains 88 events.
  All six attack families are present: abnormal packet size 27, connection spike 15,
  DoS burst 44, failed auth 17, port scan 16, UDP anomaly 31 packets. The values are
  synthetic-pattern counts, not real-world attack metrics.
- All 11 selected benign activities are present. All 12 configured household devices
  have benign packet coverage. Per-activity transport, service port and payload
  signatures match their configured templates.
- DNS: 14 PCAP packets (7 queries, 7 responses), matched to 7 DNS events. DHCP: 0
  DHCP packets in the PCAP; 12 explicitly synthetic lease telemetry records.
- Representations: packet 500 rows; flow 101; temporal 350; host 22; graph edges 72;
  graph nodes 23. The 23 graph nodes include the 22 packet-observed IP endpoints and
  one metadata-only gateway node; the gateway has zero traffic and no incident edge.
  All six CSVs and their manifests are present. MAC features matched the PCAP and were
  classified as provenance.
- The dataset manifest lists 17 files; each path, size and SHA-256 matched. The ZIP
  contains 18 members (17 listed artifacts plus the dataset manifest), passed CRC
  validation, and each archived artifact matched its manifest hash. ZIP size: 112,507
  bytes. Dataset-manifest SHA-256:
  `2f91291818906cd794ddda82a6b7b6fec785ca7dc1d647f725ff01e4b8626c4b`.
  PCAP SHA-256:
  `57375600f45e252ce535b66f4553e7845f64e9b9838bee260b6624679078f16a`.
- `/api/health` returned HTTP 200 with `{"status":"ready","local_only":true}`.
  The browser loaded Home options and dataset inspection without console or page errors.

### Final tests and preservation

`python -m pytest -q` — **40 passed, 0 failed**. Two Scapy DNS-field deprecation
warnings remain. Focused Home Wi-Fi and packet-limit regression tests passed as well.
The representation validator also accepts the prior Home schema 1.2 manifests while
new generation uses schema 1.3; its regression test passed. The validator passed on
all three existing Studio dataset directories, including the older Home Wi-Fi bundle.
The existing datasets `studio-20261126T085657Z-a1c6228d`,
`studio-20261126T090541Z-9fec8393`, and
`studio-20261126T111801Z-e8630134` each matched all file sizes and SHA-256 values in
their stored manifests. The smoke run used a separate output root. No historical data,
frozen assignments, ML models or 225-run dataset were modified or generated.

Remaining limitations: PCAPs are generated Ethernet/IP, not captured 802.11; Wi-Fi
radio values and DHCP lease records are synthetic telemetry, and no DHCP packets are
emitted. The six attack families remain bounded synthetic patterns. A Scapy warning
indicates that libpcap is unavailable, but offline PCAP writing and reading succeeded.
