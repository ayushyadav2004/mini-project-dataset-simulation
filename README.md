# Intelligent Network Anomaly Detection Digital Twin

This project provides a reproducible, portable synthetic network-traffic digital twin
and NIDS research pipeline. It generates bounded benign sessions and synthetic
attack-pattern traffic into PCAP files, extracts packet, flow, temporal, host, and graph
representations, and creates leakage-safe run-separated datasets.

## Quick start

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m src.cli check
python -m src.cli simulate --runs 3 --seed 42
python -m src.cli build-dataset
python -m src.cli train
python -m src.cli evaluate
python -m src.cli smoke
```

Generate the Phase 2 v2 16-run development dataset (10/3/3 run split) in a new isolated
output directory. The command refuses to overwrite a non-empty output root:

```powershell
python -m src.cli phase2 --data-root data/phase2_development_v2 --seed-start 2026112700 --packet-limit 1200
```

The Phase 2 command refuses to overwrite a non-empty output root. It does not train
models. The simulation uses only private simulated addresses and never transmits packets
over a network. All attack-pattern labels describe synthetic behaviors, not real-world
attacks or traffic prevalence. Scapy TCP sessions do not model a complete operating
system TCP stack.

## Simulation Studio

Start the local dashboard from the project root:

```powershell
python -m src.cli studio --host 127.0.0.1 --port 8766
```

Open `http://127.0.0.1:8766` in a browser. The service binds to loopback only; it does
not expose shell commands or transmit generated traffic. Stop it with `Ctrl+C`.

The Studio uses the existing topology, profile, template, simulation, and feature
extraction code. Each submitted job writes to a new directory under
`data/simulation_studio/` named with a UTC timestamp and unique suffix. Existing
directories are never replaced. Configuration is bounded to 1–16 runs and 40–5,000
packets per run. Completed outputs include PCAPs, packet/event ground truth, packet,
flow, temporal, host, graph-edge and graph-node CSVs, source fingerprints, and a
dataset manifest. Every run checks packet/ground-truth alignment, selected application
and attack-family coverage, flow reconciliation, representation rows, and source
freshness before completion. Bundle hashes are rechecked before downloads and ZIP
exports; corrupt or incomplete bundles cannot be exported. A restart marks queued or
running jobs as failed while preserving their partial files. Studio output roots inside
historical dataset directories are rejected.

### Home Wi-Fi simulation mode

The Studio also provides an additive **Home Wi-Fi network simulation** mode; the
existing standard mode remains available. Choose a household preset (small, family or
IoT-heavy), edit its device counts (1–16 clients total), select one or more compatible
home traffic profiles and benign activities, and choose any subset of the six bounded
synthetic attack-pattern families. The API validates device counts, activity support,
packet budgets and every selected household/profile pairing before starting a job.

The home catalog models household devices, stable simulated MAC/IP identities, DHCP
leases, DNS, HTTP-like browsing, streaming, gaming, conferencing, synthetic file
transfer, social activity, and IoT/camera/speaker traffic. Home runs add
`telemetry/*_home_network.jsonl` with explicitly synthetic association, DHCP, router,
NAT, RSSI/SNR estimate and retransmission estimate records. These estimates are not
observed radio measurements; PCAPs contain generated Ethernet/IP packets, not captured
802.11 frames. External service endpoints use RFC 5737 documentation ranges. No
packets are transmitted. Home-specific packet, flow, temporal, host and graph features
include device type/role and synthetic radio estimates; device identifiers and activity
provenance are classified separately from model features in the representation
manifests.

Home runs use each device type's configured primary activity when the selected benign
applications support it, and ensure supported household devices receive benign traffic.
Packet-level Ethernet MAC addresses are retained as provenance, not model features. The
graph includes a metadata-only gateway node when the gateway IP is not a packet endpoint;
it has no invented communication edges. DHCP lease records are explicitly synthetic
telemetry, not DHCP packets. DNS query/response counts are derived from the serialized
PCAP and checked against event and telemetry summaries. Device coverage increases the
minimum benign packet budget for Home runs.

The Home Wi-Fi mode has its own `home_synthetic_v1` template set and
`configs/home_wifi.yaml` catalog. It does not alter historical data or the frozen
research assignments. Interactive home runs remain development artifacts and are not
leakage-safe evaluation datasets.

Interactive Studio datasets are development artifacts. They are not assigned
leakage-safe train/validation/test partitions and are not final research evidence.
The Studio does not train or evaluate models.

Run the Studio API and end-to-end generation tests with:

```powershell
python -m pytest -q tests/test_studio.py
```

Test Home Wi-Fi generation, its representations and API workflow with:

```powershell
python -m pytest -q tests/test_home_wifi.py tests/test_studio.py
```

Run the complete project test suite with:

```powershell
python -m pytest -q
```

