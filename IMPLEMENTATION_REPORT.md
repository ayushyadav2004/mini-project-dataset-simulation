# Phase 2 Joint Topology/Profile Pilot — Implementation Report

## Outcome

**Phase C pilot: PASS.** The pilot-only matrix completed with 12 runs (12 crossed cells), 1,200 packets per run, and all seven closed-set labels at packet and flow levels in every cell. All five representation families were extracted and validated. No model was trained, no adaptive evidence acquisition was added, and the full 225-run dataset was not generated.

The pilot architecture is ready for a separately approved full-scale generation. This pilot is not research-scale evidence and does not establish model or anomaly-detection performance.

## Files changed

- `configs/topology_profile_groups.yaml` — topology/profile catalogs; corrected structural duplicates T11 and T13.
- `configs/scenario_templates.yaml` — distinct synthetic application and attack-pattern recipes for template sets A/B/C.
- `configs/phase2_topology_profile_pilot.yaml` — frozen 2×2-per-split pilot matrix and resource limits.
- `src/simulation/signatures.py` — stable identifiers and versioned exact/normalized trace signatures.
- `src/simulation/experiment.py` — catalog distinctness checks, topology resolution, deterministic assignment and separation validation.
- `src/simulation/engine.py` — topology/profile/template-aware generation, deterministic coverage, provenance, and signatures.
- `src/features/packet_features.py` — packet-level template identifiers classified as provenance.
- `src/features/grouped_export.py` — split-local CSV exports and manifests with explicit provenance classification.
- `src/phase2_topology_profile.py` — pilot runner, fail-closed validations, and historical-dataset fingerprints.
- `src/cli.py` — `phase2-topology-profile-pilot` command.
- `tests/test_topology_profile_pilot.py` — catalog, signature, and grouped-run coverage tests.

## Design and safeguards implemented

- Resolved topology groups contain private simulated endpoints and distinct client/service graphs. Catalog validation rejects groups that differ only by address or ID.
- Traffic profiles vary benign activity proportions, synthetic-family weights, and interarrival ranges. Template sets A/B/C vary safe DNS, HTTP/FTP-like, TCP-status, and synthetic attack-pattern recipes; profile/template catalogs are fingerprinted.
- The pilot crosses two topology groups with two traffic-profile groups in each of train, validation, and test: four cells per split, 12 runs total, one deterministic seed per cell. No topology or traffic-profile group ID crosses splits.
- Template-set, template-family, scenario-template, cell, group, configuration, and run identifiers are provenance only. Feature manifests classify split/group identifiers as provenance, not model input features. Trace signatures are stored with ground truth and excluded from features.
- Class coverage is deterministic for grouped runs. Each run contains benign traffic and all six clearly synthetic attack-pattern families. Scenario packet counts are complete template sizes; generation fails rather than silently dropping a required family or emitting a partial attack template.
- Runs are assigned to a single split before capture generation. Flow, temporal, host, and graph aggregation is run-local, so mixed-scenario 5-tuple flows remain wholly within that run’s split. Existing mixed-label flow policy and test coverage are retained.
- Exact signatures hash ordered serialized packet bytes read from the PCAP. Normalized signatures use the documented direction, protocol, packet/IP/payload sizes, TCP flags, service class, destination-port rank, DNS qtype, payload hash, and quantized interarrival fields. Labels and provenance are not signature inputs.
- Assignment and output manifests are versioned and hash-linked. Output generation refuses an existing target root. Historical datasets are fingerprinted before and after generation.

## Pilot evidence

Command:

```powershell
python -m src.cli phase2-topology-profile-pilot
```

Result: **12 runs; 12 cells; 14,400 packets; 2,035,524 PCAP bytes; 35.22 seconds** total generation and extraction time on this environment.

| Split | Runs | Topology groups | Profile groups | Template set | Packet rows | Flow rows | Temporal rows | Host rows | Graph edges | Graph nodes |
|---|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|
| Train | 4 | 2 | 2 | A | 4,800 | 1,272 | 295 | 26 | 48 | 26 |
| Validation | 4 | 2 | 2 | B | 4,800 | 1,218 | 481 | 26 | 48 | 26 |
| Test | 4 | 2 | 2 | C | 4,800 | 1,137 | 624 | 26 | 44 | 26 |

Packet family counts:

| Split | Benign | Port scan | DoS-like burst | Failed auth | Connection spike | UDP anomaly | Abnormal packet size |
|---|---:|---:|---:|---:|---:|---:|---:|
| Train | 3,312 | 399 | 300 | 235 | 160 | 210 | 184 |
| Validation | 3,312 | 360 | 306 | 234 | 276 | 132 | 180 |
| Test | 3,312 | 333 | 224 | 259 | 264 | 168 | 240 |

All 12 cells had the seven required labels at both packet and flow levels. Each run had exactly 1,200 PCAP packets and 1,200 packet-truth links. Across the pilot, flow `packet_count` values reconcile to 14,400 packets (3,627 flow records).

Scenario-trace signature checks found **zero cross-split overlaps** for both signature types:

| Signature | Train/validation | Train/test | Validation/test |
|---|---:|---:|---:|
| Exact | 0 | 0 | 0 |
| Normalized | 0 | 0 | 0 |

Exact scenario signatures were not unique within train (64 repeats) or test (78 repeats); normalized signatures had one within-train repeat. These are within-partition trace repetitions, not cross-split leakage or copied run files. Cross-partition separation is the protected condition; repeated patterns within a partition remain a dependence limitation.

Feature manifests classify the split and group identifiers as provenance, and the checks confirmed none were listed as model features. Split outputs are under `data/phase2_topology_profile_v1/processed/splits/{train,validation,test}/`; the frozen assignments are in `data/phase2_topology_profile_v1/metadata/split_assignment_manifest.json` with SHA-256 `21bd6564a6cd71e372b0af4a00e0dc6882dc7a02d4bd21567c060f7f60282dc3`.

Historical dataset tree fingerprints before/after matched:

- `data/phase2_development_final/`: 261 files, 17,458,364 bytes, SHA-256 `0c21ac645c9aa58619de7f8a895189ed1c7f00030eba37c6c80ad904891faadc`.
- `data/phase2_development_v2/`: 261 files, 17,420,987 bytes, SHA-256 `1681e2110181ca62180da454c4411bed1b8b8ef7145bfe89215a6bedd899b5a4`.

## Tests and verification

- Focused simulator/representation/mixed-flow tests:
  `python -m pytest -q tests/test_topology_profile_pilot.py tests/test_simulation.py tests/test_phase2_representations.py tests/test_timeout_and_mixed_labels.py`
  — **15 passed**.
- Complete suite:
  `python -m pytest -q`
  — **27 passed**.
- An isolated end-to-end run of the pilot runner completed before writing to the approved output root. It also reported zero cross-split scenario-signature overlaps and unchanged historical datasets.
- Repeating a grouped run with the same assignment and seed produced byte-identical PCAP and event-truth files.
- After generation, independent checks re-read the assignment manifest, all 12 PCAPs, packet/event ground truth, all split outputs and manifests; verified assignment separation, all seven labels, row counts, source/output hashes, and feature/provenance classification.
- No dependencies were installed. Scapy printed `WARNING: No libpcap provider available`; portable PCAP read/write and the tests completed successfully.

## Limitations and remaining issues

- The pilot uses two groups per dimension and one seed per cell. The approved full design requires five topology groups and five profile groups per split, 25 cells per split, three seeds per cell, and 225 runs. None of those full-scale runs were generated here.
- Template sets A/B/C are intentionally separated by partition, so template-set effects are aligned with the partition. The crossed topology/profile cells reduce topology/profile confounding within each partition, but this pilot cannot estimate template-set effects independently of partition.
- Repeated scenario signatures within train/test indicate that packet/event counts are not independent sample counts. Any later evaluation must report run/cell-level uncertainty and preserve the group split.
- Scapy traces remain synthetic approximations and do not reproduce full operating-system TCP-stack behavior. Synthetic attack-pattern names describe simulator behaviors only; they are not claims about real-world attacks.
- Output manifests and provenance support leakage-safe preparation, but no baseline classifier, anomaly detector, preprocessing protocol, threshold selection, or test-set protection workflow has been exercised because training was expressly out of scope.
- Runtime and PCAP size are pilot observations only. Linear extrapolation to 225 runs is roughly 11 minutes and 38 MB of PCAP data on this environment, excluding later audit/analysis and filesystem overhead; benchmark again before scaling.

## Readiness

**Pilot architecture: ready for a separately approved full-scale generation step.** The pilot meets the Phase C checks and keeps historical data unchanged. **Dataset/research readiness: not established.** Do not treat this pilot as final evidence or train/tune on the test split without a separately frozen evaluation protocol.
