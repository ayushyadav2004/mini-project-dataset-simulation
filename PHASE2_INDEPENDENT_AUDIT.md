# Phase 2 Independent Dataset Audit

## Overall status: FAIL

The final bundle is internally consistent for packet-to-flow membership, source and output fingerprints, run-level split separation, and most recomputed aggregates. It is **not ready for an unbiased packet-level baseline**: `relative_time` is an approved packet model feature and perfectly separates benign from malicious packets in every run. The host-scope temporal `unique_peers` feature is also wrong in every host-window row.

This audit covers only [`data/phase2_development_final/`](data/phase2_development_final/). Intermediate development directories were not used. No data was regenerated, no model was trained, and no tests were run. The only file created by this audit is this report.

## Scope and method

Read-only checks used the final bundle's benchmark and dataset reports, all representation CSVs and manifests, per-run PCAPs, packet/event ground truth, and the relevant feature-schema and extraction code. Checks used Python with pandas, hashlib, JSON/CSV readers, and Scapy `PcapReader`; packet/flow IDs and flow, temporal, host, and graph aggregates were independently recomputed from the PCAP-derived packet records. Hashes, file sizes, row counts, schemas, nulls, duplicates, finite/range constraints, links, and cross-split run and tuple overlap were checked.

Representative commands (run from the project root in Windows PowerShell; audit scripts were supplied inline to `python -` and performed reads only):

```powershell
Set-Location <project-root>
$env:PYTHONDONTWRITEBYTECODE = '1'
python -   # inline read-only audit using pandas, hashlib, json, and scapy.PcapReader
```

No `pytest`, simulator, exporter, or training command was run during this audit. Scapy printed `WARNING: No libpcap provider available`; offline PCAP reading completed.

## Bundle and representation integrity

[`phase2_benchmark.json`](data/phase2_development_final/metadata/phase2_benchmark.json) records 16 distinct seeds and 1,200 packets per run: **19,200 packets**, 3,582 scenario events, and 4,416 flow records. The total PCAP size is **3,034,398 bytes**. Every packet index appears exactly once in packet ground truth and exactly once in flow membership. The 4,416 flow IDs and packet directions independently recomputed from the PCAPs matched packet ground truth and packet-feature rows with **zero mismatches**. Packet-level PCAP fields, event packet counts/times/flow IDs, and flow counts, byte totals, directions, sizes, rates, flags, protocol ratios, labels, families, and scenario lists also reconciled with **zero mismatches**.

The representation counts below are totals over the 16 per-run outputs. Required and declared schema columns matched; no duplicate full rows or non-finite numeric values were found. Numeric counts/bytes, ratios, addresses, ports, and window dimensions passed the applicable validity checks.

| Representation | Schema | Rows | Columns | Null cells / interpretation |
|---|---:|---:|---:|---|
| Packet | 1.0 | 19,200 | 29 | 17,820 `dns_qname` blanks; mostly non-DNS packets. Of these, 272 UDP packets have DNS-header fields but no question, all in synthetic `dos_burst` scenarios. |
| Flow | 2.0 | 4,416 | 30 | 0 |
| Temporal | 1.0 | 1,238 | 19 | 176 blank `host_ip` values on global-scope windows |
| Host | 1.0 | 112 | 14 | 0 |
| Graph edges | 1.0 | 384 | 15 | 0 |
| Graph nodes | 1.0 | 112 | 12 | 0 |

Packet `dns_id`, `dns_qr`, and `dns_rcode` use `-1` for non-DNS records (17,548 occurrences per field); the remaining qname blanks are the 272 question-less UDP/DOS-burst packets. These are structured cases, not arbitrary missingness, but consumers should not treat the sentinel as a genuine DNS value. DNS names present in the records use reserved `.test.` names.

All six representations have 16 manifests each (96 total): flow schema 2.0; packet, temporal, host, graph-edge, and graph-node schemas 1.0. Manifest source PCAP/metadata/ground-truth fingerprints and output fingerprints, sizes, and row counts matched the files with **zero mismatches**. The first run's PCAP is 190,111 bytes with SHA-256 `65bba91c87c1bc2de053651034ae4cb921b6b1634930a83bfc37aa77adad60f0`; its flow manifest records the same size, hash, and 310 rows. A stale or changed output would not match the recorded output hash. Manifest paths are cwd-relative, so tools that validate them must resolve paths from the project root.

The final split CSV fingerprints in [`phase2_dataset_report.json`](data/phase2_development_final/metadata/phase2_dataset_report.json) matched the actual files:

| Split CSV | Rows | Bytes | SHA-256 |
|---|---:|---:|---|
| [`train.csv`](data/phase2_development_final/datasets/train.csv) | 2,827 | 855,478 | `8e1e55d41b103133f141e60b730b4084cd603dd97a27076b1368c5fb2feee46c` |
| [`validation.csv`](data/phase2_development_final/datasets/validation.csv) | 802 | 245,296 | `e6442cb96c3ca60e6549906999c87aa6051f0bb0f97b52bf133953c9ff0a326b` |
| [`test.csv`](data/phase2_development_final/datasets/test.csv) | 787 | 242,169 | `79b4dba1d26d59727bb7bcb8e078d7335985df9554fcc4756fa0ce358c4bbf03` |

## Reconciliation and feature correctness

- **Packet/flow:** each of the 19,200 PCAP packets maps once to its expected flow instance and direction. Flow membership packet indexes, counts, bytes, directions, packet-size statistics, rates, inter-arrival values, TCP flag counts, UDP ratios, port diversity, labels, and provenance were recomputed and matched.
- **Temporal:** one-second windows use the observed half-open `[window_start, window_end)` boundaries; only populated windows are emitted. Packet totals, bytes, protocol totals, endpoint/port counts, label counts, families, and scenarios reconciled. The one confirmed defect is described below.
- **Host:** sent/received packet and byte totals, peer and port counts, protocol counts, label counts, and family/scenario provenance all matched independent recomputation.
- **Graph:** directed edge packet/byte/flow totals, timestamps, protocol/family/scenario labels, and reciprocal-edge flags matched. Node degree, packet/byte totals, peer counts, and label/family summaries also matched.

### Confirmed temporal defect

In all **1,062 of 1,062 host-scope temporal rows**, `unique_peers` counts the host itself. Each value is one greater than the count of distinct *other* hosts communicating with that host in the window. The global-scope count, which is the number of distinct endpoint addresses in the window, reconciles. `unique_peers` is listed as a temporal model feature, so host-scope temporal consumers receive an incorrect feature. See [`temporal_features.py`](src/features/temporal_features.py).

## Labels, provenance, and leakage

The full CSVs intentionally carry labels and provenance beside features. The flow training code uses the 15-column `MODEL_COLUMNS` allowlist in [`schemas.py`](src/features/schemas.py), and [`train.py`](src/models/train.py) selects that allowlist rather than all CSV columns. That separation is useful, but it does not make every representation safe for arbitrary all-column modeling.

| Finding | Status | Evidence and consequence |
|---|---|---|
| Packet `relative_time` is a model feature | **Critical confirmed leakage** | It is in the packet manifest's feature whitelist. In each of 16 runs, packet indexes 0–839 are benign and 840–1199 malicious; the last benign `relative_time` is strictly earlier than the first malicious value (gap range 0.00344–0.01473 seconds). A single threshold on `relative_time` separates the packet labels perfectly (AUC 1.0 by pairwise ordering); this is an analytical check, not a trained model. |
| Explicit label/provenance fields in representation CSVs | **High-risk if all columns are used; otherwise expected** | `label`, `attack_family`, family/label count aggregates, and `scenario_id` are stored in the exports. Scenario IDs contain the label text. Temporal, host, and graph outputs also include direct label aggregates. These belong outside model inputs; their declared label/provenance lists must be honored. |
| Unclassified columns in manifests | **Confirmed schema/documentation risk** | Columns not assigned to a manifest feature/label/provenance list include packet `timestamp`, `src_ip`, `dst_ip`, `dns_id`, `dns_qname`; flow forward/reverse counts and bytes, `protocol`, `timestamp`; temporal window duration/start/end; graph-edge timestamps/protocols; and graph-node `unique_peers`. Most are raw context or metadata, but all-column consumers cannot infer their safe role from the manifest. In particular, timestamps and identifiers require explicit exclusion or classification. |
| Synthetic DNS fields on question-less bursts | **Potential feature-quality risk** | 272 UDP/DOS-burst records have parsed DNS header values but no query name. They are consistent with synthetic traffic to port 53, but should not be interpreted as valid DNS request/response semantics without additional validation. |

The packet timing order is consistent in every run, not just correlated with the target. Therefore packet-level classification using the declared packet feature set is invalid until this leakage is removed or the scenario timeline is interleaved and the packet features are re-extracted.

## Split separation, class balance, and coverage

The 10/3/3 split is disjoint by `simulation_run_id`; no run IDs overlap. The run IDs use independent seeds. Every split contains all six synthetic attack families. The table gives flow-row class counts, packet labels, and family counts. Family columns are **flow rows**; packet family counts are summarized just below.

| Split | Runs | Flow rows: benign / malicious | Malicious flow rate | Packets: benign / malicious | Flow rows by family (abnormal size / connection spike / DoS burst / failed auth / port scan / UDP anomaly) |
|---|---:|---:|---:|---:|---|
| Train | 10 | 1,694 / 1,133 | 40.08% | 8,400 / 3,600 | 107 / 87 / 90 / 79 / 682 / 88 |
| Validation | 3 | 506 / 296 | 36.91% | 2,520 / 1,080 | 22 / 22 / 34 / 34 / 158 / 26 |
| Test | 3 | 506 / 281 | 35.71% | 2,520 / 1,080 | 27 / 31 / 29 / 35 / 139 / 20 |

Packet-level pattern counts (abnormal size / connection spike / DoS burst / failed auth / port scan / UDP anomaly) are train **667 / 567 / 585 / 529 / 682 / 570**, validation **146 / 141 / 231 / 222 / 158 / 182**, and test **184 / 208 / 203 / 216 / 139 / 130**. The fixed 70/30 benign/malicious packet mix is a simulator setting, not a claim about real-world prevalence.

The largest absolute standardized mean difference across the 15 approved flow features is **0.165** (mean inter-arrival time, test vs. train); the next largest is **0.156** (packet rate, test vs. train). No large mean shift was found by the usual 0.2 screening threshold. The flow malicious rate shifts by 4.37 percentage points between train and test, and attack-family mix also varies: port-scan flows are 60.2% of malicious train flows versus 49.5% of malicious test flows. Small validation/test sizes and only three independent runs per split make these estimates noisy.

Simulation-run separation does **not** make the network tuples disjoint. The split CSVs contain 2,082 unique canonical tuples in train and 732 in each held-out split. Shared tuple counts are train/validation **389** (53.1% of validation tuples), train/test **394** (53.8% of test tuples), and validation/test **194** (26.5% of test tuples). This is an acceptable exploratory split by the approved run-level rule, but not a test of generalization to unseen endpoints/topologies.

## Suitability for experiments

- **Flow classification:** Suitable only as an exploratory synthetic baseline when using exactly the 15 approved `MODEL_COLUMNS` and target `label`, not every CSV column. The existing training path uses that allowlist. No model was trained or evaluated in this audit. Flow outcomes still measure recognition of these simulator patterns, not real network attacks.
- **Packet classification:** **Not suitable** with the current approved packet feature list because `relative_time` gives perfect label separation.
- **Temporal/host/graph experiments:** Can support exploratory development after applying explicit feature/label/provenance allowlists. Do not use host-scope temporal `unique_peers` until its semantics are corrected and the representation is re-extracted. These representations do not have separate published train/validation/test CSVs; they must be split by run ID, never by row.
- **Anomaly detection:** A benign-only training subset can be formed from training runs, but the result would remain an initial synthetic experiment with limited independent test runs and known, repeated topologies/pattern families. It is not evidence of deployment or research performance.

The dataset report itself labels this bundle `initial-development-data-not-final-research-evidence`; that limitation is appropriate. The 40-record validation/test-set sufficiency concern from the earlier smoke dataset does not apply to these flow tables: they contain 802 and 787 rows respectively, but the effective independent sample is only three runs per split, so they are still insufficient for strong research claims.

## Critical issues

1. **Perfect packet-level target leakage through `relative_time`**, which is formally included in the packet feature allowlist.
2. **Incorrect host-window `unique_peers`**, wrong by +1 in every host-scope temporal row.

## Non-critical issues and limitations

1. Several CSV columns are not classified as model features, labels, or provenance in their manifests; all-column model pipelines are unsafe.
2. A small set of synthetic UDP/DOS-burst packets has DNS-header fields but no DNS question; DNS feature semantics should distinguish these from valid queries.
3. Repeated canonical tuples across run-level splits limit unseen-endpoint generalization; only three runs are held out for validation and test.
4. The fixed 70/30 packet label mix, synthetic attack patterns, Scapy TCP approximation, reserved private endpoints, and limited run count make the dataset development-only.
5. Manifest paths are relative to the project root and may not resolve correctly from other working directories.

## Exact recommended next step

**Block packet and multi-representation baseline experiments until the data-generation schedule no longer orders all benign packets before all malicious packets, remove `relative_time` from the packet model-feature allowlist (or otherwise make it label-independent), and correct host-scope temporal peer counting. Then re-extract into a new versioned output directory, regenerate manifests, and rerun this audit before training.** Keep any subsequent baseline flow-only and restricted to the approved flow allowlist until the repaired dataset passes.
