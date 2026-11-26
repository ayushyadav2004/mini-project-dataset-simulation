# Phase C Joint Topology/Profile Pilot Audit

**Scope:** Read-only audit of `data/phase2_topology_profile_v1/`, its frozen assignment manifest, source configuration, and the recorded historical-dataset fingerprints. No data, code, configuration, manifest, or existing report was changed; no captures were generated and no models were trained.

## Summary

| Audit area | Status | Finding |
|---|---|---|
| A. Signature occurrences | **FAIL — reporting gap** | Recomputed signatures have no cross-split overlap. Exact repeats are 64 train, **44 validation**, and 78 test; the prior report omitted validation. |
| B. Group assignment | **PASS** | Two distinct topology groups and two distinct profile groups per split; four crossed cells per split; no group/config fingerprint crosses partitions. |
| C. Template separation | **FAIL** | Attack variants are represented, but benign template recipes are not passed to the generator. All benign event records use one generic template ID per partition, not the five configured application templates. |
| D. Reproducibility and integrity | **PASS** | Assignment hash, all 90 output manifests, classification, source hashes, and historical tree fingerprints verified. |

**Recommendation: 2. Ready only after specified corrections.** Do not generate the full 225-run dataset yet. The pilot has no observed cross-split signature leakage, but the benign-template implementation and provenance defect means the claimed template holdout is not fully realized.

## A. Within-split signature repetitions

I grouped packets by `scenario_id` from each packet-truth file, re-read each PCAP with Scapy, and recomputed both signatures using the versioned functions in [`src/simulation/signatures.py`](../src/simulation/signatures.py). Every recomputed signature matched its event-truth value. Signature keys below count scenario traces, not packets or feature rows.

| Split | Scenario traces | Distinct exact hashes | Exact hashes occurring twice | Occurrences in those groups | Excess occurrences beyond first | Distinct normalized hashes | Normalized hashes occurring twice |
|---|---:|---:|---:|---:|---:|---:|---:|
| Train | 930 | 866 | 64 | 128 | 64 | 929 | 1 |
| Validation | 903 | 859 | 44 | 88 | 44 | 903 | 0 |
| Test | 841 | 763 | 78 | 156 | 78 | 841 | 0 |

Each repeated exact hash occurs **exactly twice**. Thus, the previously reported 64 train and 78 test “repeats” are excess occurrences beyond the first; in this dataset they also equal the number of repeated hash groups because each group has two occurrences. The validation partition has 44 additional repeated exact hashes that were not reported previously. Overall, 186 exact hashes occur twice (372 event records, 186 excess records); one normalized hash occurs twice (two records, one excess).

The exact repeats are between different runs and cells sharing a topology and a partition’s template set, with the profile group changing. Family breakdown and affected run/cell pairs:

| Split; run pair | Topology; profile groups; affected cell IDs | Repeated exact hashes by family (each hash occurs twice) |
|---|---|---|
| Train: `pilot-train-001` / `pilot-train-002` | T01; P01/P02; `experiment-cell-f44df1e7ca2fa92282de` / `experiment-cell-e5bf2b19905c521a6e39` | 23 benign; 1 abnormal-packet-size; 1 connection-spike; 1 DoS-burst; 2 failed-auth; 1 port-scan = **29** |
| Train: `pilot-train-003` / `pilot-train-004` | T02; P01/P02; `experiment-cell-f38073b08f645787f110` / `experiment-cell-11e5d39049a2d8bb97ea` | 31 benign; 3 DoS-burst; 1 failed-auth = **35** |
| Validation: `pilot-validation-005` / `pilot-validation-006` | T06; P06/P07; `experiment-cell-345159bc28b052a3d450` / `experiment-cell-ed8c84e470c7ff053a9b` | 20 benign; 1 port-scan = **21** |
| Validation: `pilot-validation-007` / `pilot-validation-008` | T07; P06/P07; `experiment-cell-4f535024856974e428ab` / `experiment-cell-ffa97113f1ce614468fd` | 19 benign; 1 connection-spike; 1 DoS-burst; 2 port-scan = **23** |
| Test: `pilot-test-009` / `pilot-test-010` | T11; P11/P12; `experiment-cell-6b7816e68705aaaefd97` / `experiment-cell-ab74524bda2cf82404c4` | 45 benign; 1 abnormal-packet-size; 2 DoS-burst; 2 failed-auth; 2 port-scan = **52** |
| Test: `pilot-test-011` / `pilot-test-012` | T12; P11/P12; `experiment-cell-50c4819064109842988d` / `experiment-cell-ca4de044ebfa4f95c302` | 22 benign; 1 abnormal-packet-size; 1 connection-spike; 2 port-scan = **26** |

Traffic class totals among the repeated exact hashes are train 54 benign/10 malicious, validation 39/5, and test 67/11. Event metadata does not identify which benign application generated each “benign” scenario, so finer benign-family attribution is unavailable. Representative exact hashes include `1688639e…` (train abnormal-packet-size), `054848de…` (validation benign), and `3d1281a5…` (test benign). The full hashes and event records remain in the original event-truth files.

The single normalized repeat is hash `7fa7edfbe84bda6a34a2d00deeb519dd69f686a3f2db4fbfb50e1b69d9dd90e7`: two malicious `connection_spike` scenarios, `pilot-train-003-scenario-0218` (T02/P01) and `pilot-train-004-scenario-0182` (T02/P02). Their exact hashes differ (`ba0969cd…` and `709af6ec…`), so this is a normalization collision, not an exact trace repeat.

**Interpretation:** These are repeated scenario traces across runs, not copied captures. All 12 PCAP files have distinct SHA-256 values; no full-PCAP duplicates were found. No full exported feature rows are duplicated in any split representation. Model-feature vectors do repeat (for example, flow vectors occur in duplicate groups covering 403 train, 364 validation, and 333 test rows; temporal vectors cover 85, 169, and 272 rows respectively). Those are equal feature vectors, not duplicate full records or proof of duplicate traces. Packet feature vectors, graph-edge vectors, and graph-node vectors had no repeats; test host features had one repeated vector group of two rows.

The exact repeats are contained within each split and arise across profiles sharing the same topology/template set. This is consistent with reuse of scenario recipes and deterministic endpoint/session construction; it is **not cross-split leakage**. However, the benign repeats are compounded by the template-wiring defect in Audit C. The prior implementation report should be corrected in a future report revision to include the 44 validation repeats.

## B. Group assignment

The assignment manifest contains **12 distinct runs, 12 seeds, and 12 cells**:

| Split | Distinct topology groups/configurations | Distinct profile groups/configurations | Template set | Crossed cells |
|---|---:|---:|---|---:|
| Train | 2: T01, T02 | 2: P01, P02 | A | 4 |
| Validation | 2: T06, T07 | 2: P06, P07 | B | 4 |
| Test | 2: T11, T12 | 2: P11, P12 | C | 4 |

The resolved topology graphs are distinct within and across partitions, not just renamed addresses: client counts and client-to-service edge sets differ. The six selected profile configurations also differ in behavioral values, including benign ratios/weights, attack weights, and interarrival ranges. Counts and comparisons were recomputed from the frozen assignment values. No topology group ID, topology configuration fingerprint, profile group ID, profile configuration fingerprint, or template-set group ID overlaps across any split pair.

The fields named `topology_config_sha256` and `traffic_profile_config_sha256` are stable identifiers with 20 hexadecimal digest characters (80 bits), produced by `stable_identifier`; they are not full SHA-256 digests despite the field names. They are unique in this pilot. Consider correcting the naming or storing full digests before scaling.

**Status: PASS**, with the fingerprint naming limitation above.

## C. Template separation

The catalog recipes for A, B, and C are substantively different, and each set is assigned to only one split. The generated attack events carry six distinct attack-family IDs per set, and their configured recipe fields affect traces: scan stride/count, burst/auth/UDP payloads and counts, connection-spike count, and abnormal packet size/count.

However, benign template application **fails**:

- In [`src/simulation/engine.py`](../src/simulation/engine.py), `append_scenario` selects the template using its `family` argument. The benign call passes `"benign"` as that argument while the actual activity (`dns`, `http`, `ftp`, `tcp`, or `monitor`) is only captured inside the builder. Consequently, the template lookup is for a nonexistent `benign` key and returns `{}`; the activity-specific recipe is not supplied to `_benign_session`.
- PCAP inspection confirms the defaults appear across all partitions: DNS uses qtype A and `host-*.service.test`, HTTP uses `GET /synthetic/index.html`, FTP uses `RETR synthetic-file.txt`, and monitor/TCP payloads use the default `STATUS synthetic-client` / `200 synthetic-status-ok`. The configured alpha/beta/gamma DNS, HTTP, FTP, and status variants are not emitted.
- Each partition’s assignment lists 11 configured template-family IDs (five benign activities plus six attack families), but event truth contains only seven actual family/template IDs: one generic benign ID and six attack IDs. The generic benign event ID does not match the catalog’s activity-specific family IDs. Thus benign template-family and scenario-template provenance is inaccurate as well as behaviorally unseparated.

The design also aligns template set A/B/C exactly with train/validation/test. Even after fixing the wiring, performance differences would reflect a **joint** held-out topology/profile/template shift; template effects cannot be isolated from the partition using this matrix. That is acceptable only if the intended claim is joint generalization, not independent causal attribution to topology or traffic profile.

**Status: FAIL.** Before full-scale generation, wire the benign activity to its configured template while retaining `label=benign`, record the actual activity/template IDs in ground truth, and test packet content plus provenance for all five benign activities. Preserve the current v1 output and assignments; any corrected pilot should go to a new versioned output root and be re-audited. Explicitly decide whether the full experiment claims joint template/topology/profile generalization or needs a design that separates those effects.

## D. Reproducibility and integrity

- **Assignment hash — PASS.** Canonical JSON of the manifest with `assignment_manifest_sha256` removed hashes to the requested `21bd6564a6cd71e372b0af4a00e0dc6882dc7a02d4bd21567c060f7f60282dc3`. The raw file SHA-256 is `855abcbfe791f45774b753dca61ce4d9e1aa1a06b12aad35b2a8ebe5eb5c84ec`; the stored value is the canonical-body hash, not the raw file hash.
- **Config fingerprints — PASS.** All four current source configuration files match the hashes recorded in the manifest.
- **Output manifests — PASS.** Independently checked 18 split manifests and 72 per-run representation manifests. Output CSV hashes, linked source file/PCAP/metadata/truth hashes, split-manifest source-manifest hashes, and assignment-manifest links all matched. Column classifications covered every column exactly once; group/split/template provenance identifiers were not in model feature columns.
- **Historical datasets — PASS.** Current tree fingerprints match the recorded values: `phase2_development_final` (261 files, 17,458,364 bytes, SHA-256 `0c21ac645c9aa58619de7f8a895189ed1c7f00030eba37c6c80ad904891faadc`) and `phase2_development_v2` (261 files, 17,420,987 bytes, SHA-256 `1681e2110181ca62180da454c4411bed1b8b8ef7145bfe89215a6bedd899b5a4`).
- **Cross-split traces/tuples — PASS.** Recomputed exact and normalized scenario signatures have zero overlap across all split pairs. Canonical network 5-tuples also have zero overlap across split pairs.

## Recommendation

**2. Ready only after specified corrections.** Keep the frozen v1 assignments and dataset unchanged. Before full 225-run generation:

1. Correct benign template selection and provenance; add focused tests proving configured DNS/HTTP/FTP/status variants are actually emitted and correctly identified.
2. Generate a corrected pilot under a new versioned output root with a new integrity manifest; recheck all signature counts, group separation, class coverage, feature provenance, and artifact hashes.
3. Update future reporting to include validation’s 44 exact signature repeats. Preserve and disclose within-split repeated traces; do not silently delete them.
4. Confirm the intended claim is joint topology/profile/template generalization, or redesign the matrix if separate effects are required.
5. Rename the truncated `*_config_sha256` identifiers or record full SHA-256 values before scaling.

No full-scale generation is authorized by this audit.
