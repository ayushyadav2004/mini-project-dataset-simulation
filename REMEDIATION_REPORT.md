# Phase 2 Remediation Report

## Result

The two critical defects are corrected and verified in a new dataset at
[`data/phase2_development_v2/`](data/phase2_development_v2/). All representation
manifests now classify every exported column, question-less DNS headers are suppressed,
and the complete test suite passes. The original
[`data/phase2_development_final/`](data/phase2_development_final/) was not modified.

**Baseline ML readiness: not ready for credible evaluation.** A flow-only pipeline
smoke test or explicitly exploratory synthetic baseline is possible, but exact generated
session traces recur across the run-separated splits. Do not present performance on
these splits as leakage-safe generalization.

No models were trained and adaptive evidence acquisition was not implemented.

## Original findings and remediation evidence

| Finding | Root cause | Changes | Before → after evidence |
|---|---|---|---|
| Packet `relative_time` perfectly exposed the label | [`engine.py`](src/simulation/engine.py) generated all benign scenarios first and all synthetic-pattern scenarios second, then assigned timestamps in that order. `relative_time` was an approved packet feature. | The simulator now constructs bounded scenarios, deterministically shuffles scenario blocks with the seeded traffic RNG, and assigns timestamps in that order. Packet order and timing within each session are retained; `relative_time` remains a feature and remains elapsed time from the first packet. Simulator/config version is now 2.2. | Before: all 16 runs placed benign packet indexes 0–839 before malicious indexes 840–1199; malicious time began 0.00344–0.01473 seconds after the final benign time. After: all 16 v2 runs have overlapping benign/malicious `relative_time` ranges. Rank-based one-feature AUC is 0.4025–0.5641; no run is perfectly separated. The regression test checks overlap across 16 independent seeds. |
| Host-scope temporal `unique_peers` was one too high | [`temporal_features.py`](src/features/temporal_features.py) counted the union of source and destination addresses, including the host being summarized. | Host-scope peer sets now subtract that host; global scope continues to count distinct endpoints. Temporal schema version is 1.1. | Before: +1 in all 1,062 host-window rows. After: independent recomputation matched all **1,193** host-scope rows; a small fixture with two remote peers returns 2, while its global window returns 3. |
| Manifest column classifications were incomplete | Manifests only declared model features, labels, and provenance; several exported fields had no declared role, and validation did not reject omissions. | Added exhaustive, disjoint `feature_columns`, `auxiliary_feature_columns`, `label_columns`, `provenance_columns`, and `metadata_columns`. Writers and freshness validators now fail on missing groups, unclassified/unknown columns, overlaps, or duplicate column names. Feature extractor version is 2.0; representation schema versions are flow 2.1 and packet, temporal, host, graph-edge, graph-node 1.1. | Before: fields such as timestamps, flow direction totals, DNS context, and graph-node peers were unclassified. After: all 96 manifests partition their CSV headers exactly; independent validation found **zero** classification errors. |
| Question-less DNS headers appeared on synthetic DoS packets | UDP DoS bursts could target port 53 with unrelated raw payload. Scapy consequently decoded some payload bytes as DNS headers despite there being no question. | DoS target choices are now UDP ports 80 or 9999, never 53. Packet extraction emits DNS fields only when a DNS question (`DNSQR`) is parsed; otherwise it emits the documented non-DNS sentinels. | Before: 272 UDP/DoS packets had DNS-header values without a question. After: **0** question-less DNS feature rows and **0** DoS packets to destination port 53 in v2. DNS query and response packets still carry valid `.test.` questions. Packet-level PCAP tests cover both valid and question-less DNS structures. |
| Repeated tuple keys across splits | The simulator reuses private client/service addresses and deterministic session/scan port allocation. Investigation also found reusable packet templates, not just key collisions. | No endpoint or port randomization was introduced to hide overlap. Run-level split policy remains 10/3/3. The limitation and a template-group holdout policy are documented below. | Tuple overlap remains and exact byte-identical session traces also recur across splits. They have distinct run, scenario, and flow IDs, so these are separately generated instances of the same deterministic templates—not copied PCAPs or duplicate run IDs. This is unresolved for evaluation purposes. |

### DNS and packet missing-value checks

The v2 packet representation has 17,892 non-DNS packets with `dns_id`, `dns_qr`, and
`dns_rcode` set to `-1` and an empty `dns_qname`. All DNS rows have a parsed question;
question-less DNS rows count zero. The non-DNS sentinel is not a DNS measurement.

## Dataset generation and preservation

The v2 output path did not exist at preflight. Generation used:

```powershell
python -m src.cli phase2 --data-root data/phase2_development_v2 --seed-start 2026112700 --packet-limit 1200
```

The command generated 16 runs with seeds 2026112700–2026112715, each containing
1,200 packets. The benchmark reports **19,200 packets**, **3,579 events**,
**4,336 flow rows**, **2,987,675 PCAP bytes**, and 38.48 seconds total generation and
extraction time. It did not train models.

The original final dataset contained 261 files before and after remediation. Its
aggregate tree fingerprint was unchanged:

`fb3cbf9c67b886018c26e9661adcc53aea57fdc9e5e0869a6b0984e69db0c232`

The new output uses independent seeds and the existing run-separated 10/3/3 policy.
There is no run-ID overlap.

### Representation totals and validation

| Output | Schema | Rows | Duplicate rows | Non-finite numeric values | Invalid range/boundary values |
|---|---:|---:|---:|---:|---:|
| Packet | 1.1 | 19,200 | 0 | 0 | 0 |
| Flow | 2.1 | 4,336 | 0 | 0 | 0 |
| Temporal | 1.1 | 1,370 | 0 | 0 | 0 |
| Host | 1.1 | 112 | 0 | 0 | 0 |
| Graph edges | 1.1 | 384 | 0 | 0 | 0 |
| Graph nodes | 1.1 | 112 | 0 | 0 | 0 |

There are 96 manifests (six output types for each of 16 runs). Source PCAP, metadata,
ground-truth, and output fingerprints, file sizes, row counts, schemas, and column
classifications matched with zero mismatches. Packet-to-flow membership, counts,
directions, bytes, rates, flags, labels, scenario provenance, and per-packet PCAP fields
were independently recomputed with zero mismatches. Temporal windows, host aggregates,
and graph edge/node aggregates were independently recomputed with zero mismatches.
One-second half-open windows and the configured empty-window omission policy remain
unchanged.

The only structural nulls are empty `dns_qname` for non-DNS packets (17,892 cells) and
empty `host_ip` for global temporal rows (177 cells). These are expected from their
respective scopes.

### Train/validation/test splits

| Split | Runs | Flow rows | Benign / malicious flows | Packets | Benign / malicious packets |
|---|---:|---:|---:|---:|---:|
| Train | 10 | 2,654 | 1,666 / 988 | 12,000 | 8,400 / 3,600 |
| Validation | 3 | 865 | 507 / 358 | 3,600 | 2,520 / 1,080 |
| Test | 3 | 817 | 507 / 310 | 3,600 | 2,520 / 1,080 |

All six synthetic families occur in each split. Flow-family counts (abnormal packet
size / connection spike / DoS burst / failed auth / port scan / UDP anomaly) are:

- Train: **96 / 105 / 83 / 98 / 507 / 99**
- Validation: **30 / 29 / 23 / 22 / 228 / 26**
- Test: **21 / 32 / 33 / 29 / 165 / 30**

The packet-level label mix remains the configured 70/30 simulator mix; it is not a
claim about real-world prevalence.

Split CSV fingerprints:

| File | SHA-256 |
|---|---|
| [`train.csv`](data/phase2_development_v2/datasets/train.csv) | `c62d04c75d27eaa05688b3d6cba5ae186d4bf3c5666b76f1a2a1e7c170012664` |
| [`validation.csv`](data/phase2_development_v2/datasets/validation.csv) | `92742573fcf4dbf874027a9f3ddc7ec57a16e4c9f5a9804a869365beef35f13b` |
| [`test.csv`](data/phase2_development_v2/datasets/test.csv) | `76b4ad41fd4d5efcd5666801a422d68afd02c63d2df0f3769b122b84867f19fb` |

## Repeated tuples and exact session-template duplication

The v2 split CSVs contain 1,927 unique canonical tuples in train, 816 in validation,
and 756 in test. Shared tuple keys are:

| Split pair | Shared 5-tuple keys | Share of second split's tuple keys |
|---|---:|---:|
| Train / validation | 413 | 50.6% |
| Train / test | 361 | 47.8% |
| Validation / test | 137 | 18.1% |

For comparison, the original final bundle had 389 train/validation, 394 train/test,
and 194 validation/test shared tuple keys. The new seed range and scenario scheduling
change the exact counts but do not remove tuple reuse.

This key reuse is expected from the fixed private topology, service ports, and
deterministic port formulas. However, the audit went further than tuple comparison:
it hashed each flow's ordered serialized packet bytes, excluding capture timestamps.
It found **310** exact packet-sequence fingerprints shared by train/validation,
**254** by train/test, and **89** by validation/test. These signatures corresponded to
distinct flow and run IDs. Most are benign six-packet session templates and one-packet
port-scan patterns. Thus the captures are independently generated, but many examples
are exact re-instantiations of deterministic templates. The data are not safe to treat
as independent held-out samples for meaningful model evaluation. The same byte-sequence
check on the original final bundle had found 278, 277, and 137 shared signatures for
those split pairs, respectively.

The appropriate next split design is a joint **run + scenario-template/topology-group
holdout**. A stable template identity should describe the generated session recipe and
packet sequence shape without using run-specific IDs or timestamps. All instances of a
template must be assigned to one split, and a stronger generalization study must hold
out endpoint/topology groups as well. If the present small set of runs cannot support
those groups while retaining all families, generate additional *explicitly designed*
template/topology groups; do not randomly perturb ports or payloads merely to erase
overlap.

## Tests and independent verification

Focused regression coverage includes:

- 16 deterministic seeds checking that `relative_time` does not perfectly separate
  packet labels.
- A hand-calculated host-window peer fixture.
- Valid DNS query/response and question-less DNS feature handling, plus a generated
  DoS PCAP check.
- Manifest classification rejection for unclassified and multiply classified columns.
- End-to-end representation and artifact freshness validation.

The complete suite was run after changes and dataset generation:

```powershell
python -m pytest -p no:cacheprovider -q
```

**Result: 23 passed in 8.30 seconds.** No model training command was run. Independent
PCAP/CSV/JSON/hash checks used Python with Scapy `PcapReader`, pandas, hashlib, and
JSON readers. Scapy's “No libpcap provider available” warning was non-blocking for
offline generation and reading. Pylance diagnostics could not be reached because its
local MCP transport failed; runtime tests and independent data checks completed.

## Remaining limitations and recommendation

- The new dataset is still initial synthetic development data, not final research
  evidence. TCP traces are Scapy approximations, the private topology is fixed, and
  there are only three independent runs in each held-out split.
- Relative time is no longer a perfect label oracle, but class timing is randomized by
  scenario-block scheduling, not evidence that real-world temporal distributions are
  modeled.
- Exact session-template duplicates remain across splits. Existing flow model
  allowlisting excludes IDs and timestamps, but repeated feature/packet signatures
  still make held-out performance potentially optimistic.
- No baseline model was trained, so no performance claim is made.

**Recommended next step:** design a larger run collection with explicit,
versioned scenario-template and topology groups, hold those groups out jointly with
run IDs, and verify zero shared template fingerprints before any baseline evaluation.
Keep the current v2 bundle immutable as the repaired development artifact.
