# Implementation Plan: Joint Topology/Profile Holdout

## Status and scope

This plan follows the approved primary strategy: **joint topology-group and
traffic-profile-group holdout**, with template-family and exact/normalized trace checks
as additional safeguards.

This file is a design deliverable only. No source, configuration, dataset, or model
artifacts were changed, generated, trained, installed, deleted, or overwritten.

The existing [`data/phase2_development_final/`](data/phase2_development_final/) and
[`data/phase2_development_v2/`](data/phase2_development_v2/) are immutable references.
Do not retrofit group identifiers into them: their simulator output did not record
stable topology/profile/template identities. The implementation target should be a new
versioned root, initially proposed as
[`data/phase2_topology_profile_v1/`](data/phase2_topology_profile_v1/), and generation
must refuse a non-empty target.

## Design constraint: joint holdout versus factor attribution

In the primary evaluation, topology and profile group IDs must both be disjoint across
train, validation, and test. As a result, the difference between train and held-out
scores combines topology shift and profile shift. No assignment can both keep every
topology and profile ID disjoint across those splits and estimate the independent
causal contribution of each factor from cross-split comparisons alone.

The primary result must therefore be described as **joint unseen-topology /
unseen-profile generalization**, not as a topology-only or profile-only effect.
Reduce avoidable confounding by using a balanced crossed matrix within each split,
matching complexity/range across group sets, generating every behavior class in every
cell, and reporting results by group and cell. To estimate factor-specific effects,
add two separate diagnostic experiments using new run/group namespaces:

1. **Topology-only diagnostic:** topology IDs are disjoint by split; the same profile
   groups are deliberately crossed in each topology partition.
2. **Profile-only diagnostic:** profile IDs are disjoint by split; the same topology
   groups are deliberately crossed in each profile partition.

These are separate estimands and assignment manifests; their deliberate reuse of one
factor does not weaken the primary joint-holdout test. Do not mix their rows into the
primary joint split.

## Proposed crossed matrix

Use five topology groups and five traffic-profile groups per partition as a **minimum
pilot design**, with entirely different ID ranges in each partition:

| Partition | Topology groups | Traffic-profile groups | Cells |
|---|---|---|---:|
| Train | T01–T05 | P01–P05 | 5 × 5 = 25 |
| Validation | T06–T10 | P06–P10 | 5 × 5 = 25 |
| Test | T11–T15 | P11–P15 | 5 × 5 = 25 |

Each cell is one topology/profile pair. Generate the same closed-set label inventory
in every cell: benign traffic plus `abnormal_packet_size`, `connection_spike`,
`dos_burst`, `failed_auth`, `port_scan`, and `udp_anomaly`. Use three distinct,
deterministic seeds per cell for the recommended pilot, yielding 75 cells and 225
run-level PCAPs. Each seed is a repeat inside a cell, **not an independent topology or
profile group**.

The assignment manifest must explicitly list all 75 cells and their split. Validation
must assert:

- The topology-ID sets of every pair of splits are disjoint.
- The profile-ID sets of every pair of splits are disjoint.
- Every cell belongs to exactly one split and every required cell has the configured
  number of seed replicates.
- No template-family, scenario-template, exact-trace, or normalized-trace signature
  crosses the primary split boundary.

The design is balanced across factors inside each split, but because all topology and
profile levels differ between partitions, the primary cross-partition result remains a
joint-shift result. Cell-level reporting can expose variation within the held-out
groups; it does not identify a topology-only causal effect.

## Group-count recommendation

The previously proposed five groups per held-out dimension per split is reasonable as
a **feasible pilot floor**, not as a guarantee of statistical power or definitive
research evidence. It gives five distinct test topology groups and five distinct test
profile groups, rather than one test group whose result could be idiosyncratic.
Validation and test metrics must be summarized at the group/cell level; packets are
correlated observations and cannot be counted as independent experimental samples.

Recommended staged design:

1. **Pilot/focused development:** 5 topology groups and 5 profile groups per split,
   3 seeds per cell (15 unique topology IDs, 15 unique profile IDs, 225 runs).
2. **Expansion if between-group variance is high or uncertainty remains too large:**
   grow to 10 topology groups and 10 profile groups per split, preserving disjoint
   IDs and the same crossed allocation. This is 30 groups of each dimension, 900
   cells, and 2,700 runs at three seeds per cell.
3. Before making a final research claim, choose the final group count from the target
   metric, minimum effect of interest, and pilot **between-group** variance. Do not
   claim that the pilot minimum alone is sufficient.

Seeds should be deterministic, unique across all runs, and derived from a recorded
master seed plus stable cell/replicate identifiers. Do not use a seed as a substitute
for an independent group.

## Closed-set class coverage and template variants

Each profile configuration must declare all six synthetic pattern families and a
benign profile. The profile may vary proportions, timing, session sizes, and bounded
parameters, but it must not omit a class from any primary matrix cell. Keep profile
changes synthetic and avoid describing the configured ratios as real-world prevalence.

For **every split**, enforce packet- and flow-level counts greater than zero for:

- Benign.
- `abnormal_packet_size`.
- `connection_spike`.
- `dos_burst`.
- `failed_auth`.
- `port_scan`.
- `udp_anomaly`.

Coverage must also hold within every topology/profile cell before seed aggregation;
otherwise a cell can conceal a missing class. Flow labels follow the existing
malicious-if-any-packet policy, and mixed flows retain all contributing scenario IDs
and attack families.

Create multiple recipe variants within each behavior label. Assign distinct
`template_family_id` and `scenario_template_id` sets to the three partitions; the
behavior label itself is not a template identity. Require at least five distinct
template-family variants per behavior class in each partition for the pilot, and
ensure each class has variants represented across the cells in that partition. If
coverage constraints cannot be met without reusing a template family across splits,
generation/assignment must fail with a diagnostic; do not silently relax the rule or
drop sessions.

## Provenance and stable identifiers

IDs must be deterministic, versioned, content/config-derived where appropriate, and
independent of run ID, random seed, timestamps, labels encoded in an ID, and output
split. Preserve exact config content hashes as separate provenance.

| Identifier | Stable definition and scope |
|---|---|
| `topology_id` | ID of the exact endpoint/service graph configuration. |
| `topology_version` | Schema/recipe version, changed for semantic generator changes. |
| `topology_group_id` | Holdout family of topologies; all close variants intended to be considered the same topology group share this ID. |
| `traffic_profile_id` | ID of the exact traffic-profile configuration, including weights, timing ranges, session-length distributions, and bounded scenario settings. |
| `traffic_profile_version` | Profile schema/recipe version. |
| `traffic_profile_group_id` | Holdout family for related profile variants; all related profiles intended to be withheld together share this ID. |
| `template_family_id` | Broader recipe family used as a split guard; stable across seeds/runs and not equal merely to the behavior label. |
| `scenario_template_id` | Specific parameterized benign-session or synthetic-pattern recipe/version. Parameters that define a distinct recipe are included in the canonical template spec. |
| `scenario_instance_id` | Unique generated scenario event; may replace/alias current `scenario_id`, but must not encode its label. |
| `scenario_flow_id` | Generated logical session/scenario identity; distinct from observed network flows. |
| `flow_id` | Timeout-bounded observed canonical bidirectional 5-tuple instance. |
| `exact_trace_signature` | Versioned hash of the ordered captured packet bytes for a documented scenario/flow scope; excludes PCAP record timestamps and run-specific ground-truth IDs. |
| `normalized_trace_signature` | Versioned hash of a canonicalized ordered packet trace for recipe leakage checks, with explicit field normalization below. |
| `split_group_id` | Stable ID of the atomic group assigned to one split; based on the applicable topology/profile/template group tuple. |
| `split_assignment` | Frozen `train`, `validation`, or `test` assignment from the assignment manifest. |

### Signature definitions

Record both scenario-scope and actual-flow-scope signatures. A port-scan scenario can
contain multiple actual flows; several scenarios can contribute to one observed flow.
Do not assume event boundaries and flow boundaries are interchangeable.

- **Exact signature:** preserve packet order and each packet's serialized bytes; hash a
  length-prefixed canonical sequence. Exclude the PCAP record timestamp (not part of
  packet bytes), run/scenario/flow IDs, and split assignment. The signature algorithm
  version and scope are part of the domain-separated hash input. This detects exact
  replays, not all semantic duplicates.
- **Normalized signature:** canonicalize packet direction to session roles, retain
  protocol, ordered flags, packet/IP/transport/payload lengths, service class,
  application payload/template token, and a documented quantized inter-arrival
  pattern. Exclude absolute times, run/scenario/flow IDs, checksums, TCP sequence and
  acknowledgment numbers, DNS transaction IDs, and raw MAC/IP identities. Normalize
  ephemeral ports to roles, but retain service-port class and scan destination-port
  diversity/order pattern. Do not include label or attack-family text. Version this
  transformation and store its canonicalization specification.
- **Template ID:** generated from canonical template recipe/configuration, not inferred
  solely from either signature. A normalized signature collision may be a useful
  conservative holdout group, but must be reviewed and reported; it is not permission
  to delete records.

All such IDs and hashes are provenance only. They must be excluded from model feature
allowlists. Manifest classification must mark every exported column exactly once,
with group identifiers in provenance and signatures in provenance/metadata, never
features.

## Representation-safe partitioning

Create and fingerprint the primary split-assignment manifest before feature
extraction. Every source packet inherits its event's template, topology, profile, and
split assignments. Derived representations are then built with explicit split
boundaries:

- **Packet:** one row per packet inherits the source event assignment. Assert all
  packets in a scenario instance share a split and template identity.
- **Flow:** all packets belonging to a timeout-bounded 5-tuple flow must have one
  split. If a flow contains packets from multiple scenarios, connect those scenario
  groups in a union-find/connected-component pass. The entire component must resolve
  to one split or the partition is invalid. Preserve mixed labels/families and do not
  split the flow to satisfy class quotas.
- **Temporal:** construct windows from split-local packets only. Windows are keyed by
  run, split, scope, host (when applicable), and window. Do not combine packets from
  different splits into one aggregate. If multiple template groups in the same split
  contribute, record the contributing group set or use an explicitly defined
  group-level window. Preserve half-open boundaries and empty-window policy.
- **Host:** aggregate only packets assigned to the current split. Never build one
  host row from packets across partitions; if rows combine several same-split groups,
  record those source groups.
- **Graph edges/nodes:** build graphs from partition-local packets, not a whole-run
  graph subsequently divided by row. Ensure every edge/node's packet contributors
  all have the same split and carry their group provenance.
- **Joins:** use stable packet, flow, scenario, run, group, and split keys. Never join
  on a non-unique tuple alone. Prevent any feature row from inheriting another
  partition's labels or provenance.

If a connected flow or aggregation unit would bridge different split assignments,
fail and report the group IDs and source packet indices. Do not assign by majority,
duplicate the aggregate, or remove the bridging traffic.

## Automated validation and fail conditions

The implementation must make these checks part of the dataset build, not a manual
afterthought:

1. **Assignment integrity:** every topology/profile/template group, cell, run,
   scenario, packet, flow, and output record has exactly one applicable assignment;
   no missing/unknown IDs; deterministic assignment manifest hash reproduces.
2. **Group separation:** pairwise train/validation/test intersections are empty for
   `simulation_run_id`, `topology_group_id`, `traffic_profile_group_id`, and
   `template_family_id` in the primary experiment.
3. **Signature separation:** exact and normalized signature intersections are empty
   for their defined scenario/flow scopes across all split pairs. Emit examples and
   counts on failure. Shared generic protocols or feature values alone are not a
   signature collision.
4. **Closed-set coverage:** all seven classes occur in every split at packet and flow
   levels and in every matrix cell. Every family has the required count of distinct
   template variants in each split.
5. **Flow integrity:** each flow's packets map exactly once; a flow's packets and all
   contributing scenarios have one split; flow packet/byte totals and mixed labels
   independently reconcile.
6. **Derived aggregation integrity:** temporal, host, graph-edge, and graph-node rows
   reconcile against their source packet membership, labels/families, byte and packet
   totals, windows, and split-local boundaries.
7. **Artifact integrity:** all representation headers match schemas; each column has
   exactly one classification; feature allowlists exclude IDs, labels, signatures,
   timestamps where designated, and split metadata; source/output hashes, sizes,
   row counts, config versions, and freshness match manifests.
8. **Distribution and balance:** report packet and flow class/family counts per split,
   cell, topology group, profile group, and template family; report row/packet/flow
   group sizes, missing/invalid values, duplicates, and imbalance. Fail if a required
   coverage constraint is unmet; warn, rather than silently rebalance or delete, on
   statistical imbalance outside declared tolerances.
9. **Overlap diagnostics:** report canonical 5-tuple overlap, exact packet-sequence
   overlap, normalized trace/template overlap, and feature-row overlap separately.
   The four quantities have different interpretations.
10. **Reproducibility:** same code/config/master seed/assignment manifest yields the
    same PCAP bytes, ground truth, group IDs, signatures, split assignments, and
    extracted artifacts, except explicitly excluded wall-clock metadata.

Any non-empty group/signature intersection, missing class, cross-split aggregate,
unclassified feature column, fingerprint mismatch, or non-reproducible assignment is
a **hard failure** for the primary dataset release.

## Test-set protection

- Generate group IDs and compute group/signature registries before assignment. Freeze
  a versioned assignment manifest with code/config fingerprints and a cryptographic
  digest before model development uses validation/test.
- Keep test labels and detailed test metrics in a restricted/separate evaluation
  artifact. The training pipeline must load only train; model/feature decisions may
  consult validation only.
- Fit imputers, scalers, encoders, feature selection, calibration, anomaly thresholds,
  and decision thresholds on train data only (or on train plus explicitly allowed
  validation for a predeclared purpose). Never fit on test.
- Freeze the model, feature allowlist, preprocessing, threshold, metric definitions,
  and analysis protocol before one final test evaluation. Do not repeatedly inspect
  test scores and revise the model.
- Record access/evaluation events and the tested artifact hash. A test set used for
  iterative decisions becomes validation data; a new held-out test group set is then
  required.
- Automated guards should reject test paths in training/preprocessing commands and
  reject assignment-manifest changes after freeze unless a new experiment version is
  created.

## Configuration schema proposal

The following is conceptual YAML. Each matrix cell runs the full configured closed-set
scenario inventory; profiles control proportions/timing/parameters without removing
families.

```yaml
schema_version: "1.0"
experiment_id: "topology-profile-joint-v1"
output_root: "data/phase2_topology_profile_v1"
master_seed: 2026112800
packet_limit_per_run: 1200
replicates_per_cell: 3
split_policy:
  name: "joint_group_holdout"
  version: "1.0"
  matrix:
    train:
      topology_group_ids: [T01, T02, T03, T04, T05]
      traffic_profile_group_ids: [P01, P02, P03, P04, P05]
    validation:
      topology_group_ids: [T06, T07, T08, T09, T10]
      traffic_profile_group_ids: [P06, P07, P08, P09, P10]
    test:
      topology_group_ids: [T11, T12, T13, T14, T15]
      traffic_profile_group_ids: [P11, P12, P13, P14, P15]
  crossed_cells: "cartesian_product_within_partition"
  template_family_holdout: true
  exact_trace_overlap: "error"
  normalized_trace_overlap: "error"
  class_coverage:
    packet_level: [benign, abnormal_packet_size, connection_spike, dos_burst,
                   failed_auth, port_scan, udp_anomaly]
    flow_level: [benign, abnormal_packet_size, connection_spike, dos_burst,
                 failed_auth, port_scan, udp_anomaly]
    required_per_cell: true
groups:
  topologies: "configs/topology_groups/"
  traffic_profiles: "configs/traffic_profile_groups/"
  templates: "configs/scenario_templates.yaml"
signatures:
  exact:
    algorithm: "sha256"
    version: "1"
    scope: [scenario, flow]
    packet_order: "pcap_order"
    include_serialized_packet_bytes: true
    include_pcap_timestamps: false
  normalized:
    algorithm: "sha256"
    version: "1"
    scope: [scenario, flow]
    include_label_or_attack_family: false
representations:
  split_before_extraction: true
  temporal_window_seconds: 1.0
  graph_scope: "partition_local"
test_protection:
  freeze_assignment_before_tuning: true
  separate_test_labels: true
  allow_test_preprocessing: false
```

The implementation must validate the catalog and reject unknown IDs, duplicate group
IDs across partitions, missing profile/template configs, absent attack families, and
unsupported signature versions before writing PCAPs. Configuration hashes and the
expanded resolved matrix belong in run metadata.

## Proposed directory and file changes

No files are being changed now. The implementation phase is expected to add or update:

| Proposed path | Purpose |
|---|---|
| `configs/topology_groups/` | Multiple versioned, structurally distinct topology specs and stable group IDs |
| `configs/traffic_profile_groups/` | Multiple versioned profile specs, each with full class inventory |
| `configs/scenario_templates.yaml` | Template-family and scenario-template catalog/parameters |
| `configs/phase2_experiment.yaml` | Matrix, replicate count, quotas, signature versions, output root, test policy |
| `src/simulation/engine.py` | Load validated topology/profile/template configs; include group IDs in events and metadata |
| `src/simulation/signatures.py` | Canonical exact and normalized trace serializers and versioned signatures |
| `src/datasets/group_split.py` | Validate/freeze crossed assignment, group constraints, class coverage and group balance |
| `src/datasets/validator.py` | Check group/signature/representation separation and fail closed |
| `src/features/packet_features.py`, `flow_features.py`, `temporal_features.py`, `host_features.py`, `graph_features.py` | Propagate provenance and enforce partition-local extraction/aggregation boundaries |
| `src/features/representation_io.py`, `src/datasets/freshness.py` | Fingerprint assignment manifest and group/signature algorithm versions |
| `src/phase2.py`, `src/cli.py` | Add an explicit new group-aware generation command; refuse existing output root |
| `tests/` | Unit, integration, leakage, reproducibility, and fixture coverage described below |
| `docs/` and `README.md` | Document split estimand, group semantics, test protection, and limitations |
| `data/phase2_topology_profile_v1/` | New generated dataset only after implementation approval; preserve old roots |

Do not edit either existing dataset root. Do not add a path that silently replaces the
current default output. The new command must require or clearly default to the new
versioned root and reject non-empty destinations before any writes.

## Testing strategy

### Unit tests

- Canonical IDs are stable across runs/seeds and change when the topology, profile, or
  recipe definition changes.
- Exact signatures match byte-identical ordered traces and differ when packet bytes
  or packet order changes; PCAP record timestamps and run-local IDs do not affect
  signatures.
- Normalized signatures follow documented field rules: run IDs, absolute timestamps,
  addresses, and ephemeral ports normalize as specified; service class, flags,
  lengths, session order, payload token class, and scan-port pattern remain
  distinguishing where intended.
- Assignment validation rejects reused topology/profile/template groups, incomplete
  matrix cells, duplicate/missing IDs, and unbalanced/missing class coverage.
- Mixed-scenario flows union source groups and fail if those groups map to different
  splits.

### Integration tests

- Generate a tiny deterministic matrix with at least two groups per dimension and
  multiple seeds; prove reproducibility and exact/normalized signature disjointness.
- Generate each of the five representations and independently reconcile packet
  membership, flow labels/bytes, window totals, host totals, and graph edges/nodes
  against source packet truth.
- Include mixed-label, multi-scenario flows and temporal windows with multiple
  same-split groups; verify all derived rows remain partition-local and provenance
  enumerates contributors.
- Tamper with group assignment, signature output, schema classification, source PCAP,
  manifest, and split artifact; verify validation fails rather than repairing or
  dropping records.
- Assert all seven closed-set classes appear per packet and flow level in every cell
  and split, and that `template_family_id` and `scenario_template_id` do not cross
  partitions.
- Test test-set access guards and ensure preprocessing fit APIs cannot consume test
  inputs.

### Full release checks

- Run the complete test suite.
- Generate once in a new empty versioned output root using recorded config/master seed.
- Rerun independent audits for signature intersections, class coverage, split
  assignment, group-level counts, aggregation reconciliation, manifests, and hashes.
- Run a second deterministic reproduction into a separate temporary root and compare
  packet bytes, truth, IDs, signatures, and assignment fingerprints.
- Do not train models during split implementation or data-integrity validation.

## Estimated dataset and resource scale

Observed v2 baseline (16 runs) is 19,200 packets, 4,336 flows, 17,420,987 bytes across
the whole output root, 2,987,675 PCAP bytes, and 38.48 seconds for generation plus
extraction. These are empirical planning inputs, not guaranteed linear scaling.

For the recommended five-groups-per-dimension pilot:

- 15 topology groups × 15 profile groups, crossed only within each partition:
  75 topology/profile cells.
- 3 seeds per cell: 225 runs.
- At 1,200 packets/run: **270,000 packets** total, approximately **60,975 flows** if
  v2's average flow count per run remains similar.
- Linear v2 extrapolation: about **42 MB of PCAPs**, about **245 MB total output
  storage**, and about **9 minutes** generation/extraction time.
- These packet and flow counts are operational volume only. Statistical replication
  is at the topology/profile/template-group level; the three seeds per cell do not
  turn packets into independent experimental units.

For expansion to ten groups per dimension per split:

- 30 topology groups and 30 profile groups; 900 crossed cells.
- 3 seeds per cell: 2,700 runs or 3.24 million packets.
- Linear extrapolation: about **504 MB of PCAPs**, **2.94 GB total output storage**,
  and **108 minutes** generation/extraction.

Actual class/event/group sizes and output storage may differ because variants and
profiles alter traffic. Benchmark a small matrix first; cap packets per run and
measure actual runtime/file sizes before committing to the expansion. Retain the
configured maximum of 5,000 packets/run unless separately benchmarked and approved.

## Risk assessment

| Risk | Mitigation / decision |
|---|---|
| Joint disjoint holdout confounds topology and profile shifts | State the primary estimand as joint OOD generalization; add separate topology-only and profile-only diagnostics with independent manifests if factor attribution is required. |
| Five groups/dimension provide unstable estimates | Treat as pilot floor; report group-level uncertainty and expand based on between-group variance/power analysis. |
| Closed-set coverage conflicts with disjoint template holdout | Generate multiple template variants per behavior family and enforce coverage in every cell; fail if infeasible instead of reusing groups silently. |
| Exact signature depends on serialization details | Version and test canonical exact and normalized signatures; document included/excluded fields and preserve raw PCAP hashes. |
| Normalization is overbroad or underbroad | Review signature collisions with representative traces; report exact and normalized overlap separately; never delete examples automatically. |
| Mixed scenario/flow aggregation bridges groups | Build connected components before assignment; fail on cross-split flows; derive all aggregate representations partition-locally. |
| Test leakage through tuning or preprocessing | Freeze assignment, separate test truth, enforce training/validation API boundaries, audit access and artifact hashes. |
| Existing artifacts accidentally overwritten | Preserve both existing roots; preflight target, refuse non-empty output root, use a unique new version if target exists. |
| Synthetic artifacts are overclaimed | Preserve synthetic-only labels, Scapy TCP limitations, and no real-world prevalence claims in reports. |

## Approval checkpoints before implementation

1. Approve the 5 × 5 × 3-partition crossed pilot, three seeds per cell (225 runs), and
   1,200-packet run target, with an explicit statement that this is a pilot rather
   than a universal sufficiency threshold.
2. Approve the signature field policy, especially payload-token normalization,
   service-port handling, and scan destination-port pattern retention.
3. Approve the separate diagnostic split tracks if attribution of topology-only and
   profile-only effects is required.
4. Approve the output root `data/phase2_topology_profile_v1/` and measured storage
   budget before generation.
5. Freeze the final evaluation estimand, group-count target, coverage constraints,
   and test-access policy before implementing the assignment/export pipeline.

## Required final decisions

- **Crossed matrix:** T01–T05 × P01–P05 train; T06–T10 × P06–P10 validation;
  T11–T15 × P11–P15 test. IDs are disjoint across all primary partitions.
- **Group counts:** five topology and five profile groups per split is the recommended
  feasible pilot floor; use three independent seeds per cell (225 runs). Expand group
  counts based on group-level uncertainty; do not use packet count as the independent
  sample count.
- **Class coverage:** benign and all six synthetic families in every cell and split at
  packet and flow levels; distinct template variants/families across partitions.
- **Provenance:** stable topology/profile/template/family IDs, scenario/flow linkage,
  versioned exact and normalized signatures, and a frozen assignment manifest; all
  excluded from model features.
- **Representations:** inherit packet split assignments; keep complete flows and mixed
  scenario components together; recompute temporal, host, and graph outputs only from
  split-local packets.
- **Validation:** fail on any group/signature overlap, missing class, cross-split
  flow/aggregate, reconciliation error, stale artifact, or unclassified column.
- **Test protection:** freeze group assignments before tuning; train preprocessing on
  train only, use validation for decisions, and access test once after the model and
  protocol are frozen.
- **Migration:** never edit either historical dataset root; generate only into a new,
  empty versioned root and do not reconstruct absent group IDs for old runs.
