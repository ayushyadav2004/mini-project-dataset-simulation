# Leakage-Resistant Experimental Split Design

## Executive recommendation

Use **Strategy B: disjoint topology and traffic-profile group holdout** as the primary
evaluation for credible baseline claims. Preserve Strategy A as a cheaper diagnostic
experiment, not a substitute for Strategy B. Keep all packets, flows, and derived
records from a held-out group together; do not rely on different random seeds or the
current 10/3/3 run split as proof of independence.

The current [`data/phase2_development_v2/`](data/phase2_development_v2/) cannot be
retroactively turned into a topology/profile holdout: all its runs use the same
topology version and traffic-profile weights, and its metadata does not contain
session-template or group identifiers. It can support pipeline smoke tests only.

This is a read-only design. No code, configuration, or data was changed or generated.

## Evidence reviewed

Reviewed [`REMEDIATION_REPORT.md`](REMEDIATION_REPORT.md),
[`PHASE2_INDEPENDENT_AUDIT.md`](PHASE2_INDEPENDENT_AUDIT.md), simulator and extraction
code, topology/simulation/traffic configuration, the v2 benchmark, manifests, packet
truth, event truth, and flow data.

Observed v2 facts:

- 16 runs, 1,200 packets per run; 19,200 packets, 3,579 events, 4,336 flows.
- Every run records `topology_version: "1.0"` and the same simulator configuration
  fingerprint; every run reuses the configured benign activity weights and six
  synthetic attack families.
- `scenario_id`, `scenario_flow_id`, `network_flow_ids`, timestamps, label, and
  `attack_family` exist on event records. Packet truth links each packet to a
  `scenario_id`, `scenario_flow_id`, flow ID, label, and attack family.
- Neither event truth nor run metadata has an explicit scenario-template, traffic
  profile group, or split group identifier.
- The v2 flow 5-tuple key intersections are 413 train/validation, 361 train/test, and
  137 validation/test.
- Exact ordered serialized-packet sequence fingerprints intersect in 310
  train/validation, 254 train/test, and 89 validation/test. These are independently
  generated instances with different run/scenario/flow identifiers, but exact
  re-instantiations of byte-level packet templates.

Relevant implementation:

- [`engine.py`](src/simulation/engine.py) selects benign activity from fixed weights.
  The benign builder uses a session index for source port, and for DNS names, plus
  random client and transaction ID. HTTP/FTP/monitor content is fixed synthetic
  content. Attack builders use the scenario index for source-port and scan-port
  formulas; several payloads and TCP sequence layouts are fixed. The DoS destination
  port and client are selected from small fixed pools.
- Scenario blocks are shuffled per seed, but this changes order and timestamps; it
  does not create new topology/profile/template definitions.
- [`topology.yaml`](configs/topology.yaml), [`traffic_profiles.yaml`](configs/traffic_profiles.yaml),
  and [`simulation.yaml`](configs/simulation.yaml) define one topology and one set of
  traffic weights/attack families for the v2 runs. Topology endpoint constants are
  also present in the simulator source.
- [`flow_features.py`](src/features/flow_features.py) turns packet traffic into actual
  timeout-bounded 5-tuple flow instances. One scenario can create multiple flows
  (notably a port-scan scenario); conversely, two scenarios can contribute packets to
  one timeout-bounded flow. A scenario ID is not a robust template identity.

## Distinguish the kinds of overlap

### Exact trace signature

The remediation check grouped packets by actual per-run `flow_id`, retained their
captured order, SHA-256 hashed each serialized packet byte sequence, and compared the
resulting ordered sequence across runs. PCAP record timestamps and run/scenario/flow
IDs are not packet bytes and were not part of this signature. This finds identical
serialized packet traces, including repeated payload, header, and packet-order
structure. It is intentionally strict and may miss semantically identical traces if a
header value or serialization changes.

A production signature should version and document its normalization. Store both:

1. **Exact capture signature:** hash ordered captured packet bytes, excluding the PCAP
   record timestamp and run-specific ground-truth identifiers.
2. **Normalized trace signature:** hash ordered packet direction, protocol, relevant
   flags, lengths, service class, payload/template token, and normalized inter-arrival
   pattern, after explicitly excluding run IDs, scenario IDs, flow IDs, absolute
   timestamps, and other nuisance identifiers. State whether ports, IPs, checksums,
   sequence numbers, DNS transaction IDs, and MAC addresses are retained or
   normalized. Do not silently normalize fields that may carry the signal under study.

Use a keyed registry or canonical serialization rather than assembling a string from
ambiguous delimiters. Record the signature algorithm/version.

### Broader template-family signature

An exact signature is too narrow to group every replay of the same generator recipe.
Introduce a stable `scenario_template_id` for a parameterized recipe, for example
`benign:http:request-response:v1`, `benign:dns:query-answer:v1`,
`attack:port_scan:syn-sequence:v1`, or `attack:dos_burst:udp-payload:v1`.
Parameter values that intentionally define different variants should be explicit
inputs to this identity. A broader `template_family_id` should identify the family of
recipes that are not to be divided across the selected evaluation boundary.

Do **not** make `attack_family` itself the only grouping ID if the experiment expects
all six known synthetic patterns in each split: holding out an entire attack family
would intentionally remove that class from the training split. Hold out independent
recipe variants within each behavior class for Strategy A; report a separate
leave-one-family-out experiment if unseen-family detection is the research question.

### Tuple and ordinary protocol reuse

A repeated 5-tuple is not proof of a copied sample: this simulator intentionally
reuses private clients, services, ports, and allocation formulas. Nor is reuse of TCP,
DNS, HTTP-like protocols, common flags, packet lengths, or a feature value by itself
leakage. Those are normal semantics and may be shared across independent samples.

The concerning evidence is the cross-split **ordered packet-sequence fingerprint**
match, not merely shared protocol values or tuple keys. Report tuple overlap,
exact-trace overlap, normalized-template overlap, and feature-row duplicates
separately. Do not delete matching samples or alter random ports just to make overlap
counts look zero.

## How simulator output should identify groups

Add these identifiers to event-level truth (and run metadata when they apply):

| Identifier | Meaning | Scope / purpose |
|---|---|---|
| `simulation_run_id`, `random_seed` | Capture run and random seed | Provenance only; not a generalization group |
| `topology_id`, `topology_version`, `topology_group_id` | Endpoint/service graph and its family | `topology_group_id` is the indivisible holdout unit for unseen-topology claims |
| `traffic_profile_id`, `traffic_profile_version`, `traffic_profile_group_id` | Session mix, timing/volume distributions, and recipe parameters | Group holdout for traffic-profile generalization |
| `scenario_template_id`, `scenario_template_version` | Exact parameterized generator recipe | Assign each generated scenario/session to one recipe |
| `template_family_id` | Broader family of related recipe variants | Holdout group for Strategy A |
| `scenario_instance_id` | One generated scenario instance; may alias existing `scenario_id` | Associates event and packet truth |
| `scenario_flow_id` | Generated logical session/scenario identity | May include multiple actual network flows |
| `flow_id` | Observed timeout-bounded bidirectional 5-tuple instance | Packet-to-flow aggregation identity |
| `exact_trace_signature`, `normalized_trace_signature` | Versioned fingerprints derived from packet sequence | Leakage audit, not a model feature |
| `split_group_id` and `split_assignment` | Frozen group and split decision | Reproducible dataset construction |

Keep the identifiers in truth/provenance, not model input columns. Manifests should
record the signature algorithm/version, split-policy version, group counts, and
fingerprints of the assignment table. `scenario_id` values currently contain run and
label text and therefore cannot serve as cross-run template IDs.

## Strategy A — session-template-group holdout

### Assignment

1. Generate an explicit template catalog with several parameterized template variants
   for each benign activity and each of the six synthetic attack families.
2. Give every scenario instance a stable `template_family_id` and
   `scenario_template_id` independent of run ID and seed.
3. Before exporting any split, build a deduplicated registry of exact and normalized
   signatures. Link signature matches and template IDs into a leakage graph.
4. Assign whole template-family groups to train, validation, or test. No exact or
   normalized trace signature may appear in more than one split. Use a deterministic
   seeded group-assignment algorithm with class and packet/flow-volume balance
   constraints; save its complete assignment table.
5. Keep all instances of a template group in the same split, even when they were
   generated in different runs. Do not split individual packet rows.

### Advantages and limitations

- **Advantages:** Directly addresses the observed byte-identical scenario traces;
  manageable without multiple network topologies; can retain all behavior labels if
  there are enough independent recipe variants per label.
- **Limitations:** Tests generalization to held-out recipes in the same synthetic
  environment, not unseen endpoint topology or profile configuration. It does not
  establish real-world validity. Group sizes may be imbalanced; a few large
  scenarios can dominate packet counts.
- **Feasibility:** Requires simulator template identities/catalog and group-aware
  generation/export. Existing v2 data lack those IDs, so retroactive grouping would
  require reconstructing identities from packet traces and remains less reliable than
  recording them during generation.

### Expected size

Exact post-split counts cannot be inferred from v2 because template groups were not
recorded and the observed overlaps do not describe the full group-size distribution.
As a planning-only illustration, if the existing 19,200 packets and 4,336 flows were
balanced by group at 70/15/15, the target would be approximately 13,440 / 2,880 /
2,880 packets and 3,035 / 650 / 650 flows. Real group-held-out counts may differ
substantially; choose groups first, then publish actual counts without discarding
groups to fit targets.

## Strategy B — topology and traffic-profile group holdout

### Assignment

1. Implement several explicitly versioned topology groups with meaningful structural
   differences (for example, endpoint/service membership and communication graph), not
   just renamed addresses.
2. Implement several traffic-profile groups with distinct benign activity proportions,
   session/template variants, timing distributions, and bounded scenario composition.
   Keep the same label taxonomy represented across profiles unless testing an
   intentionally unseen attack family.
3. Design a crossed topology/profile generation matrix. Allocate topology-group IDs
   and traffic-profile-group IDs to disjoint train, validation, and test partitions.
   For a joint unseen-topology-and-profile claim, neither topology nor profile group
   IDs may cross partitions. Reserve more than one group per partition so a result
   does not hinge on a single topology/profile.
4. Generate multiple independent seeds within each assigned group. Seeds provide
   within-group variation; they do not count as new topology/profile groups.
5. Check exact and normalized trace signatures across splits. If identical traces
   cross group boundaries because the normalized template catalog was reused, treat
   this as a failed split for the relevant claim. Do not silently remove them.

### Advantages and limitations

- **Advantages:** Strongest proposed test of generalization to unseen network structure
  and traffic profiles; prevents the current single-topology/configuration reuse from
  being mistaken for broad generalization.
- **Limitations:** More simulator engineering and data volume; topology and profile
  effects can be confounded unless the design is crossed and has multiple groups per
  split. A held-out profile may cause class imbalance if a synthetic family is absent.
  The result remains synthetic and cannot establish performance on real networks.
- **Feasibility now:** **Not feasible with the current simulator output as-is.** The
  current configuration records one topology version, one benign weight profile, one
  family list, and no group IDs. It must first support and fingerprint multiple
  topology/profile variants. The two configuration files alone do not provide
  independent groups today.

### Expected size

No evidence supports an exact projected row count. The current 19,200 packets can be
used only as an approximate scale target, not as evidence that enough independent
topology/profile groups exist. At equal-volume 70/15/15 assignment this scale would
again imply roughly 13,440 / 2,880 / 2,880 packets and about 3,035 / 650 / 650 flows.
For credible group-level uncertainty estimates, increase the number of distinct
topology/profile groups and total runs rather than increasing packets within the same
few groups. A practical planning floor is at least five disjoint groups of each held-out
dimension per split, with multiple seeds per group; this is a design target, not a
universal statistical sufficiency theorem. Power and group counts should be justified
for the intended metric before final evaluation.

## Class coverage and run/group counts

The current 10/3/3 means 10 training runs, three validation runs, and three test runs.
It is a convenient smoke-test allocation, but only three independent run IDs per
held-out split and one topology/profile group overall cannot support credible
generalization claims. More seeds under the same topology/profile do not remedy the
group-level limitation.

For either strategy:

- Require benign plus all six synthetic attack-family labels in train, validation, and
  test for the closed-set classification baseline. Count both packet labels and
  flow-level labels; mixed-label flows follow the documented malicious-if-any-packet
  policy.
- Build multiple independent template variants *within* each label family, and include
  those behavior families in each split without sharing the held-out recipe groups.
- Use a deterministic constrained group assignment that balances class, packets,
  flows, and group counts, not a row-wise stratified split. Report per-group and
  per-split distributions; expose infeasible constraints rather than silently relaxing
  them.
- Treat validation/test estimates as group-level observations. The effective
  independent sample size is the number of held-out groups, not the number of packets.
- Increase run and group counts beyond 10/3/3. The number of seeds is a separate
  design choice from the number of independent groups. For Strategy B, plan multiple
  topologies and traffic-profile groups in every split and multiple seeds per group;
  freeze test groups before tuning.

If the research question is open-set detection of an **unseen attack family**, do not
require that family in train: define a separate explicitly held-out-family experiment.
It is a different estimand from the closed-set baseline and must not be conflated with
these splits.

## Preventing leakage across representations

Create one immutable packet-level partition assignment before extracting model tables.
Each packet inherits its source scenario/template/topology/profile group and split.
Then apply these rules:

- **Packet:** assign by source event group; assert no exact or normalized trace
  signature crosses splits.
- **Flow:** all packets in a timeout-bounded flow must be in one split. If multiple
  scenarios contribute to one flow, union their group assignments into one connected
  component and assign the component as a unit. Never split the packets or relabel the
  same mixed flow independently.
- **Temporal:** windows must be recomputed within each split from only packets assigned
  to that split. If a window would mix groups assigned to different splits, do not
  duplicate the aggregate into each split; assign the connected component consistently
  or use a split-local window view and clearly define it.
- **Host and graph:** never aggregate packets from different splits into one host/node
  or edge feature row. Compute each representation inside the partition after
  assignment; carry group/split provenance. For multi-group partitions, make aggregation
  boundaries explicit (for example per run and split or per group and split).
- **Dataset joins:** join labels and representations through stable packet, flow,
  scenario, run, and group keys. Do not use `scenario_id`, `flow_id`, IP/port IDs,
  timestamps, labels, or signature hashes as model features.
- **Preprocessing:** fit imputers, scalers, feature selection, and thresholds on train
  groups only. Validation selects settings; test is evaluated once after choices are
  frozen.

For graph-derived data, group-identity policy must be explicit: graphs built from the
whole capture can leak held-out scenario structure even if their rows are later split.
Build partition-local graphs or use a group boundary that keeps every contributing
packet in the same split.

## Programmatic verification rules

The future split validator should fail the build unless all applicable checks pass:

1. Every packet, scenario, actual flow, and derived record has exactly one split
   assignment and required group identifiers.
2. Train/validation/test have disjoint `simulation_run_id` values and disjoint
   `template_family_id` values for Strategy A; Strategy B also has disjoint
   `topology_group_id` and `traffic_profile_group_id`.
3. Exact trace and normalized template signatures have empty pairwise intersections
   across splits for the claimed holdout dimensions. Emit counts and representative
   signatures for failures; do not auto-drop records.
4. Every flow's packet members have one split. For mixed-scenario flows, all source
   scenario groups resolve to that same split.
5. Every window, host aggregate, edge, and node can be traced to source packets from
   only its assigned split. Recompute aggregate fields from those packets and reconcile
   counts, bytes, labels, families, and time boundaries.
6. Every closed-set split contains benign and each of the six synthetic families at
   packet and flow levels; report group counts per class, not only row counts.
7. Check group-level duplicate records, class distributions, group sizes, packet/flow
   totals, missing/invalid values, schema classifications, source/output hashes, and
   run/config fingerprints.
8. Include a leakage summary with separate tuple-key, exact-byte-trace,
   normalized-template, and exact feature-row overlap statistics. Common protocol
   names or feature values alone are not duplicate-session evidence.
9. Freeze and fingerprint the assignment manifest before extraction/training; verify
   that changing an input group or artifact invalidates freshness.

## Comparison

| Dimension | A. Template-group holdout | B. Topology/profile-group holdout |
|---|---|---|
| Targets | Reused session recipes and exact traces | Unseen topology and traffic profile, plus trace/template checks |
| Current-data feasibility | Not directly: template IDs absent; reconstructing is approximate | Not feasible: only one topology/profile recorded |
| Simulator changes | Stable template catalog and IDs; group-aware export | Multiple structurally distinct topologies and profiles, IDs, crossed generation |
| Class coverage | Feasible if each label has enough recipe variants in every split | Feasible only if every assigned config group generates all required classes |
| Leakage strength | Good against repeated sessions; same topology remains | Strongest proposed generalization check if both group dimensions are disjoint |
| Likely data volume | Similar total scale may be possible, but exact counts depend on group sizes | Must grow with independent topology/profile groups and seeds |
| Principal limitation | Same synthetic environment and possibly seen endpoints | More expensive; group effects/confounding and synthetic realism remain |

## Final decisions

- **Recommended split strategy:** B, joint topology-group and traffic-profile-group
  holdout, with A-style exact and normalized trace-signature disjointness as an
  additional guard. Use A first only for pipeline validation or a clearly labeled
  intermediate synthetic experiment.
- **Required simulator changes:** explicit template catalog and variants; multiple
  materially different topology and traffic-profile configurations; deterministic
  group-aware assignment; stable signature generation/versioning; event-to-packet
  group provenance; split-local feature aggregation across packet, flow, temporal,
  host, and graph representations.
- **Required metadata/group identifiers:** `topology_id/version/group_id`,
  `traffic_profile_id/version/group_id`, `scenario_template_id/version`,
  `template_family_id`, scenario instance ID, actual flow ID, exact and normalized
  trace signatures with algorithm version, and a frozen `split_group_id`/assignment
  manifest. Keep these out of model features.
- **Validation rules:** disjoint run and held-out group IDs; no cross-split exact or
  normalized trace signatures; packet/flow/derived representation partition
  consistency; class/family presence and group counts; independent aggregate
  reconciliation; manifest/schema/hash freshness; report tuple, trace, template, and
  feature-row overlap separately.
- **Known limitations:** current v2 lacks the necessary group identifiers; 10/3/3
  independent runs are insufficient evidence of independent topology/profile groups;
  exact expected output sizes cannot be predicted without group-level volumes; the
  simulator remains synthetic and Scapy TCP is approximate; shared common protocols
  and feature values are expected and must not be mistaken for copied sessions.

Stop here: this report proposes design only; implementation, dataset generation, and
model training remain unperformed.
