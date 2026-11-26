# Data Schema

Phase 2 writes CSV artifacts with independent schema versions. Every representation
manifest classifies every CSV column exactly once as a model `feature_columns` entry,
an `auxiliary_feature_columns` entry (derived but not in the approved model allowlist),
a `label_columns` entry, a `provenance_columns` entry, or a `metadata_columns` entry.
Validation rejects unclassified, unknown, or multiply classified columns. Labels,
provenance, metadata, and auxiliary features are not model inputs. CSV is the MVP format.

## Shared contracts

- Every PCAP packet has one packet-link JSONL record keyed by `(simulation_run_id,
  packet_index)`.
- Scenario event JSONL is scenario-level, not packet-level. Events record label,
  synthetic pattern family, timestamps, packet count, and contributing network flow IDs.
- `scenario_flow_id` identifies a generated scenario/session. `flow_id` identifies an
  actual canonical bidirectional 5-tuple instance observed in the PCAP.
- A flow is malicious when any packet in it is malicious. All scenario IDs and
  malicious pattern families are retained; packet-level ground truth is unchanged.
- Flow gaps exactly equal to the configured timeout remain in a flow. A strictly larger
  gap starts another flow instance.
- Manifests fingerprint the source PCAP, packet links, event truth, and output CSV, and
  record schema version, row count, packet count, and relevant extraction settings.
- Packet `relative_time` is elapsed time from the first packet. Scenario blocks are
  deterministically shuffled per seed while packet order and timing within each
  session are preserved; relative time is not intended to encode class.
- For non-DNS packets, DNS numeric fields use `-1`, and the DNS name is empty. DNS
  fields are populated only when a DNS question is parsed. The synthetic DoS burst
  does not target UDP port 53.
- Run-level split separation does not imply unique 5-tuples or unique byte-level session
  templates across splits. Reused private topology and deterministic session templates
  can produce repeated examples; do not treat the current split as an unseen-topology
  evaluation.

## Representations

| Representation | MVP output | Row identity | Main feature groups |
|---|---|---|---|
| Packet | `processed/packet_features/<run>_packets.csv` | One row per PCAP packet | Header/length fields, transport flags, payload lengths, DNS summary, canonical flow ID/direction |
| Flow | `processed/flow_features/<run>_flow.csv` | One timeout-bounded 5-tuple instance | Packet/byte totals, direction totals, duration/rates, interarrival/size summaries, protocol flags |
| Temporal | `processed/temporal_features/<run>_windows.csv` | Run, fixed window, and global/host scope | Packet/byte counts, protocol counts, endpoint/peer/port diversity |
| Host | `processed/host_features/<run>_hosts.csv` | Run and host | In/out packets/bytes, peers, destination ports, protocol and label counts |
| Graph edges | `processed/graph_features/<run>_edges.csv` | Run and directed host pair | Packet/byte totals, flow count, time span, reciprocity |
| Graph nodes | `processed/graph_features/<run>_nodes.csv` | Run and host | In/out degree, packet/byte totals, peer count |

Temporal windows use half-open intervals `[window_start, window_end)` aligned to the
run's first packet. The MVP omits empty windows. The configured default is one second;
global and per-host scopes are emitted.

Packet features do not export raw payload. Application content is synthetic and used
only for supported protocol parsing or payload-length measurements. The Scapy TCP
traces are not full operating-system TCP-stack captures.
