# Architecture

The system uses versioned configuration, deterministic seed streams, a portable packet
backend, independently versioned feature representations, and run-separated datasets.

Flow:

`topology + profiles -> scenario planner -> Scapy packets/PCAP + packet ground truth ->`
`packet/flow/temporal/host/graph CSVs + manifests -> validated run-level splits`

The Phase 2 MVP creates PCAPs in memory using Scapy and does not open sockets or send
packets. Scenario-level events and packet-level links are written separately. Network
flow instances are resolved from the serialized packet sequence using a shared
bidirectional 5-tuple and timeout tracker.

Labels and provenance may appear in representation CSVs for supervised alignment and
auditing; they are excluded from each representation's model-feature list. Model
training and adaptive evidence acquisition are outside the Phase 2 implementation.

Architectural principles are adapted from Verdandi:
- centralized configuration,
- independent seeded streams,
- explicit data contracts,
- replayable runs,
- train/test run separation,
- traceable provenance.
- bounded, synthetic-only traffic patterns,
- artifact manifests fingerprinting both sources and outputs.
No Verdandi industrial or sensor implementation is reused.

