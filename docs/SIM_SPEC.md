# Simulation Specification

The portable backend constructs bounded packets in memory with Scapy and writes one
PCAP per run. It does not open sockets, perform DNS resolution, or transmit packets on
any interface. All endpoints are private simulated addresses.

## Topology and application patterns

Three private clients communicate with simulated web, DNS, file, and monitor services
inside `10.10.0.0/24`. DNS names use the reserved `.test` suffix. HTTP/FTP-like payloads
contain only bounded synthetic requests and responses. No real credentials or user
data are included.

Valid DNS query/response packets include DNS questions. The synthetic UDP DoS-like
burst targets ports 80 or 9999, never port 53; its payload is not intended to represent
DNS. Packet feature extraction leaves DNS-header fields at the non-DNS sentinel unless
a DNS question is present.

Benign and synthetic attack-pattern traffic are configured independently. The initial
target is approximately 70% benign and 30% synthetic pattern packets; this is a
development choice and does not represent real-world traffic prevalence. Per-run packet
limits default to 250 for smoke tests, target 1,000–2,000 for development, and have a
hard maximum of 5,000.

## Ground-truth policy

Scenario event JSONL contains one record per generated scenario, including its label,
synthetic family, start/end timestamps, packet count, and observed network flow IDs.
Packet-link JSONL contains exactly one record per packet and identifies packet index,
scenario, scenario-flow, network flow instance, label, and synthetic pattern family.
Feature labels are derived from these links, not from thresholds.

These are synthetic pattern labels only. Names such as `port_scan`, `dos_burst`,
`failed_auth`, `connection_spike`, `udp_anomaly`, and `abnormal_packet_size` describe
bounded generated behaviors; they do not represent real attacks, real authentication
events, or real network impact. Authentication-like payloads use fixed fake tokens.

## Flow and label semantics

A network flow is a timeout-bounded canonical bidirectional 5-tuple:
`(source IP, destination IP, source port, destination port, protocol)`. Reverse packets
share the canonical tuple and flow-instance ID. The configured timeout defaults to 30
seconds; a gap exactly equal to the timeout remains in the same instance and a strictly
larger gap starts a new instance.

Scenario IDs and scenario-flow IDs are provenance identifiers, not network flow IDs.
If a network flow contains benign and malicious packets, its flow label is malicious.
All contributing scenario IDs and malicious pattern families are retained in the flow
record. Packet-level labels remain available independently.

## Reproducibility and limits

Independent deterministic random streams control scenario selection, packet properties,
and timing. Synthetic timestamps and packet bytes are deterministic for the same seed
and configuration; wall-clock metadata is excluded from replay comparisons. Generated
scenario blocks are shuffled by the seeded traffic stream before timestamps are
assigned. Packet order within each scenario/session and its packet-to-packet timing are
preserved. This avoids placing all benign traffic before all synthetic-pattern traffic
solely because of the label while retaining bounded session traces.

The fixed private topology and reusable scenario templates can result in repeated
5-tuples and byte-identical session traces across different runs. Run-separated splits
prevent run overlap but do not evaluate unseen endpoints or unseen traffic templates;
such claims require explicit topology/template-group holdouts.

Scapy TCP sequences are synthetic traces and do not reproduce the behavior of a complete
operating-system TCP stack, including its congestion control, retransmission, and socket
semantics. No model training or adaptive evidence acquisition is part of Phase 2.
