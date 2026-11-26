# Implementation Plan

## Status
- [x] Phase 0: workspace and environment audit
- [x] Phase 1: reproducible portable PCAP simulation
- [x] Phase 2: packet and flow extraction (temporal/contextual schemas prepared for later extension)
- [x] Phase 3: run-separated datasets and schema validation
- [x] Phase 4: Random Forest and Isolation Forest baselines
- [x] Phase 5: adaptive evidence acquisition
- [x] Phase 6: risk scoring and traceable adaptive event logs
- [x] Phase 7: bounded live simulated-clock playback
- [x] Phase 8: test suite and end-to-end smoke validation

## Phase 0 findings
- Host: Windows 11.
- Python: 3.14.0.
- Portable backend: Scapy PCAP generation with private 10.10.0.0/24 addresses.
- Optional isolated-network backend is not required for the MVP.

## Verification
- [x] Phase A: source and artifact inspection completed.
- [x] Phase B: canonical bidirectional flow keys and ground-truth validation implemented.
- [x] Phase C: metadata and feature artifact freshness validation implemented.
- [x] Phase D: run-42 re-extracted and validated datasets regenerated.
- [x] Phase E: pytest suite and isolated CLI smoke completed.
- `python -m pytest -q`: 14 tests passed.
- `python -m src.cli smoke`: simulation, feature extraction, dataset splitting,
  validation, training, and unseen-run evaluation completed successfully.
- `python -m src.cli live --packet-limit 20 --seed 77`: bounded simulated-clock
  playback completed successfully.
- `python -m src.cli detect --input data/datasets/test.csv`: adaptive detection
  events and risk categories produced successfully.

## Known limitations
- Packet, temporal, and contextual representations are represented as schemas and
  derived fields but are not yet separate production model inputs.
- The live mode is simulated-clock playback, not actual OS packet capture.
- Synthetic accuracy and adaptive improvements must not be treated as real-world performance.

