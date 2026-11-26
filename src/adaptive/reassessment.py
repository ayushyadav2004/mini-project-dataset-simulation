from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable


def reassess(
    initial_probability: float,
    representations: list[str],
    flow_features: dict,
    log_path: str | Path | None = None,
) -> dict:
    additional = len(representations) - 1
    # A conservative, traceable synthetic effect: additional evidence may
    # increase confidence but never changes a label as a side-effect alone.
    reassessed_probability = min(0.99, initial_probability + 0.03 * additional)
    initial_decision = int(initial_probability >= 0.5)
    reassessed_decision = int(reassessed_probability >= 0.5)
    result = {
        "initial_decision": initial_decision,
        "reassessed_decision": reassessed_decision,
        "initial_probability": initial_probability,
        "reassessed_probability": reassessed_probability,
        "representations_used": representations,
        "additional_processing_cost": additional,
    }
    if log_path is not None:
        path = Path(log_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(result) + "\n")
    return result

