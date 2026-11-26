def assess_sufficiency(probability: float, capture_complete: bool = True, representation_coverage: float = 1.0) -> dict:
    confidence = max(probability, 1.0 - probability)
    sufficient = capture_complete and representation_coverage >= 0.5 and confidence >= 0.65
    return {
        "sufficient": sufficient,
        "confidence": confidence,
        "capture_complete": capture_complete,
        "representation_coverage": representation_coverage,
        "rule": "capture complete and coverage >= 0.5 and confidence >= 0.65",
    }

