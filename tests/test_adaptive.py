from src.adaptive.sufficiency import assess_sufficiency
from src.adaptive.gap_detector import detect_gaps
from src.adaptive.evidence_controller import select_representations
from src.adaptive.reassessment import reassess


def test_adaptive_trace():
    sufficiency = assess_sufficiency(0.52)
    gaps = detect_gaps({"packet_count": 1, "duration": 0.001, "src_port_diversity": 1})
    representations = select_representations(gaps, sufficiency)
    decision = reassess(0.52, representations, {})
    assert not sufficiency["sufficient"]
    assert "packet" in representations
    assert "representations_used" in decision
