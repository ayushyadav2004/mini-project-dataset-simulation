def detect_gaps(flow_features: dict) -> list[str]:
    gaps = []
    if float(flow_features.get("packet_count", 0)) < 2:
        gaps.append("packet-level evidence unavailable")
    if float(flow_features.get("duration", 0)) < 0.01:
        gaps.append("temporal variation unavailable")
    if float(flow_features.get("src_port_diversity", 1)) == 1:
        gaps.append("contextual connection diversity unavailable")
    return gaps

