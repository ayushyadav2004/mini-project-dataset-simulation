def select_representations(gaps: list[str], sufficiency: dict) -> list[str]:
    selected = ["flow"]
    if sufficiency["sufficient"]:
        return selected
    if "packet-level evidence unavailable" in gaps:
        selected.append("packet")
    if "temporal variation unavailable" in gaps:
        selected.append("temporal")
    if "contextual connection diversity unavailable" in gaps:
        selected.append("contextual")
    return list(dict.fromkeys(selected))

