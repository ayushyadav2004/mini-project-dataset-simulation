from src.simulation.engine import PortableSimulationEngine


def test_reproducibility(tmp_path):
    first = PortableSimulationEngine(tmp_path, packet_limit=40)
    second = PortableSimulationEngine(tmp_path / "second", packet_limit=40)
    a = first.simulate_run(0, 42)
    b = second.simulate_run(0, 42)
    assert a["packet_count"] == b["packet_count"] == 40
    pcap_a = (tmp_path / "raw" / f"{a['simulation_run_id']}.pcap").read_bytes()
    pcap_b = (tmp_path / "second/raw" / f"{b['simulation_run_id']}.pcap").read_bytes()
    assert pcap_a == pcap_b
