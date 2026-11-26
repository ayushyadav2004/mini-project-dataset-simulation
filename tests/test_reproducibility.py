from src.simulation.engine import PortableSimulationEngine


def test_fixed_seed_reproduces_pcap(tmp_path):
    first_root = tmp_path / "first"
    second_root = tmp_path / "second"
    first = PortableSimulationEngine(first_root, packet_limit=50)
    second = PortableSimulationEngine(second_root, packet_limit=50)
    first_metadata = first.simulate_run(3, 12345)
    second_metadata = second.simulate_run(3, 12345)
    first_pcap = (first_root / "raw" / f"{first_metadata['simulation_run_id']}.pcap").read_bytes()
    second_pcap = (second_root / "raw" / f"{second_metadata['simulation_run_id']}.pcap").read_bytes()
    assert first_pcap == second_pcap


def test_different_seed_changes_traffic(tmp_path):
    first = PortableSimulationEngine(tmp_path / "one", packet_limit=50)
    second = PortableSimulationEngine(tmp_path / "two", packet_limit=50)
    first_metadata = first.simulate_run(0, 1)
    second_metadata = second.simulate_run(0, 2)
    first_pcap = (tmp_path / "one/raw" / f"{first_metadata['simulation_run_id']}.pcap").read_bytes()
    second_pcap = (tmp_path / "two/raw" / f"{second_metadata['simulation_run_id']}.pcap").read_bytes()
    assert first_pcap != second_pcap
