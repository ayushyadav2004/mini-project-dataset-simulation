from scapy.all import Ether, IP, TCP, UDP

from src.features.flow_keys import packet_flow_key


def test_bidirectional_tcp_flow_key():
    forward = Ether()/IP(src="10.10.0.101", dst="10.10.0.10")/TCP(sport=40000, dport=80)
    reverse = Ether()/IP(src="10.10.0.10", dst="10.10.0.101")/TCP(sport=80, dport=40000)
    assert packet_flow_key(forward).flow_id() == packet_flow_key(reverse).flow_id()


def test_udp_flow_key_is_canonical():
    one = Ether()/IP(src="10.10.0.102", dst="10.10.0.53")/UDP(sport=53000, dport=53)
    reverse = Ether()/IP(src="10.10.0.53", dst="10.10.0.102")/UDP(sport=53, dport=53000)
    assert packet_flow_key(one).flow_id() == packet_flow_key(reverse).flow_id()
