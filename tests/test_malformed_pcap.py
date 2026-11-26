from scapy.all import PcapReader
from scapy.error import Scapy_Exception


def test_truncated_pcap_is_safe(tmp_path):
    path = tmp_path / "truncated.pcap"
    path.write_bytes(b"not a pcap")
    try:
        with PcapReader(str(path)) as reader:
            list(reader)
    except (Scapy_Exception, EOFError, OSError, ValueError, TypeError):
        return
    raise AssertionError("Malformed PCAP should not be accepted")
