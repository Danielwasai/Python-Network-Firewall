
from scapy.all import IP, TCP, UDP, ICMP


def analyze_packet(packet):
    """
    Analyze a network packet and extract important information.
    """

    # Check whether the packet contains an IP layer
    if not packet.haslayer(IP):
        return None

    # Extract IP addresses
    source_ip = packet[IP].src
    destination_ip = packet[IP].dst

    # Initialize packet information
    source_port = None
    destination_port = None
    tcp_flags = None

    # Identify the transport protocol
    if packet.haslayer(TCP):
        protocol = "TCP"

        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

        # Extract TCP flags
        tcp_flags = str(packet[TCP].flags)

    elif packet.haslayer(UDP):
        protocol = "UDP"

        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    elif packet.haslayer(ICMP):
        protocol = "ICMP"

    else:
        protocol = "OTHER"

    # Store all extracted information
    packet_info = {
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "protocol": protocol,
        "source_port": source_port,
        "destination_port": destination_port,
        "tcp_flags": tcp_flags
    }

    return packet_info

