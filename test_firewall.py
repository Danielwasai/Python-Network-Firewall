
from scapy.all import IP, TCP, UDP

from packet_analyzer import analyze_packet
from firewall_engine import check_firewall


# Firewall rules
firewall_rules = [

    {
        "protocol": "TCP",
        "destination_port": 22,
        "source_ip": None,
        "action": "ALLOW"
    },

    {
        "protocol": "UDP",
        "destination_port": 53,
        "source_ip": None,
        "action": "ALLOW"
    },

    {
        "protocol": "TCP",
        "destination_port": 23,
        "source_ip": None,
        "action": "BLOCK"
    }

]


# IP addresses that must be blocked
blocked_ips = [
    "192.168.0.99"
]


# Simulated packets
test_packets = [

    IP(src="192.168.0.50", dst="192.168.0.109") / TCP(dport=22),

    IP(src="192.168.0.60", dst="192.168.0.109") / UDP(dport=53),

    IP(src="192.168.0.70", dst="192.168.0.109") / TCP(dport=23),

    IP(src="192.168.0.80", dst="192.168.0.109") / TCP(dport=80),

    IP(src="192.168.0.99", dst="192.168.0.109") / TCP(dport=22)

]


# Analyze and evaluate packets
for number, packet in enumerate(test_packets, start=1):

    packet_info = analyze_packet(packet)

    decision = check_firewall(
        packet_info,
        firewall_rules,
        blocked_ips
    )

    print(f"\nPACKET {number}")
    print("------------------------")
    print("Source IP:", packet_info["source_ip"])
    print("Protocol:", packet_info["protocol"])
    print("Destination port:", packet_info["destination_port"])
    print("Firewall decision:", decision)
