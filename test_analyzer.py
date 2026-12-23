
from scapy.all import IP, TCP, UDP

from packet_analyzer import analyze_packet


# Create a simulated TCP packet
tcp_packet = (
    IP(src="192.168.0.50", dst="192.168.0.109")
    / TCP(sport=51500, dport=22, flags="S")
)

# Analyze the packet
result = analyze_packet(tcp_packet)

# Display the result
print("TCP PACKET ANALYSIS")
print(result)


# Create a simulated UDP packet
udp_packet = (
    IP(src="192.168.0.60", dst="192.168.0.109")
    / UDP(sport=53000, dport=53)
)

# Analyze the UDP packet
result = analyze_packet(udp_packet)

print("\nUDP PACKET ANALYSIS")
print(result)
