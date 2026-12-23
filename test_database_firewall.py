
from firewall_engine import check_firewall_from_database


# Test 1: Packet matching the stored TCP blocking rule
packet_1 = {
    "source_ip": "192.67.9.0",
    "destination_ip": "192.168.0.109",
    "protocol": "TCP",
    "source_port": 51500,
    "destination_port": 22,
    "tcp_flags": "S"
}


# Test 2: Packet from a blocked IP address
packet_2 = {
    "source_ip": "192.168.0.99",
    "destination_ip": "192.168.0.109",
    "protocol": "TCP",
    "source_port": 52000,
    "destination_port": 80,
    "tcp_flags": "S"
}


# Test 3: Packet with no matching rule
packet_3 = {
    "source_ip": "192.168.0.50",
    "destination_ip": "192.168.0.109",
    "protocol": "TCP",
    "source_port": 53000,
    "destination_port": 443,
    "tcp_flags": "S"
}


print("\nDATABASE-DRIVEN FIREWALL TEST")

print("\nTest 1: Stored TCP port 22 blocking rule")
result_1 = check_firewall_from_database(packet_1)
print("Expected: BLOCK")
print("Actual:", result_1)


print("\nTest 2: Blocked source IP")
result_2 = check_firewall_from_database(packet_2)
print("Expected: BLOCK")
print("Actual:", result_2)


print("\nTest 3: No matching firewall rule")
result_3 = check_firewall_from_database(packet_3)
print("Expected: BLOCK")
print("Actual:", result_3)


# Verify all test results
if (
    result_1 == "BLOCK"
    and result_2 == "BLOCK"
    and result_3 == "BLOCK"
):
    print("\nALL DATABASE FIREWALL TESTS PASSED.")

else:
    print("\nSOME TESTS FAILED.")
