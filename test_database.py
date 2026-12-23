
from database import (
    initialize_database,
    add_rule,
    get_rules,
    add_blocked_ip,
    get_blocked_ips
)


# Initialize database
initialize_database()


# Add a firewall rule
rule_id = add_rule(
    "TCP",
    22,
    "192.67.9.0",
    "BLOCK"
)

print("Added firewall rule ID:", rule_id)


# Add a blocked IP
result = add_blocked_ip("192.168.0.99")

if result:
    print("Blocked IP added successfully.")
else:
    print("This IP already exists in the database.")


# Display stored firewall rules
print("\nSTORED FIREWALL RULES")

for rule in get_rules():
    print(rule)


# Display blocked IPs
print("\nSTORED BLOCKED IP ADDRESSES")

for address in get_blocked_ips():
    print(address)
