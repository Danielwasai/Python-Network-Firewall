
from database import get_rules, get_blocked_ips


def load_firewall_configuration():
    """
    Load firewall rules and blocked IP addresses from SQLite.

    Convert database records into the formats
    expected by the firewall engine.
    """

    database_rules = get_rules()
    database_blocked_ips = get_blocked_ips()

    firewall_rules = []

    # Convert database rule tuples into dictionaries
    for rule in database_rules:

        rule_id, protocol, port, source_ip, action = rule

        firewall_rules.append({
            "id": rule_id,
            "protocol": protocol,
            "destination_port": port,
            "source_ip": source_ip,
            "action": action
        })

    # Extract IP addresses from database tuples
    blocked_ips = []

    for ip_record in database_blocked_ips:

        ip_id, ip_address = ip_record

        blocked_ips.append(ip_address)

    return firewall_rules, blocked_ips


def check_firewall(packet_info, rules, blocked_ips=None):
    """
    Evaluate a packet against firewall rules.

    Checks:
    1. Blocked source IP addresses
    2. Protocol
    3. Destination port
    4. Specific source IP rules

    Returns ALLOW or BLOCK.
    """

    if blocked_ips is None:
        blocked_ips = []

    source_ip = packet_info["source_ip"]

    # Check whether the source IP is blocked
    if source_ip in blocked_ips:
        return "BLOCK"

    # Evaluate configured firewall rules
    for rule in rules:

        if rule["protocol"] != packet_info["protocol"]:
            continue

        if rule["destination_port"] is not None:

            if rule["destination_port"] != packet_info["destination_port"]:
                continue

        if rule["source_ip"] is not None:

            if rule["source_ip"] != source_ip:
                continue

        # First matching rule determines the decision
        return rule["action"]

    # Default-deny policy
    return "BLOCK"


def check_firewall_from_database(packet_info):
    """
    Load configuration from SQLite and evaluate a packet.
    """

    rules, blocked_ips = load_firewall_configuration()

    return check_firewall(
        packet_info,
        rules,
        blocked_ips
    )

