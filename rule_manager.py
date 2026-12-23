
import ipaddress

from database import (
    initialize_database,
    add_rule as save_rule,
    get_rules,
    delete_rule,
    add_blocked_ip as save_blocked_ip,
    get_blocked_ips,
    delete_blocked_ip
)


def validate_ip(address):
    """Check whether an address is a valid IPv4 address."""

    try:
        ipaddress.IPv4Address(address)
        return True

    except ipaddress.AddressValueError:
        return False


def get_valid_ip(message):
    """Request an IP address until a valid one is entered."""

    while True:
        address = input(message).strip()

        if validate_ip(address):
            return address

        print("Invalid IPv4 address. Try again.")


def get_valid_port():
    """Get a valid port or None for any port."""

    while True:
        value = input(
            "Destination port (1-65535, or Enter for any port): "
        ).strip()

        if value == "":
            return None

        try:
            port = int(value)

            if 1 <= port <= 65535:
                return port

            print("Port must be between 1 and 65535.")

        except ValueError:
            print("Enter a valid number.")


def add_firewall_rule():
    """Create and save a firewall rule in SQLite."""

    print("\n--- ADD FIREWALL RULE ---")

    protocols = ["TCP", "UDP", "ICMP", "OTHER"]

    for protocol in protocols:
        print("-", protocol)

    while True:
        protocol = input("Enter protocol: ").strip().upper()

        if protocol in protocols:
            break

        print("Invalid protocol. Try again.")

    if protocol in ["TCP", "UDP"]:
        destination_port = get_valid_port()
    else:
        destination_port = None

    while True:
        source_ip = input(
            "Source IP (press Enter for any source): "
        ).strip()

        if source_ip == "":
            source_ip = None
            break

        if validate_ip(source_ip):
            break

        print("Invalid IPv4 address. Try again.")

    while True:
        action = input("Action (ALLOW/BLOCK): ").strip().upper()

        if action in ["ALLOW", "BLOCK"]:
            break

        print("Invalid action.")

    rule_id = save_rule(
        protocol,
        destination_port,
        source_ip,
        action
    )

    print("\nFirewall rule saved successfully.")
    print("Database rule ID:", rule_id)


def view_rules():
    """Display firewall rules stored in SQLite."""

    print("\n--- FIREWALL RULES ---")

    rules = get_rules()

    if not rules:
        print("No firewall rules configured.")
        return

    for rule in rules:
        rule_id, protocol, port, source, action = rule

        if port is None:
            port = "ANY"

        if source is None:
            source = "ANY"

        print(f"\nRule ID: {rule_id}")
        print("Protocol:", protocol)
        print("Destination port:", port)
        print("Source IP:", source)
        print("Action:", action)


def remove_firewall_rule():
    """Delete a rule using its database ID."""

    view_rules()

    rules = get_rules()

    if not rules:
        return

    try:
        rule_id = int(input("\nEnter database rule ID to remove: "))

        if delete_rule(rule_id):
            print("Firewall rule deleted successfully.")
        else:
            print("No rule found with that ID.")

    except ValueError:
        print("Enter a valid numeric ID.")


def add_blocked_address():
    """Save a blocked IP address in SQLite."""

    print("\n--- BLOCK IP ADDRESS ---")

    address = get_valid_ip("Enter IP address to block: ")

    if save_blocked_ip(address):
        print(address, "saved to the blocked IP database.")
    else:
        print("This IP address is already blocked.")


def view_blocked_addresses():
    """Display blocked IP addresses stored in SQLite."""

    print("\n--- BLOCKED IP ADDRESSES ---")

    addresses = get_blocked_ips()

    if not addresses:
        print("No blocked IP addresses.")
        return

    for ip_id, address in addresses:
        print(f"ID: {ip_id} | IP address: {address}")


def remove_blocked_address():
    """Delete a blocked IP using its database ID."""

    view_blocked_addresses()

    addresses = get_blocked_ips()

    if not addresses:
        return

    try:
        ip_id = int(input("\nEnter blocked IP database ID: "))

        if delete_blocked_ip(ip_id):
            print("Blocked IP removed successfully.")
        else:
            print("No blocked IP found with that ID.")

    except ValueError:
        print("Enter a valid numeric ID.")


def main():
    """Display the firewall management menu."""

    initialize_database()

    while True:
        print("\n================================")
        print("       FIREWALL RULE MANAGER")
        print("================================")
        print("1. Add firewall rule")
        print("2. View firewall rules")
        print("3. Remove firewall rule")
        print("4. Add blocked IP")
        print("5. View blocked IPs")
        print("6. Remove blocked IP")
        print("7. Exit")
        print("================================")

        choice = input("Select an option: ").strip()

        if choice == "1":
            add_firewall_rule()

        elif choice == "2":
            view_rules()

        elif choice == "3":
            remove_firewall_rule()

        elif choice == "4":
            add_blocked_address()

        elif choice == "5":
            view_blocked_addresses()

        elif choice == "6":
            remove_blocked_address()

        elif choice == "7":
            print("Exiting Firewall Rule Manager.")
            break

        else:
            print("Invalid selection. Choose 1-7.")


if __name__ == "__main__":
    main()
