
import sqlite3


DATABASE_NAME = "firewall.db"


def connect_database():
    """Connect to the SQLite database."""

    connection = sqlite3.connect(DATABASE_NAME)

    return connection


def initialize_database():
    """Create the database tables if they do not exist."""

    connection = connect_database()
    cursor = connection.cursor()

    # Table for firewall rules
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS firewall_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            protocol TEXT NOT NULL,
            destination_port INTEGER,
            source_ip TEXT,
            action TEXT NOT NULL
        )
    """)

    # Table for blocked IP addresses
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS blocked_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL UNIQUE
        )
    """)

    connection.commit()
    connection.close()


def add_rule(protocol, destination_port, source_ip, action):
    """Save a firewall rule."""

    connection = connect_database()
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO firewall_rules
        (protocol, destination_port, source_ip, action)
        VALUES (?, ?, ?, ?)
    """, (protocol, destination_port, source_ip, action))

    connection.commit()

    rule_id = cursor.lastrowid

    connection.close()

    return rule_id


def get_rules():
    """Retrieve all firewall rules."""

    connection = connect_database()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT id, protocol, destination_port, source_ip, action
        FROM firewall_rules
        ORDER BY id
    """)

    rules = cursor.fetchall()

    connection.close()

    return rules


def delete_rule(rule_id):
    """Delete a firewall rule using its ID."""

    connection = connect_database()
    cursor = connection.cursor()

    cursor.execute(
        "DELETE FROM firewall_rules WHERE id = ?",
        (rule_id,)
    )

    deleted = cursor.rowcount > 0

    connection.commit()
    connection.close()

    return deleted


def add_blocked_ip(ip_address):
    """Save an IP address to the blocked list."""

    connection = connect_database()
    cursor = connection.cursor()

    try:
        cursor.execute("""
            INSERT INTO blocked_ips (ip_address)
            VALUES (?)
        """, (ip_address,))

        connection.commit()
        return True

    except sqlite3.IntegrityError:
        return False

    finally:
        connection.close()


def get_blocked_ips():
    """Retrieve all blocked IP addresses."""

    connection = connect_database()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT id, ip_address
        FROM blocked_ips
        ORDER BY id
    """)

    addresses = cursor.fetchall()

    connection.close()

    return addresses


def delete_blocked_ip(ip_id):
    """Remove an IP address using its database ID."""

    connection = connect_database()
    cursor = connection.cursor()

    cursor.execute(
        "DELETE FROM blocked_ips WHERE id = ?",
        (ip_id,)
    )

    deleted = cursor.rowcount > 0

    connection.commit()
    connection.close()

    return deleted


if __name__ == "__main__":
    initialize_database()
    print("Firewall database initialized successfully.")
