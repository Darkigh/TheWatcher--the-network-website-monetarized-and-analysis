"""Risk score per device. Weights are easy to explain and tune in the report.

score = exposed risky services + (10 if the device is not approved yet) + 30 for each ACTIVE ATTACK
involving the device. A harmless "unknown device joined" notice is not an attack and adds nothing.
"""

DANGEROUS_PORTS = {      # port: points
    21: 30,    # FTP (no encryption)
    23: 40,    # Telnet (no encryption)
    3389: 25,  # Remote Desktop
    5900: 25,  # VNC
    3306: 15,  # database open to the network
    1883: 10,  # MQTT
    445: 8,    # SMB (normal on Windows, small weight)
    139: 4,    # NetBIOS
}


def score(open_ports, approved, active_threats):
    s = sum(DANGEROUS_PORTS.get(p, 0) for p in open_ports)
    s += 0 if approved else 10
    s += 30 * active_threats
    return min(s, 100)


def level(s):
    return "low" if s < 30 else "med" if s < 60 else "high"
