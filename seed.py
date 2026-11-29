"""Fills the database with sample data (times are relative to now) so you can demo
without scanning a real network.   python seed.py
Run it again any time to reset the demo data."""
import json
from datetime import datetime, timedelta

import db
import risk

db.init()
for table in ("devices", "threats", "metrics"):
    db.execute(f"DELETE FROM {table}")

now = datetime.now().replace(microsecond=0)
ago = lambda **kw: (now - timedelta(**kw)).isoformat()

# mac, ip, name, vendor, type, approved, ports, joined, switch, port, vlan
devices = [
    ("00:1A:2B:3C:4D:01", "192.168.10.1", "Core router", "MikroTik", "Router", 1, [22, 80], ago(days=300), None, None, None),
    ("00:1A:2B:3C:4D:02", "192.168.10.2", "Switch A", "Cisco", "Switch", 1, [22], ago(days=300), "Core router", "ether2", "10"),
    ("00:50:56:AA:10:10", "192.168.10.10", "File server", "Dell", "Server", 1, [22, 445, 3306], ago(days=260), "Switch A", "Gi0/3", "10"),
    ("3C:52:82:11:AB:21", "192.168.10.21", "Office PC 01", "HP", "Laptop", 1, [135], ago(days=230), "Switch A", "Gi0/5", "10"),
    ("00:17:C8:5E:35:01", "192.168.10.35", "Reception printer", "Kyocera", "Printer", 1, [80, 9100], ago(days=230), "Switch A", "Gi0/8", "10"),
    ("A4:14:37:7C:48:09", "192.168.10.48", "IP camera", "Hikvision", "IoT camera", 1, [23, 80, 554], ago(days=150), "Switch B", "Gi0/4", "20"),
    ("DC:A6:32:9F:77:E3", "192.168.10.77", "Unknown device", "Unknown", "Unknown", 0, [22, 8080], ago(hours=3), "Switch A", "Gi0/12", "10"),
]
for mac, ip, name, vendor, typ, ok, ports, joined, sw, port, vlan in devices:
    s = risk.score(ports, ok, 2 if mac.startswith("DC:A6") else 0)
    db.execute(
        "INSERT INTO devices (mac,ip,name,vendor,type,approved,open_ports,risk_score,risk,"
        "first_seen,last_seen,status,switch,port,vlan) VALUES (?,?,?,?,?,?,?,?,?,?,?,'online',?,?,?)",
        (mac, ip, name, vendor, typ, ok, json.dumps(ports), s, risk.level(s), joined, ago(minutes=1), sw, port, vlan))

threats = [  # type, sev, src_ip, src_mac, target, origin, location, protocol, volume, details, response, first, last, status
    ("Port scan", "crit", "192.168.10.77", "DC:A6:32:9F:77:E3", "192.168.10.0/24", "Internal", "Switch A, Gi0/12, VLAN 10", "TCP SYN, ports 1-1000", "14,000 packets to 14 hosts", "Scanned 1,000 ports on 14 hosts in 20 seconds.", "Block the source and review the device.", ago(minutes=8), ago(minutes=7), "Active"),
    ("ARP spoofing", "crit", "192.168.10.77", "DC:A6:32:9F:77:E3", "192.168.10.1", "Internal", "Switch A, Gi0/12, VLAN 10", "ARP replies", "212 forged ARP replies", "MAC of the gateway claimed by a second device.", "Quarantine the source and clear ARP tables.", ago(minutes=11), ago(minutes=7), "Active"),
    ("SSH brute force", "high", "203.0.113.54", None, "192.168.10.10", "External", "Core router ether1 (WAN)", "TCP 22", "46 failed logins (root, admin, ubuntu)", "46 failed logins in 3 minutes.", "Block the IP and enforce key-based login.", ago(minutes=38), ago(minutes=35), "Active"),
    ("Rogue DHCP server", "high", "192.168.10.90", "08:00:27:5D:90:11", "Broadcast", "Internal", "Switch B, Gi0/9, VLAN 10", "UDP 67/68", "17 unauthorized DHCP offers", "Offers from an unauthorized DHCP server.", "Enable DHCP snooping on the switch.", ago(minutes=55), ago(minutes=52), "Resolved"),
    ("Unknown device joined", "med", "192.168.10.77", "DC:A6:32:9F:77:E3", "Switch A, Gi0/12", "Internal", "Switch A, Gi0/12, VLAN 10", "DHCP request", "1 new MAC address", "New MAC address not in the inventory.", "Approve or block the device.", ago(hours=3), ago(hours=3), "Resolved"),
]
for t in threats:
    db.execute("INSERT INTO threats (type,severity,source_ip,source_mac,target,origin,location,protocol,volume,"
               "details,response,first_detected,last_detected,status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", t)

for i in range(40):
    db.execute("INSERT INTO metrics VALUES (?,?,?,?,?)",
               (ago(minutes=40 - i), "8.8.8.8", 14 + (i * 7) % 11, 2 + (i * 3) % 4, 0.0 if i % 13 else 1.5))
for n, (ip, lat, jit, loss) in enumerate([("192.168.10.1", 1.2, 0.2, 0), ("192.168.10.2", 1.9, 0.3, 0), ("192.168.10.10", 2.4, 0.5, 0),
                                       ("192.168.10.48", 7.8, 2.1, 4), ("192.168.10.77", 3.1, 0.9, 0)]):
    db.execute("INSERT OR REPLACE INTO links VALUES (?,?,?,?,?)", (ip, lat, jit, loss, ago(seconds=10 + n)))
for i in range(60):
    db.execute("INSERT INTO bandwidth VALUES (?,?,?,?)",
               (ago(minutes=60 - i), "Ethernet", round(20 + (i * 13) % 37 + i / 3, 2), round(3 + (i * 7) % 11, 2)))
db.execute("INSERT OR REPLACE INTO settings VALUES ('demo_data','true')")
db.execute("INSERT OR REPLACE INTO settings VALUES ('baselined','false')")
db.execute("INSERT OR REPLACE INTO settings VALUES ('auto_scan','false')")
db.execute("INSERT OR REPLACE INTO settings VALUES ('auto_monitor','false')")
print("Sample data loaded. Start the server: uvicorn main:app --port 8000")
