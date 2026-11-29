"""Device discovery. Run with sudo/root for the best results.

    sudo python scanner.py                      # scans the network this computer is on
    sudo python scanner.py 192.168.10.0/24      # or a specific subnet
"""
import ipaddress
import json
import re
import sys

import db
import fingerprint
import risk

PORT_LIST = [21, 22, 23, 80, 135, 139, 443, 445, 515, 554, 631, 1883, 3306, 3389, 5900, 8008, 8009, 8080, 8554, 9100, 62078]
CREATE_NO_WINDOW = 0x08000000


# ---------------------------------------------------------------- helpers
def _setting(key, default=""):
    rows = db.query("SELECT value FROM settings WHERE key=?", (key,))
    return rows[0]["value"] if rows else default


def _set_setting(key, value):
    db.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", (key, value))


def local_ip():
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def local_mac(ip):
    """MAC of the adapter that owns this IP (so this computer is not listed with a wrong MAC)."""
    try:
        import socket
        import psutil
        for name, addrs in psutil.net_if_addrs().items():
            if any(a.family == socket.AF_INET and a.address == ip for a in addrs):
                for a in addrs:
                    if a.family == psutil.AF_LINK and a.address:
                        return a.address.upper().replace("-", ":")
    except Exception:
        pass
    import uuid
    n = f"{uuid.getnode():012X}"
    return ":".join(n[i:i + 2] for i in range(0, 12, 2))


def detect_subnet():
    """The /24 this computer is on, e.g. 192.168.1.0/24 (no traffic is sent)."""
    ip = local_ip() or "192.168.1.10"
    return ip.rsplit(".", 1)[0] + ".0/24"


# ---------------------------------------------------------------- finding devices
def parse_arp(text, net):
    """Reads IP and MAC pairs from `arp -a` (Windows), `arp -an` (Linux/macOS) or /proc/net/arp."""
    found = {}
    for line in text.splitlines():
        m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3}).*?([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})", line)
        if not m:
            continue
        ip, mac = m.group(1), m.group(2).upper().replace("-", ":")
        try:
            if ipaddress.ip_address(ip) not in net or ip == str(net.broadcast_address):
                continue
        except ValueError:
            continue
        if mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00") or mac.startswith("01:00:5E"):
            continue
        found[ip] = mac
    return found


def neighbors():
    """The operating system's neighbor table with its state: {ip: (mac, 'reachable'|'stale'|...)}.
    'reachable' means the device answered recently, 'stale' means it is only remembered."""
    import platform
    import subprocess
    out = {}
    try:
        if platform.system() == "Windows":
            cmd = ["powershell", "-NoProfile", "-Command",
                   "Get-NetNeighbor -AddressFamily IPv4 | ForEach-Object { $_.IPAddress + ',' + $_.LinkLayerAddress + ',' + $_.State }"]
            text = subprocess.run(cmd, capture_output=True, text=True, timeout=20, creationflags=CREATE_NO_WINDOW).stdout
            for line in text.splitlines():
                p = line.strip().split(",")
                if len(p) == 3 and p[1]:
                    out[p[0]] = (p[1].upper().replace("-", ":"), p[2].lower())
        else:
            text = subprocess.run(["ip", "neigh", "show"], capture_output=True, text=True, timeout=10).stdout
            for line in text.splitlines():
                m = re.match(r"(\d+\.\d+\.\d+\.\d+) .*lladdr ([0-9a-fA-F:]{17}) (\w+)", line)
                if m:
                    out[m.group(1)] = (m.group(2).upper(), m.group(3).lower())
    except Exception:
        return {}
    return out


def tcp_alive(ip):
    """True if the host answers a TCP probe (an open port or a refusal both prove it is there)."""
    import errno
    import socket
    for port in (80, 443, 445, 135, 22, 62078):
        s = socket.socket()
        s.settimeout(0.4)
        try:
            if s.connect_ex((ip, port)) in (0, errno.ECONNREFUSED, 10061):
                return True
        except OSError:
            pass
        finally:
            s.close()
    return False


def sweep_scan(subnet):
    """Works without Npcap or admin rights. Pings every address (which makes the OS ask for its MAC),
    then keeps only devices that really answered. Old entries the OS merely remembers are ignored,
    so devices that left the network do not show up."""
    import platform
    import subprocess
    import time
    from concurrent.futures import ThreadPoolExecutor

    net = ipaddress.ip_network(subnet, strict=False)
    hosts = [str(h) for h in net.hosts()][:1024]
    win = platform.system() == "Windows"
    flags = CREATE_NO_WINDOW if win else 0
    replied = set()

    def ping(ip):
        cmd = ["ping", "-n", "1", "-w", "700", ip] if win else ["ping", "-c", "1", "-W", "1", ip]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, creationflags=flags)
            if "ttl=" in r.stdout.lower():          # a real echo reply (not "destination unreachable")
                replied.add(ip)
        except OSError:
            pass

    with ThreadPoolExecutor(64) as ex:
        list(ex.map(ping, hosts))
    time.sleep(4)                                   # let the OS finish verifying neighbors

    result = {}
    nb = neighbors()
    if nb:
        for ip, (mac, state) in nb.items():
            try:
                if ipaddress.ip_address(ip) not in net or ip == str(net.broadcast_address):
                    continue
            except ValueError:
                continue
            if mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00") or mac.startswith("01:00:5E"):
                continue
            if ip in replied or state == "reachable":
                result[ip] = mac
    else:                                           # no neighbor table: fall back to arp -a, stricter checks
        try:
            out = subprocess.run(["arp", "-a"] if win else ["arp", "-an"], capture_output=True,
                                 text=True, creationflags=flags).stdout
        except OSError:
            out = open("/proc/net/arp").read()
        for ip, mac in parse_arp(out, net).items():
            if ip in replied or tcp_alive(ip):
                result[ip] = mac

    me = local_ip()
    if me and ipaddress.ip_address(me) in net:      # this computer is not in its own table
        result[me] = local_mac(me)
    return list(result.items())


def arp_scan(subnet):
    """Best method first (raw ARP with Scapy and Npcap); otherwise the sweep method."""
    try:
        from scapy.all import ARP, Ether, srp
        pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet)
        answered, _ = srp(pkt, timeout=3, retry=1, verbose=False)
        return [(rcv.psrc, rcv.hwsrc.upper()) for _, rcv in answered]
    except Exception:
        return sweep_scan(subnet)


# ---------------------------------------------------------------- learning about each device
def vendor_of(mac):
    try:
        from scapy.all import conf
        return conf.manufdb._get_manuf(mac) or "Unknown"
    except Exception:
        return "Unknown"


def open_ports(ip):
    """Open TCP ports. Uses nmap when it is installed, otherwise a quick built-in check."""
    import shutil
    if shutil.which("nmap"):
        try:
            import nmap
            nm = nmap.PortScanner()
            nm.scan(ip, ",".join(map(str, PORT_LIST)), arguments="-T4 --open")
            if ip in nm.all_hosts() and "tcp" in nm[ip]:
                return sorted(nm[ip]["tcp"].keys())
            return []
        except Exception:
            pass
    import socket
    from concurrent.futures import ThreadPoolExecutor

    def check(port):
        s = socket.socket()
        s.settimeout(0.5)
        try:
            return port if s.connect_ex((ip, port)) == 0 else None
        except OSError:
            return None
        finally:
            s.close()

    with ThreadPoolExecutor(len(PORT_LIST)) as ex:
        return sorted(p for p in ex.map(check, PORT_LIST) if p)


def hostname_of(ip):
    import socket
    try:
        name = socket.gethostbyaddr(ip)[0].split(".")[0]
        return name if name and name != ip else None
    except Exception:
        return None


def active_attack_count(mac, ip):
    """Active attacks involving this device. The harmless 'Unknown device joined' notice is not counted."""
    rows = db.query(
        "SELECT COUNT(*) AS n FROM threats WHERE status='Active' AND type != 'Unknown device joined' "
        "AND (source_mac=? OR source_ip=?)", (mac, ip))
    return rows[0]["n"]


def one_per_mac(found, gateway):
    """Some routers answer ARP for many addresses (proxy ARP). Keep a single entry per MAC."""
    groups = {}
    for ip, mac in found:
        groups.setdefault(mac, []).append(ip)
    out = []
    for mac, ips in groups.items():
        ips = sorted(set(ips), key=ipaddress.ip_address)
        out.append((gateway if gateway in ips else ips[0], mac))
    return out


# ---------------------------------------------------------------- the scan
def scan(subnet, baseline=False, check_ports=True):
    import socket
    from concurrent.futures import ThreadPoolExecutor

    started = db.now()
    new_alerts = []
    if _setting("baselined") != "true":
        # first real scan: remove demo data and trust whatever is already on the network
        if _setting("demo_data") == "true":
            for t in ("devices", "threats", "links", "metrics", "bandwidth"):
                db.execute(f"DELETE FROM {t}")
            _set_setting("demo_data", "false")
            _set_setting("auto_scan", "true")
            _set_setting("auto_monitor", "true")
        baseline = True
    gateway = fingerprint.default_gateway() or subnet.replace(".0/24", ".1")
    found = one_per_mac(arp_scan(subnet), gateway)
    me = local_ip()

    def probe(item):
        ip = item[0]
        return (open_ports(ip) if check_ports else []), hostname_of(ip)

    with ThreadPoolExecutor(8) as ex:
        info = list(ex.map(probe, found))

    for (ip, mac), (ports, host) in zip(found, info):
        vendor = vendor_of(mac) or "Unknown"
        try:
            import intel
            vendor = intel.mac_vendor(mac) or vendor      # full maker name when the MacVendors key is set
        except Exception:
            pass
        kind = fingerprint.classify(vendor, ports, mac, ip == gateway, ip == me)
        host = socket.gethostname() if ip == me else host
        existing = db.query("SELECT * FROM devices WHERE mac=?", (mac,))
        if existing:
            d = existing[0]
            name = host if host and (not d["name"] or d["name"].startswith("Device ")) else d["name"]
            kind = kind if kind != "Unknown" else d["type"]
            sc = risk.score(ports, d["approved"], active_attack_count(mac, ip))
            db.execute(
                "UPDATE devices SET ip=?, name=?, vendor=?, type=?, status='online', last_seen=?, "
                "open_ports=?, risk_score=?, risk=? WHERE mac=?",
                (ip, name, vendor if vendor != "Unknown" else d["vendor"], kind, db.now(),
                 json.dumps(ports), sc, risk.level(sc), mac))
        else:
            approved = 1 if baseline else 0
            sc = risk.score(ports, approved, 0)
            db.execute(
                "INSERT INTO devices (mac, ip, name, vendor, type, status, approved, open_ports, "
                "risk_score, risk, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (mac, ip, host or f"Device {ip}", vendor, kind, "online", approved,
                 json.dumps(ports), sc, risk.level(sc), db.now(), db.now()))
            if not approved:
                db.execute(
                    "INSERT INTO threats (type, severity, source_ip, source_mac, target, origin, "
                    "location, protocol, volume, details, response, first_detected, last_detected) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("Unknown device joined", "med", ip, mac, subnet, "Internal", "Not mapped yet",
                     "ARP", "1 new MAC address", "New MAC address not in the inventory.",
                     "Approve or block the device.", db.now(), db.now()))
                new_alerts.append({"type": "Unknown device joined", "severity": "med", "source": ip,
                                   "target": subnet, "extra": f"{vendor}, {kind}"})
    db.execute("UPDATE devices SET status='offline' WHERE last_seen < ?", (started,))
    _set_setting("baselined", "true")
    try:
        import notifier
        notifier.alerts(new_alerts)
    except Exception:
        pass
    return len(found)


if __name__ == "__main__":
    db.init()
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    subnet = args[0] if args else detect_subnet()
    print("Scanning", subnet)
    print(f"Scan finished: {scan(subnet, baseline='--baseline' in sys.argv)} devices found")
