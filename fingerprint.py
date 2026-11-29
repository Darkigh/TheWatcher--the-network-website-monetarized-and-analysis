"""Guesses what kind of device something is from its vendor, open ports and MAC address."""
import platform
import re
import subprocess

VM_PREFIXES = ("08:00:27", "52:54:00", "00:15:5D", "00:0C:29", "00:50:56", "00:1C:42", "00:16:3E")

VENDOR_TYPES = [   # (type, vendor keywords). First match wins.
    ("Game console", ["nintendo", "sony interactive"]),
    ("Raspberry Pi", ["raspberry"]),
    ("NAS storage", ["synology", "qnap", "western digital"]),
    ("Printer", ["canon", "epson", "brother", "kyocera", "xerox", "ricoh", "lexmark", "konica"]),
    ("IP camera", ["hikvision", "dahua", "axis comm", "reolink", "foscam", "amcrest", "uniview", "vivotek", "ezviz"]),
    ("Router / network device", ["mikrotik", "routerboard", "tp-link", "tplink", "netgear", "d-link", "dlink", "tenda",
                                 "zyxel", "huawei", "zte", "arris", "technicolor", "sagemcom", "sercomm", "ubiquiti",
                                 "cisco", "aruba", "ruckus", "juniper"]),
    ("Smart TV / media", ["roku", "vizio", "tcl", "hisense", "lg elec", "sony"]),
    ("Smart device / IoT", ["espressif", "tuya", "shelly", "sonoff", "amazon", "nest", "ring"]),
    ("Phone / tablet", ["xiaomi", "oppo", "vivo", "oneplus", "realme", "motorola", "murata"]),
    ("Apple device", ["apple"]),
    ("Samsung device", ["samsung"]),
    ("Laptop / PC", ["intel", "dell", "lenovo", "asustek", "acer", "msi", "gigabyte", "realtek", "hon hai", "foxconn",
                     "liteon", "azurewave", "compal", "quanta", "wistron", "pegatron", "hewlett", "microsoft"]),
]


def default_gateway():
    try:
        if platform.system() == "Windows":
            out = subprocess.run(["route", "print", "-4", "0.0.0.0"], capture_output=True, text=True,
                                 creationflags=0x08000000).stdout
            m = re.search(r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", out)
        else:
            out = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True).stdout
            m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
        return m.group(1) if m else None
    except Exception:
        return None


def classify(vendor, ports, mac, is_gateway=False, is_me=False):
    if is_me:
        return "This computer"
    if is_gateway:
        return "Router"
    v, p, mac = (vendor or "").lower(), set(ports or []), (mac or "").upper()
    if p & {9100, 631, 515}:
        return "Printer"
    if p & {554, 8554}:
        return "IP camera"
    if 62078 in p:
        return "iPhone / iPad"
    if mac.startswith(VM_PREFIXES):
        return "Virtual machine"
    for kind, keys in VENDOR_TYPES:
        if any(k in v for k in keys):
            return kind
    if p & {135, 445, 3389}:
        return "Windows PC"
    if p & {8008, 8009}:
        return "Smart TV / Chromecast"
    if 22 in p:
        return "Server / Linux device"
    try:
        if int(mac[:2], 16) & 2:          # randomized (private) MAC, typical for phones
            return "Phone / tablet"
    except ValueError:
        pass
    return "Unknown"
