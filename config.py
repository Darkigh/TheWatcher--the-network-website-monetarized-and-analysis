"""Reads your keys from the .env file in this folder. Names are matched loosely, so
TELEGRAM_BOT_TOKEN, AbuseIPDB_plus_IP, NVD_CVE_lookup, ipinfo and Macvender all work.
Keys are never sent to the website and never written to the database."""
import os
import re
from pathlib import Path

HERE = Path(__file__).parent
ENV_FILE = HERE / ".env"
TOKEN_RE = re.compile(r"^\d{5,}:[\w-]{20,}$")
_cache = {"mtime": None, "vals": {}}

SERVICES = {   # id: (display name, name pattern, what it adds)
    "telegram": ("Telegram", "TELEGRAM", "Sends alerts to your phone"),
    "abuseipdb": ("AbuseIPDB", "ABUSEIPDB", "Reputation score of an attacker IP"),
    "ipinfo": ("IPinfo", "IPINFO", "Country and network owner of an IP"),
    "nvd": ("NVD (CVE database)", "NVD", "Known vulnerabilities for a device maker"),
    "macvendors": ("MacVendors", "MACVEND", "Vendor name from the MAC address"),
}


def _values():
    try:
        mtime = ENV_FILE.stat().st_mtime if ENV_FILE.exists() else None
    except OSError:
        mtime = None
    if mtime != _cache["mtime"] or mtime is None:
        vals = {}
        if mtime is not None:
            for line in ENV_FILE.read_text(encoding="utf-8-sig", errors="ignore").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = re.sub(r"^export\s+", "", k.strip())
                v = v.strip().strip('"').strip("'").strip()
                if k and v:
                    vals[k] = v
        _cache.update(mtime=mtime, vals=vals)
    return _cache["vals"]


def _norm(name):
    return re.sub(r"[^A-Z0-9]", "", name.upper())


def find(service):
    """(variable name, value) of the first matching line, or (None, '')."""
    pattern = SERVICES[service][1]
    for k, v in _values().items():
        n = _norm(k)
        if pattern not in n:
            continue
        if service == "telegram":
            if "CHAT" in n or not TOKEN_RE.match(v):
                continue
        return k, v
    return None, ""


def get(service):
    return find(service)[1]


def telegram_chat_id():
    for k, v in _values().items():
        n = _norm(k)
        if "TELEGRAM" in n and "CHAT" in n:
            return v
    return ""


def env_hint():
    """Explains the most common mistake: the file saved as .env.txt."""
    if not ENV_FILE.exists():
        if (HERE / ".env.txt").exists():
            return "Found .env.txt. Rename it to .env (turn on 'File name extensions' in File Explorer)."
        return "No .env file found next to start.bat."
    return ""
