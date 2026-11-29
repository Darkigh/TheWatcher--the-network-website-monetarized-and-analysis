"""Latency, jitter and packet loss using the system ping command (Windows, Linux, macOS).

    python quality.py 192.168.10.1 8.8.8.8
"""
import platform
import re
import subprocess
import sys

import db

WINDOWS = platform.system() == "Windows"


def parse(out, count):
    """Returns (latency_ms, jitter_ms, loss_pct) from ping output in ANY language.
    Every reply line contains 'TTL=' (Windows) or 'ttl=' (Linux/macOS) and a 'time=..ms' value,
    so the words around them do not matter."""
    rtts = []
    for line in out.splitlines():
        if "ttl=" in line.lower():
            m = re.search(r"[=<]\s*([\d.,]+)\s*ms", line)
            if m:
                rtts.append(float(m.group(1).replace(",", ".")))
    loss = round(100.0 * (count - len(rtts)) / count, 1) if count else 100.0
    if not rtts:
        return None, None, 100.0
    latency = sum(rtts) / len(rtts)
    jitter = sum(abs(x - y) for x, y in zip(rtts, rtts[1:])) / (len(rtts) - 1) if len(rtts) > 1 else 0.0
    return round(latency, 2), round(jitter, 2), max(loss, 0.0)


def probe(target, count=5):
    """Ping without saving. Returns (latency_ms, jitter_ms, loss_pct)."""
    if WINDOWS:
        cmd = ["ping", "-n", str(count), "-w", "1000", target]
    else:
        cmd = ["ping", "-c", str(count), "-W", "1", target]
    out = subprocess.run(cmd, capture_output=True, text=True,
                         creationflags=0x08000000 if WINDOWS else 0).stdout
    return parse(out, count)


def measure(target, count=5):
    latency, jitter, loss = probe(target, count)
    db.execute("INSERT INTO metrics VALUES (?,?,?,?,?)", (db.now(), target, latency, jitter, loss))
    return latency, jitter, loss


if __name__ == "__main__":
    db.init()
    for t in sys.argv[1:] or ["8.8.8.8"]:
        print(t, measure(t))
