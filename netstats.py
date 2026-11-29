"""Network interfaces of this computer (status, speed, traffic rate) using psutil."""
import socket
import time

import psutil

LATEST = []
_prev = {}


def _local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def sample():
    global LATEST
    now, me = time.time(), _local_ip()
    io, stats, addrs = psutil.net_io_counters(pernic=True), psutil.net_if_stats(), psutil.net_if_addrs()
    out = []
    for name, st in stats.items():
        ip = next((a.address for a in addrs.get(name, []) if a.family == socket.AF_INET), None)
        if not ip or ip.startswith(("127.", "169.254.")):
            continue
        mac = next((a.address for a in addrs.get(name, []) if a.family == psutil.AF_LINK), "")
        c, rx, tx = io.get(name), 0.0, 0.0
        if c and name in _prev:
            p, t0 = _prev[name]
            dt = max(now - t0, 0.001)
            rx = max(0.0, (c.bytes_recv - p.bytes_recv) * 8 / dt / 1e6)
            tx = max(0.0, (c.bytes_sent - p.bytes_sent) * 8 / dt / 1e6)
        if c:
            _prev[name] = (c, now)
        speed = st.speed or 0
        out.append({
            "name": name, "up": bool(st.isup), "ip": ip, "mac": mac, "speed_mbps": speed,
            "rx_mbps": round(rx, 3), "tx_mbps": round(tx, 3),
            "util_pct": round(max(rx, tx) / speed * 100, 1) if speed else None,
            "errors": (c.errin + c.errout) if c else 0, "drops": (c.dropin + c.dropout) if c else 0,
            "primary": ip == me,
        })
    LATEST = out
    return out
