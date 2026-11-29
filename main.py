"""TheWatcher: API + website in one server.   Run:  uvicorn main:app --port 8000
Website:   http://localhost:8000
API docs:  http://localhost:8000/docs
"""
import json
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

import config
import db
import intel
import notifier

app = FastAPI(title="TheWatcher API")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
db.init()


def _rescore(where="", args=()):
    """Recalculates risk from open ports, approval and ACTIVE ATTACKS (not 'Unknown device joined')."""
    import risk
    for d in db.query("SELECT id, mac, ip, approved, open_ports FROM devices" + where, args):
        n = db.query("SELECT COUNT(*) AS n FROM threats WHERE status='Active' AND type != 'Unknown device joined' "
                     "AND (source_mac=? OR source_ip=?)", (d["mac"], d["ip"]))[0]["n"]
        s = risk.score(json.loads(d["open_ports"] or "[]"), d["approved"], n)
        db.execute("UPDATE devices SET risk_score=?, risk=? WHERE id=?", (s, risk.level(s), d["id"]))


_rescore()   # fixes risk levels saved by older versions


def _startup_repair():
    """Real mode (not demo): background monitoring is always on, and devices count as offline
    until the first scan confirms them, so old saved status never looks current."""
    rows = db.query("SELECT value FROM settings WHERE key='demo_data'")
    if not (rows and rows[0]["value"] == "true"):
        for k in ("auto_scan", "auto_monitor"):
            db.execute("INSERT OR REPLACE INTO settings VALUES (?, 'true')", (k,))
        db.execute("UPDATE devices SET status='offline'")


_startup_repair()


def _device(d):
    d["open_ports"] = json.loads(d["open_ports"] or "[]")
    return d


# ---------- devices ----------
@app.get("/api/devices")
def list_devices(risk: Optional[str] = None, status: Optional[str] = None,
                 unknown: bool = False, q: Optional[str] = None):
    sql, args = "SELECT * FROM devices WHERE 1=1", []
    if risk:
        sql += " AND risk=?"; args.append(risk)
    if status:
        sql += " AND status=?"; args.append(status)
    if unknown:
        sql += " AND approved=0"
    if q:
        sql += " AND (name LIKE ? OR ip LIKE ? OR mac LIKE ?)"; args += [f"%{q}%"] * 3
    return [_device(d) for d in db.query(sql + " ORDER BY last_seen DESC", args)]


@app.get("/api/devices/{device_id}")
def get_device(device_id: int):
    rows = db.query("SELECT * FROM devices WHERE id=?", (device_id,))
    if not rows:
        raise HTTPException(404, "Device not found")
    d = _device(rows[0])
    d["threats"] = db.query(
        "SELECT * FROM threats WHERE source_mac=? OR source_ip=? ORDER BY first_detected DESC",
        (d["mac"], d["ip"]))
    return d


@app.post("/api/devices/{device_id}/approve")
def approve_device(device_id: int):
    db.execute("UPDATE devices SET approved=1 WHERE id=?", (device_id,))
    _rescore(" WHERE id=?", (device_id,))
    return {"ok": True}


@app.post("/api/devices/approve_all")
def approve_all():
    db.execute("UPDATE devices SET approved=1")
    _rescore()
    return {"ok": True}


@app.delete("/api/devices/{device_id}")
def delete_device(device_id: int):
    db.execute("DELETE FROM devices WHERE id=?", (device_id,))
    db.execute("DELETE FROM links WHERE ip NOT IN (SELECT ip FROM devices WHERE ip IS NOT NULL)")
    return {"ok": True}


@app.post("/api/reset")
def reset_data():
    for t in ("devices", "threats", "links"):
        db.execute(f"DELETE FROM {t}")
    db.execute("INSERT OR REPLACE INTO settings VALUES ('baselined','false')")
    for k, v in (("demo_data", "false"), ("auto_scan", "true"), ("auto_monitor", "true")):
        db.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", (k, v))
    return {"ok": True}


# ---------- threats ----------
@app.get("/api/threats")
def list_threats(severity: Optional[str] = None, status: Optional[str] = None):
    sql, args = "SELECT * FROM threats WHERE 1=1", []
    if severity:
        sql += " AND severity=?"; args.append(severity)
    if status:
        sql += " AND status=?"; args.append(status)
    return db.query(sql + " ORDER BY first_detected DESC", args)


@app.get("/api/threats/{threat_id}")
def get_threat(threat_id: int):
    rows = db.query("SELECT * FROM threats WHERE id=?", (threat_id,))
    if not rows:
        raise HTTPException(404, "Threat not found")
    return rows[0]


@app.post("/api/threats/{threat_id}/resolve")
def resolve_threat(threat_id: int):
    db.execute("UPDATE threats SET status='Resolved' WHERE id=?", (threat_id,))
    return {"ok": True}


# ---------- overview and health ----------
@app.get("/api/overview")
def overview():
    devices = db.query("SELECT status, approved FROM devices")
    active = db.query("SELECT severity FROM threats WHERE status='Active'")
    count = lambda sev: sum(1 for t in active if t["severity"] == sev)
    unknown = sum(1 for d in devices if not d["approved"])
    score = 100 - 12 * count("crit") - 6 * count("high") - 3 * count("med") - 2 * unknown
    last = db.query("SELECT latency FROM metrics WHERE latency IS NOT NULL ORDER BY ts DESC LIMIT 5")
    avg = round(sum(r["latency"] for r in last) / len(last), 1) if last else None
    return {
        "devices_online": sum(1 for d in devices if d["status"] == "online"),
        "devices_total": len(devices),
        "unknown_devices": unknown,
        "active_threats": len(active),
        "avg_latency_ms": avg,
        "health_score": max(0, min(100, score)),
    }


@app.get("/api/metrics")
def metrics(target: Optional[str] = None, limit: int = 120):
    sql, args = "SELECT * FROM metrics", []
    if target:
        sql += " WHERE target=?"; args.append(target)
    rows = db.query(sql + " ORDER BY ts DESC LIMIT ?", args + [limit])
    return list(reversed(rows))


# ---------- interfaces, links, bandwidth ----------
@app.get("/api/interfaces")
def interfaces():
    import netstats
    return netstats.LATEST or netstats.sample()


@app.get("/api/bandwidth")
def bandwidth(limit: int = 360):
    return list(reversed(db.query("SELECT * FROM bandwidth ORDER BY ts DESC LIMIT ?", (limit,))))


@app.get("/api/links")
def links():
    return db.query("SELECT d.name, d.type, d.ip, l.latency, l.jitter, l.loss, l.checked "
                    "FROM links l JOIN devices d ON d.ip = l.ip ORDER BY d.ip")


# ---------- scan, background jobs and settings ----------
SCAN = {"running": False, "found": None, "error": None, "subnet": None}


def _setting(key, default):
    rows = db.query("SELECT value FROM settings WHERE key=?", (key,))
    return rows[0]["value"] if rows else default


def _run_scan(subnet):
    import scanner   # imported here so the API still starts without scapy
    SCAN.update(running=True, error=None, found=None, subnet=subnet)
    try:
        SCAN["found"] = scanner.scan(subnet)
    except Exception as e:
        SCAN["error"] = str(e) or e.__class__.__name__
    SCAN["running"] = False


def _pick_subnet():
    import scanner
    s = _setting("subnet", "auto")
    return scanner.detect_subnet() if s in ("auto", "192.168.10.0/24") else s


@app.post("/api/scan")
def start_scan(subnet: Optional[str] = None):
    subnet = subnet or _pick_subnet()
    if not SCAN["running"]:
        threading.Thread(target=_run_scan, args=(subnet,), daemon=True).start()
    return {"started": True, "subnet": subnet}


@app.get("/api/scan/status")
def scan_status():
    return {**SCAN, "demo": _setting("demo_data", "false") == "true"}


def _monitor_loop():
    """Every ~20 s: pings the router and the internet (health charts) and every online device (links)."""
    import fingerprint, quality, scanner
    from concurrent.futures import ThreadPoolExecutor
    while True:
        if _setting("auto_monitor", "true") == "true":
            try:
                gateway = fingerprint.default_gateway() or scanner.detect_subnet().replace(".0/24", ".1")
                for target in (gateway, "8.8.8.8"):
                    quality.measure(target, count=3)
                ips = [r["ip"] for r in db.query("SELECT ip FROM devices WHERE status='online' AND ip IS NOT NULL")]
                with ThreadPoolExecutor(16) as ex:
                    results = list(ex.map(lambda ip: (ip,) + quality.probe(ip, 3), ips))
                for ip, lat, jit, loss in results:
                    db.execute("INSERT OR REPLACE INTO links VALUES (?,?,?,?,?)", (ip, lat, jit, loss, db.now()))
            except Exception:
                pass
        time.sleep(10)


def _iface_loop():
    """Every 10 s: reads this computer's interface counters and stores the traffic rate."""
    import netstats
    first = True
    while True:
        try:
            rows = netstats.sample()
            main_if = next((r for r in rows if r["primary"]), None)
            if main_if and not first:
                db.execute("INSERT INTO bandwidth VALUES (?,?,?,?)",
                           (db.now(), main_if["name"], main_if["rx_mbps"], main_if["tx_mbps"]))
            first = False
            cutoff = (datetime.now() - timedelta(hours=24)).isoformat(timespec="seconds")
            db.execute("DELETE FROM bandwidth WHERE ts < ?", (cutoff,))
            db.execute("DELETE FROM metrics WHERE ts < ?", (cutoff,))
        except Exception:
            pass
        time.sleep(10)


def _autoscan_loop():
    """Scans the local network on start and then every 5 minutes (needs admin/root to succeed)."""
    time.sleep(2)
    while True:
        if _setting("auto_scan", "true") == "true" and not SCAN["running"]:
            _run_scan(_pick_subnet())
        time.sleep(300)


threading.Thread(target=_monitor_loop, daemon=True).start()
threading.Thread(target=_iface_loop, daemon=True).start()
threading.Thread(target=_autoscan_loop, daemon=True).start()


@app.get("/api/settings")
def get_settings():
    return {r["key"]: r["value"] for r in db.query("SELECT * FROM settings")}


@app.put("/api/settings")
def put_settings(values: dict):
    for k, v in values.items():
        db.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", (k, str(v).lower()))
    return get_settings()


# ---------- integrations (keys come from the .env file and are never sent to the browser) ----------
@app.get("/api/integrations")
def integrations():
    items = []
    for sid, (name, _pattern, purpose) in config.SERVICES.items():
        var, value = config.find(sid)
        items.append({"id": sid, "name": name, "purpose": purpose, "found": bool(value), "var": var})
    chat = bool(notifier.chat_id())
    return {"services": items, "hint": config.env_hint(), "telegram_chat": chat,
            "telegram_chat_name": _setting("telegram_chat_name", ""), "telegram_error": notifier.LAST_ERROR}


@app.post("/api/integrations/{service}/test")
def integration_test(service: str):
    if service == "telegram":
        return notifier.find_chat_and_test()
    if service not in config.SERVICES:
        raise HTTPException(404, "Unknown service")
    if not config.get(service):
        return {"ok": False, "message": "Key not found in .env."}
    return intel.test(service)


@app.get("/api/intel/ip/{ip}")
def intel_ip(ip: str):
    return intel.ip_report(ip)


@app.get("/api/intel/device/{device_id}")
def intel_device(device_id: int):
    rows = db.query("SELECT vendor FROM devices WHERE id=?", (device_id,))
    if not rows:
        raise HTTPException(404, "Device not found")
    if not config.get("nvd"):
        return {"configured": False}
    try:
        return {"configured": True, **intel.nvd_for_maker(rows[0]["vendor"] or "")}
    except intel.IntelError as e:
        return {"configured": True, "error": str(e)}
    except Exception:
        return {"configured": True, "error": "NVD lookup failed."}


# ---------- website (must stay last so it does not hide the /api routes) ----------
app.mount("/", StaticFiles(directory=Path(__file__).parent / "static", html=True), name="site")
