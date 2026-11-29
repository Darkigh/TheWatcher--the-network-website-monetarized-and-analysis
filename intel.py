"""Looks up extra information about IPs, MAC addresses and device makers.
Every answer is cached in the database, and every lookup is optional: if a key is missing or a
service is down, TheWatcher simply skips it.

Privacy: only PUBLIC attacker IPs are sent out. Internal addresses, hostnames and full MAC
addresses never leave your network (MacVendors only receives the first 3 bytes of a MAC)."""
import ipaddress
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import config
import db

HOUR, DAY = 3600, 86400
_last = {}
_lock = threading.Lock()


class IntelError(Exception):
    pass


def _cache_get(kind, key, ttl):
    rows = db.query("SELECT value, fetched FROM intel_cache WHERE kind=? AND key=?", (kind, key))
    if rows and time.time() - rows[0]["fetched"] < ttl:
        return json.loads(rows[0]["value"])
    return "MISS"


def _cache_put(kind, key, value):
    db.execute("INSERT OR REPLACE INTO intel_cache VALUES (?,?,?,?)", (kind, key, json.dumps(value), time.time()))


def _wait(service, gap):
    """Keeps a minimum gap between calls to the same service (free plans have rate limits)."""
    with _lock:
        pause = _last.get(service, 0) + gap - time.time()
        if pause > 0:
            time.sleep(pause)
        _last[service] = time.time()


def _http(url, headers=None, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": "TheWatcher/3.0", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read().decode("utf-8", "replace")
        except Exception:
            return e.code, ""
    except Exception:
        raise IntelError("Could not reach the service. Check the internet connection.")


def _check(status, service):
    if status in (401, 403):
        raise IntelError(f"{service} rejected the key. Check it in your .env file.")
    if status == 429:
        raise IntelError(f"{service} rate limit reached. Try again later.")
    if status >= 500:
        raise IntelError(f"{service} is having problems. Try again later.")


def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


# ------------------------------------------------------------------ IPinfo
def ipinfo(ip):
    key = config.get("ipinfo")
    if not key:
        raise IntelError("IPinfo key not found in .env")
    cached = _cache_get("ipinfo", ip, DAY)
    if cached != "MISS":
        return cached
    st, body = _http(f"https://api.ipinfo.io/lite/{urllib.parse.quote(ip)}?token={urllib.parse.quote(key)}")
    _check(st, "IPinfo")
    if st != 200:
        raise IntelError(f"IPinfo returned error {st}.")
    d = json.loads(body)
    out = {"country": d.get("country"), "country_code": d.get("country_code"), "continent": d.get("continent"),
           "asn": d.get("asn"), "as_name": d.get("as_name"), "city": None, "region": None}
    try:    # older accounts also get city and region from the classic endpoint
        st2, body2 = _http(f"https://ipinfo.io/{urllib.parse.quote(ip)}/json?token={urllib.parse.quote(key)}", timeout=8)
        if st2 == 200:
            d2 = json.loads(body2)
            out["city"], out["region"] = d2.get("city"), d2.get("region")
    except Exception:
        pass
    _cache_put("ipinfo", ip, out)
    return out


# ------------------------------------------------------------------ AbuseIPDB
def abuseipdb(ip):
    key = config.get("abuseipdb")
    if not key:
        raise IntelError("AbuseIPDB key not found in .env")
    cached = _cache_get("abuse", ip, DAY)
    if cached != "MISS":
        return cached
    st, body = _http("https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode(
        {"ipAddress": ip, "maxAgeInDays": 90}), {"Key": key, "Accept": "application/json"})
    _check(st, "AbuseIPDB")
    if st != 200:
        raise IntelError(f"AbuseIPDB returned error {st}.")
    d = json.loads(body).get("data", {})
    out = {"score": d.get("abuseConfidenceScore"), "reports": d.get("totalReports"), "users": d.get("numDistinctUsers"),
           "isp": d.get("isp"), "usage": d.get("usageType"), "domain": d.get("domain"),
           "last_reported": (d.get("lastReportedAt") or "")[:10], "country_code": d.get("countryCode")}
    _cache_put("abuse", ip, out)
    return out


def ip_report(ip):
    """Everything known about a public IP. Never raises; problems are listed under 'errors'."""
    if not is_public(ip):
        return {"ip": ip, "public": False}
    out = {"ip": ip, "public": True, "geo": None, "abuse": None, "errors": []}
    for field, fn, name in (("geo", ipinfo, "IPinfo"), ("abuse", abuseipdb, "AbuseIPDB")):
        if not config.get({"geo": "ipinfo", "abuse": "abuseipdb"}[field]):
            continue
        try:
            out[field] = fn(ip)
        except IntelError as e:
            out["errors"].append(str(e))
        except Exception:
            out["errors"].append(f"{name} lookup failed.")
    return out


# ------------------------------------------------------------------ MacVendors
def mac_vendor(mac):
    """Full manufacturer name for a MAC. Sends only the first 3 bytes (the vendor prefix)."""
    key = config.get("macvendors")
    if not key:
        return None
    oui = ":".join((mac or "").upper().replace("-", ":").split(":")[:3])
    if len(oui) != 8:
        return None
    try:
        if int(oui[:2], 16) & 2:        # private/randomized MAC: has no vendor
            return None
    except ValueError:
        return None
    cached = _cache_get("oui", oui, 90 * DAY)
    if cached != "MISS":
        return cached or None
    _wait("macvendors", 1.1)
    st, body = _http(f"https://api.macvendors.com/v1/lookup/{oui}", {"Authorization": f"Bearer {key}"}, timeout=10)
    if st == 404:
        _cache_put("oui", oui, "")
        return None
    _check(st, "MacVendors")
    if st != 200:
        raise IntelError(f"MacVendors returned error {st}.")
    name = (json.loads(body).get("data") or {}).get("organization_name") or ""
    _cache_put("oui", oui, name)
    return name or None


# ------------------------------------------------------------------ NVD
_STOP = {"co", "ltd", "inc", "corp", "corporation", "limited", "company", "technology", "technologies", "digital",
         "electronics", "electronic", "communications", "communication", "systems", "system", "network", "networks",
         "international", "group", "gmbh", "llc", "the", "of", "and", "hangzhou", "shenzhen", "beijing",
         "guangdong", "shanghai", "dongguan", "zhejiang", "taiwan", "industrial", "intelligent", "corporate"}
_SKIP = {"intel", "realtek", "liteon", "azurewave", "murata", "hon", "foxconn", "unknown", "pegatron", "compal"}


def maker_keyword(vendor):
    """'Hangzhou Hikvision Digital Technology Co.,Ltd.' -> 'Hikvision'"""
    for tok in re.split(r"[\s,]+", vendor or ""):
        t = tok.strip(".()")
        if len(t) >= 3 and t.lower() not in _STOP:
            return t
    return ""


def nvd_for_maker(vendor):
    key = config.get("nvd")
    if not key:
        raise IntelError("NVD key not found in .env")
    kw = maker_keyword(vendor)
    if not kw or kw.lower() in _SKIP:
        return {"keyword": kw, "skipped": True, "total": 0, "cves": []}
    cached = _cache_get("nvd", kw.lower(), 7 * DAY)
    if cached != "MISS":
        return cached
    result = None
    for severity in ("CRITICAL", "HIGH"):
        _wait("nvd", 0.8)
        st, body = _http("https://services.nvd.nist.gov/rest/json/cves/2.0?" + urllib.parse.urlencode(
            {"keywordSearch": kw, "cvssV3Severity": severity, "resultsPerPage": 40}), {"apiKey": key}, timeout=25)
        _check(st, "NVD")
        if st != 200:
            raise IntelError(f"NVD returned error {st}.")
        data = json.loads(body)
        cves = []
        for v in data.get("vulnerabilities", []):
            c = v.get("cve", {})
            if not re.match(r"^CVE-\d{4}-\d+$", c.get("id", "")):
                continue
            desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            score = sev = None
            for k in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
                if c.get("metrics", {}).get(k):
                    cd = c["metrics"][k][0]["cvssData"]
                    score, sev = cd.get("baseScore"), cd.get("baseSeverity")
                    break
            cves.append({"id": c["id"], "score": score, "severity": sev,
                         "published": (c.get("published") or "")[:10], "summary": desc[:220]})
        if cves:
            cves.sort(key=lambda x: x["published"], reverse=True)
            result = {"keyword": kw, "level": severity, "total": data.get("totalResults", len(cves)), "cves": cves[:3]}
            break
    result = result or {"keyword": kw, "level": None, "total": 0, "cves": []}
    _cache_put("nvd", kw.lower(), result)
    return result


# ------------------------------------------------------------------ test buttons
def test(service):
    try:
        if service == "ipinfo":
            r = ipinfo("8.8.8.8")
            return {"ok": True, "message": f"Works. 8.8.8.8 is in {r.get('country')} ({r.get('as_name')})."}
        if service == "abuseipdb":
            r = abuseipdb("8.8.8.8")
            return {"ok": True, "message": f"Works. 8.8.8.8 has {r.get('reports')} reports, score {r.get('score')}%."}
        if service == "macvendors":
            r = mac_vendor("FC:FB:FB:00:00:00")
            return {"ok": True, "message": f"Works. FC:FB:FB is {r}."}
        if service == "nvd":
            r = nvd_for_maker("Cisco Systems, Inc")
            return {"ok": True, "message": f"Works. NVD lists {r['total']} {r.get('level') or ''} CVEs mentioning Cisco."}
    except IntelError as e:
        return {"ok": False, "message": str(e)}
    except Exception:
        return {"ok": False, "message": "The test failed."}
    return {"ok": False, "message": "Unknown service."}
