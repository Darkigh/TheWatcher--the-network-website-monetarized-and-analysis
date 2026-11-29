# TheWatcher Monetizer 

**A web-based network monitoring and threat-detection system.**
It answers three questions about a network: **who is connected, how healthy is the network, and is anyone attacking it.**

Version 3.0 · Python (FastAPI) backend · single-page website · SQLite database · runs on your own computer.

---

## Contents

1. [Project status: what works and what does not yet](#1-project-status)
2. [Requirements](#2-requirements)
3. [Quick start](#3-quick-start)
4. [First run: demo mode and real mode](#4-first-run-demo-mode-and-real-mode)
5. [Using the website](#5-using-the-website)
6. [How it works](#6-how-it-works)
7. [Keys and integrations (.env)](#7-keys-and-integrations-env)
8. [API reference](#8-api-reference)
9. [Database](#9-database)
10. [Settings](#10-settings)
11. [Project files](#11-project-files)
12. [Troubleshooting](#12-troubleshooting)
13. [Security, privacy and legal use](#13-security-privacy-and-legal-use)
14. [Testing the threat detection (lab plan)](#14-testing-the-threat-detection-lab-plan)
15. [Roadmap](#15-roadmap)
16. [Credits and data sources](#16-credits-and-data-sources)

---

## 1. Project status

Be clear about this when you present the project.

### Working now
| Area | What it does |
|---|---|
| Device discovery | Finds devices on the network, records IP, MAC, vendor, name, open ports, first seen and last seen |
| Device type | Guesses the type (router, printer, camera, PC, phone, TV ...) from vendor, ports and network role |
| Risk score | Low / Medium / High per device from risky open services, approval status and active attacks |
| Network health | Latency, packet loss and jitter charts with current, average, min and max values |
| Interfaces | This computer's network adapters: status, speed, download and upload rate, utilization, errors |
| Links to devices | Ping of every online device: latency, loss, jitter and a Good / Fair / Poor rating |
| Bandwidth | Download and upload speed of this computer's connection |
| Unknown-device alert | A "Unknown device joined" threat when a new device appears after the first scan |
| Threat log | List, details and "Mark as resolved" |
| Integrations | Telegram alerts, IPinfo, AbuseIPDB, MacVendors and NVD (each optional, keys in `.env`) |
| Website | Light and dark themes, phone layout, demo data mode, CSV export of the device list |

### Not built yet (do not claim these)
| Area | Current state |
|---|---|
| **Attack detection** | The detection rules for port scan, ARP spoofing, SYN flood, SSH brute force and rogue DHCP are **not written yet**. The only threat created for real is "Unknown device joined". The attack entries in demo mode are sample data |
| Packet sniffer | Not built. Detection needs a mirror (SPAN) port or a monitor placed in the traffic path |
| SNMP poller | Not built. Switch name, port and VLAN stay "Not mapped yet" on real scans |
| Auto-quarantine | The switch is saved but does nothing |
| Email alerts | The switch is saved but does nothing |
| Alert thresholds | The latency and packet-loss sliders are saved but no alert uses them yet |
| PDF reports | Buttons say "planned for a later phase" |
| Multi-user login | No login. Anyone who can open the page has full access. Do not expose it to a network |

---

## 2. Requirements

| Item | Needed? | Notes |
|---|---|---|
| Python 3.10 or newer | Required | Install from python.org and tick "Add python.exe to PATH" |
| Internet access | For setup, and for the optional integrations | The charts and scans themselves work offline |
| Administrator rights (Windows) / root (Linux) | Recommended | Needed for the Scan network button and the raw ARP scan |
| Npcap (Windows) | Optional | Faster, more exact ARP scan. Without it, a ping-and-neighbor-table method is used |
| Nmap | Optional | Better open-port detection. Without it a built-in quick TCP check is used |
| A modern browser | Required | Chrome, Edge, Firefox, Safari |

Python libraries (installed automatically): `fastapi`, `uvicorn`, `scapy`, `python-nmap`, `httpx`, `psutil`.

---

## 3. Quick start

### Windows
1. Unzip the folder anywhere (not inside another folder with the same name).
2. Double-click **`start.bat`**. For scanning a real network, right-click it and choose **Run as administrator**.
3. The first run creates a private Python environment and installs the libraries. It asks whether to load demo data.
4. Your browser opens **http://localhost:8000**. Keep the black window open while you use the site. Press Ctrl+C in it to stop.

`start.bat` also: creates a `.env` file from `.env.example` if you have none, warns if your file is named `.env.txt`, and offers to stop an older copy that still holds port 8000.

### Linux / macOS
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python seed.py                    # optional demo data
sudo venv/bin/uvicorn main:app --port 8000
```
Open http://localhost:8000. Without `sudo`, the website works but scanning is limited.

### Reset everything
Close the server, delete `thewatcher.db`, start again. (Or use **Settings, Clear devices and threats**.)

---

## 4. First run: demo mode and real mode

| Mode | How you get it | What you see |
|---|---|---|
| **Demo** | Answer **Y** to "Load demo data", or run `python seed.py` | Sample devices, attacks, charts. A banner says "Demo data is showing". Background scanning and pinging are off |
| **Real** | Answer **N**, or press **Scan network** while in demo mode | Your actual network. Background scanning and monitoring are on |

Details that matter:
- **The first real scan removes all demo data** and trusts every device it finds, so nothing is flagged as unknown by mistake.
- In real mode, devices start as **offline** at server start and become online when the first scan confirms them (the scan starts within seconds).
- Health charts need about **a minute** of pings before they show a line.

---

## 5. Using the website

The sidebar has five pages. The top bar shows **Live data** (green) when the page is talking to the backend, or **Sample data (backend offline)** (orange) when it is not.

### Overview
- **Status banner:** red "N active threats need attention", green "All clear", or amber "Demo data is showing".
- **Four stat cards:** devices online, active threats, average latency, health score (with a ring).
- **Network map:** the router in the center, other devices around it. Unknown devices are red with a dashed line. Click a node for its details.
- **Latest alerts:** the four newest active threats.
- **Bandwidth chart:** this computer's download (green) and upload (orange) speed.

### Devices
- Search by name, IP or MAC. Filters: **All, Online, Unknown, High risk**.
- Columns: name, IP, MAC, vendor, **type (with icon)**, status, risk, **joined network**, **last seen**.
- Click a row for details: device type, joined, last seen, connected via, open ports, risk reasons.
- Buttons (live mode): **Approve this device**, **Remove from list**.
- If the maker is known and an NVD key is set, a box lists the newest critical or high CVEs mentioning that maker.

### Network health
- Three wide charts: **latency**, **packet loss**, **jitter**. Each shows Current, Average, Min, Max, values on the axis, the value at the end of the line, and the time range.
- **Interfaces on this computer:** status, IP, speed, download, upload, utilization bar, errors and drops. The adapter carrying your traffic is marked "in use".
- **Links to devices:** latency, loss and jitter to each online device, rated Good / Fair / Poor / No reply. Some devices block ping and show "No reply" while online.

### Threats
- Filters: All, Critical, High, Medium. Columns: time, attack type, source, **origin (Internal / External)**, target, severity, status.
- Click a row for: source IP, source MAC, source device, **where it came from**, target, protocol and ports, first detected, last detected, volume, status, suggested response.
- For **external** attacks with a public IP, the panel adds **IPinfo** (country, network owner) and **AbuseIPDB** (abuse score, reports) when those keys exist. Location is approximate.
- Button: **Mark as resolved**.

### Settings (shown as "Reports and settings")
- **Alert settings:** sliders and switches (see [Settings](#10-settings) for which are active).
- **Reports:** Export CSV (device list), **Approve all devices**, **Clear devices and threats**.
- **Integrations:** which keys were found (never their values) and a Test button for each service.

---

## 6. How it works

```
 Network devices
       |
 +-----+-------------------------------------------------------------+
 |  Background jobs (threads inside the server)                      |
 |   scan loop       every 5 min  -> devices, ports, types, alerts   |
 |   monitor loop    ~every 20 s  -> ping router, 8.8.8.8, each device|
 |   interface loop  every 10 s   -> adapter speeds and traffic rate |
 +-----+-------------------------------------------------------------+
       |
   SQLite database (thewatcher.db)
       |
   FastAPI  (/api/...)  also serves the website  ->  http://localhost:8000
       |
   Browser page (static/index.html) refreshes every 5 seconds
```

### 6.1 Device discovery (`scanner.py`)
1. **Network:** the /24 this computer is on is detected automatically (for example 192.168.1.0/24).
2. **Finding devices** (best method first):
   - **Raw ARP scan** with Scapy (needs Npcap on Windows, root on Linux).
   - If that fails, the **sweep method**: ping every address, wait 4 seconds, then read the operating system's neighbor table.
3. **Only real devices are kept.** A device is listed only if it answered a ping (a real reply with a TTL) or its neighbor-table state is *reachable*. Addresses the OS merely *remembers* (state *stale*) are ignored, so devices that left do not appear.
4. **One entry per MAC.** Routers that answer ARP for many addresses (proxy ARP) would create fake devices, so duplicates by MAC are merged.
5. **This computer** is added with its correct adapter MAC.
6. For each device, in parallel: **open ports** (Nmap if installed, else a quick TCP check of the ports below) and **hostname** (reverse DNS).
7. **Vendor** comes from Scapy's MAC database, replaced by the full maker name from MacVendors when that key is set.
8. **Type** and **risk** are calculated and saved. Devices not seen in this scan become **offline**.
9. After the first real scan, a new device creates an **"Unknown device joined"** threat (and a Telegram message if enabled).

Ports checked: 21, 22, 23, 80, 135, 139, 443, 445, 515, 554, 631, 1883, 3306, 3389, 5900, 8008, 8009, 8080, 8554, 9100, 62078.

### 6.2 Device type (`fingerprint.py`)
Rules run in this order, first match wins:

| Order | Rule | Type |
|---|---|---|
| 1 | The IP belongs to this computer | This computer |
| 2 | The IP is the default gateway | Router |
| 3 | Port 9100, 631 or 515 open | Printer |
| 4 | Port 554 or 8554 open | IP camera |
| 5 | Port 62078 open | iPhone / iPad |
| 6 | MAC prefix of VirtualBox, VMware, QEMU, Hyper-V, Xen | Virtual machine |
| 7 | Vendor name keywords | Game console, Raspberry Pi, NAS storage, Printer, IP camera, Router / network device, Smart TV / media, Smart device / IoT, Phone / tablet, Apple device, Samsung device, Laptop / PC |
| 8 | Port 135, 445 or 3389 open | Windows PC |
| 9 | Port 8008 or 8009 open | Smart TV / Chromecast |
| 10 | Port 22 open | Server / Linux device |
| 11 | Random (private) MAC address | Phone / tablet |
| 12 | Nothing matched | Unknown |

It is a **guess**. Phones with a private MAC cannot be told apart by vendor.

### 6.3 Risk score (`risk.py`)
```
score = ports + (10 if the device is not approved) + 30 for each ACTIVE ATTACK on the device     (maximum 100)
```
| Open port | Points | | Level | Score |
|---|---|---|---|---|
| 23 Telnet | 40 | | Low | below 30 |
| 21 FTP | 30 | | Medium | 30 to 59 |
| 3389 Remote Desktop, 5900 VNC | 25 each | | High | 60 or more |
| 3306 database | 15 | | | |
| 1883 MQTT | 10 | | | |
| 445 SMB | 8 | | | |
| 139 NetBIOS | 4 | | | |

A harmless "Unknown device joined" notice does **not** count as an attack. A normal Windows PC (135, 139, 445) stays Low. Risk is recalculated every scan, when you approve a device, and when the server starts.

### 6.4 Health score (Overview)
```
health = 100 - 12 x (critical threats) - 6 x (high) - 3 x (medium) - 2 x (unknown devices)     (limited to 0 to 100)
```
Only **active** threats count.

### 6.5 Network quality (`quality.py`)
- Pings the **default gateway** and **8.8.8.8** with 3 pings, about every 20 seconds. The charts follow 8.8.8.8 when it has data.
- **Latency** = average round-trip time. **Jitter** = average difference between consecutive pings. **Loss** = percent of the 3 pings with no reply.
- Parsing reads the reply lines (`TTL=` and `time=`), so it works in **any Windows language**.
- Data older than 24 hours is deleted automatically.

### 6.6 Interfaces, bandwidth, links
- **Interfaces** (`netstats.py`, psutil): adapters with an IPv4 address, sampled every 10 seconds. Rates come from byte-counter differences. Utilization = the larger of download or upload divided by link speed.
- **Bandwidth chart:** download and upload of the adapter that owns this computer's main IP, saved every 10 seconds.
- **Links:** every online device is pinged 3 times each cycle. Rating: **No reply** if all lost, **Poor** if loss over 10% or latency over 150 ms, **Fair** if loss over 2% or latency over 50 ms, otherwise **Good**.

### 6.7 Background jobs and timing
| Job | Interval | Needs admin? |
|---|---|---|
| Scan | 2 seconds after start, then every 5 minutes | Best results with admin |
| Monitor (gateway, internet, device links) | about every 20 seconds | No |
| Interfaces and bandwidth | every 10 seconds | No |
| Website refresh | every 5 seconds | n/a |

Real mode keeps all background jobs on. Demo mode turns the scan and monitor jobs off.

---

## 7. Keys and integrations (.env)

Put your keys in a file named exactly **`.env`** next to `start.bat`. Copy `.env.example` to start.

```
TELEGRAM_BOT_TOKEN=your_token
ABUSEIPDB_API_KEY=your_key
NVD_API_KEY=your_key
IPINFO_TOKEN=your_token
MACVENDORS_API_KEY=your_key
```
- One key per line, **no spaces around `=`, no quotation marks**. Restart after editing.
- Names are matched **loosely**: `AbuseIPDB_plus_IP`, `NVD_CVE_lookup`, `ipinfo`, `Macvender` all work. Optional: `TELEGRAM_CHAT_ID`.
- On Windows the file must end in `.env`, not `.env.txt` (File Explorer, View, Show, "File name extensions").
- **Never share `.env`.** Delete it from the folder before sending the project to anyone.

| Service | What it adds | Where you see it |
|---|---|---|
| **Telegram** | One message per scan listing new alerts (up to 8) | Your phone |
| **IPinfo** | Country and network owner of an attacker's public IP (city and region only if your plan includes them) | Threats page, external attacks |
| **AbuseIPDB** | Abuse score and report count for an attacker's public IP (last 90 days) | Threats page, external attacks |
| **MacVendors** | Full maker name from the MAC address | Devices page, better device type |
| **NVD** | Newest critical or high CVEs that mention a device maker | Devices page, device details |

### Telegram setup
1. In Telegram, talk to **@BotFather**, create a bot, copy the **token** into `.env`.
2. Open your new bot, press **Start**, and send it any message.
3. In TheWatcher: **Settings, Integrations, Telegram, Find chat and test**. A message should arrive on your phone.
4. Alerts are sent when **Telegram alerts** is on. **Alert on unknown devices** controls whether the unknown-device alert is included.

### Rules every integration follows
- **Optional:** if a key is missing or a service is down, that part is skipped and nothing breaks.
- **Cached:** answers are saved (IP and CVE data for a day to a week, MAC prefixes for 90 days) so free limits last.
- **Private:** only **public IPs of external attackers** go to IPinfo and AbuseIPDB. Internal IPs, hostnames and full MAC addresses never leave your network. MacVendors receives only the first 3 bytes of a MAC, and never for private (randomized) MACs.
- **Safe display:** keys are never sent to the browser or stored in the database.
- **Rate limits** are respected with a pause between calls to MacVendors (1.1 s) and NVD (0.8 s).

---

## 8. API reference

Base URL `http://localhost:8000`. Interactive docs with a "Try it out" button: **http://localhost:8000/docs**.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/overview` | Counts, average latency, health score |
| GET | `/api/devices` | List. Query: `risk`, `status`, `unknown=true`, `q` |
| GET | `/api/devices/{id}` | One device with its threats |
| POST | `/api/devices/{id}/approve` | Trust a device |
| POST | `/api/devices/approve_all` | Trust all devices |
| DELETE | `/api/devices/{id}` | Remove a device from the list |
| POST | `/api/reset` | Delete devices, threats, links. Next scan trusts everything |
| GET | `/api/threats` | List. Query: `severity`, `status` |
| GET | `/api/threats/{id}` | One threat |
| POST | `/api/threats/{id}/resolve` | Mark resolved |
| GET | `/api/metrics` | Latency, jitter, loss history. Query: `target`, `limit` |
| GET | `/api/interfaces` | This computer's adapters |
| GET | `/api/bandwidth` | Download and upload history |
| GET | `/api/links` | Ping quality to each device |
| POST | `/api/scan` | Start a scan now (optional `subnet`) |
| GET | `/api/scan/status` | Running, devices found, last error, demo flag |
| GET / PUT | `/api/settings` | Read or save settings (never returns secrets) |
| GET | `/api/integrations` | Which keys were found (names only) |
| POST | `/api/integrations/{service}/test` | Test `telegram`, `abuseipdb`, `ipinfo`, `nvd`, `macvendors` |
| GET | `/api/intel/ip/{ip}` | IPinfo and AbuseIPDB for a public IP |
| GET | `/api/intel/device/{id}` | NVD CVEs for the device's maker |

---

## 9. Database

SQLite file `thewatcher.db` in the project folder. Created automatically.

| Table | Holds |
|---|---|
| `devices` | mac (unique), ip, name, vendor, type, status, approved, open_ports (JSON), risk_score, risk, first_seen, last_seen, switch, port, vlan |
| `threats` | type, severity (`crit`/`high`/`med`), source_ip, source_mac, target, origin, location, protocol, volume, details, response, first_detected, last_detected, status |
| `metrics` | ts, target, latency, jitter, loss |
| `links` | ip, latency, jitter, loss, checked |
| `bandwidth` | ts, iface, rx_mbps, tx_mbps |
| `intel_cache` | kind, key, value, fetched (saved lookup answers) |
| `settings` | key, value |

---

## 10. Settings

| Setting | Default | Used? |
|---|---|---|
| `alert_unknown_devices` | true | Yes: includes the unknown-device alert in Telegram |
| `telegram_alerts` | false (set true after connecting) | Yes |
| `subnet` | auto | Yes: `auto` detects your /24 |
| `auto_scan` | true | Yes (false in demo mode) |
| `auto_monitor` | true | Yes (false in demo mode) |
| `latency_threshold_ms` | 80 | Saved only, no alert uses it yet |
| `loss_threshold_pct` | 5 | Saved only |
| `email_alerts` | false | Saved only, not built |
| `auto_quarantine` | false | Saved only, not built |
| `demo_data`, `baselined` | internal | Track demo mode and the first trusted scan |

---

## 11. Project files

| File | Job |
|---|---|
| `start.bat` | Windows one-click setup and start |
| `main.py` | FastAPI server, API, background jobs, serves the website |
| `static/index.html` | The whole website (HTML, CSS, JavaScript) |
| `scanner.py` | Device discovery, ports, hostnames, alerts |
| `fingerprint.py` | Device type rules, default gateway lookup |
| `risk.py` | Risk score and levels |
| `quality.py` | Ping parsing (latency, jitter, loss) |
| `netstats.py` | Network adapters and traffic rates |
| `intel.py` | IPinfo, AbuseIPDB, MacVendors, NVD lookups and cache |
| `notifier.py` | Telegram messages |
| `config.py` | Reads the `.env` file |
| `db.py`, `schema.sql` | Database helper and tables |
| `seed.py` | Demo data |
| `requirements.txt` | Python libraries |
| `.env.example` | Template for your keys |
| `.gitignore` | Keeps `.env`, the database and `venv/` out of Git |

---

## 12. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Page says "Sample data (backend offline)" | The server is not running or still starting. Check the black window; wait a few seconds |
| Page looks old or a feature is missing | An old server still holds port 8000. Close all black windows, run `start.bat` again and answer Y to "Stop the old one". Check the sidebar says the current version. Press Ctrl+F5 |
| "Demo data is showing" | Demo mode. Press **Scan network**, or Settings, **Clear devices and threats** |
| Scan finds nothing | Read the box at the top of the Devices page for the reason. Run `start.bat` as administrator. Make sure you are on the network you want to scan |
| Error "winpcap is not installed" | Npcap is missing. Newer versions fall back to the sweep method. Optionally install Npcap from npcap.com |
| A device that is gone still shows | It becomes offline at the next scan. Remove it from its detail panel, or Clear |
| A real device is missing | A sleeping phone may not answer. Scan again. Devices with a private MAC may appear as new each time they rejoin |
| Everything is High risk | You are on an old version. Version 3.0 recalculates risk when the server starts |
| Health charts empty after 2 minutes | Check the message in the chart: pings may be blocked by a firewall. Make sure auto monitoring is on (it is off in demo mode) |
| Links show "No reply" for online devices | The device blocks ping. Normal |
| Integration says "Key missing" | File must be named `.env` and sit next to `start.bat`; one `NAME=value` per line, no spaces or quotation marks; restart the server |
| Telegram: "Open @yourbot ... press Start" | Send any message to the bot first, then press the button again |
| Integration says "rejected the key" | Copy the key again from the provider. Free keys can expire or be revoked |
| Python not found | Install Python 3.10+ and tick "Add python.exe to PATH" |
| Port 8000 in use | Another program or an old TheWatcher. Close it, or accept the `start.bat` prompt |

---

## 13. Security, privacy and legal use

- **Scan only networks you own or have written permission to test.** On a university or company network, get approval from the network administrator first.
- **No login:** the website has no authentication. It listens on all interfaces by default through `uvicorn`; use it on a trusted machine and network, and do not expose port 8000 to the internet.
- **Secrets:** keys live in `.env`. Never commit, share or screenshot it. If a key leaks, revoke it at the provider (Telegram: BotFather, `/revoke`).
- **Data stays local:** the database and all device information are on your computer. Outside lookups send only public attacker IPs (and the first 3 bytes of a MAC to MacVendors).
- **Attack testing** must happen only in an isolated lab (see section 14).

---

## 14. Testing the threat detection (lab plan)

**Status: the detection rules are not built yet.** This is the plan for testing them once they are.

### Lab
Three virtual machines on one isolated network (VirtualBox "Internal Network" or "Host-only", no bridge to any real network):

| VM | Role |
|---|---|
| Kali Linux | Attacker |
| Ubuntu with SSH and a web server | Victim |
| Ubuntu running TheWatcher | Monitor |

On the monitor VM's adapter set **Promiscuous Mode: Allow All** (this works like a mirror port). Run TheWatcher inside the Ubuntu VM using the Linux steps.

### Attacks to test
| Attack | Command (lab only) | Detection idea |
|---|---|---|
| Port scan | `nmap -sS -p 1-1000 <victim>` | One source touches 100+ ports within seconds |
| ARP spoofing | `arpspoof -i eth0 -t <victim> <gateway>` | An IP changes to a second MAC address |
| SYN flood | `hping3 -S -p 80 -i u1000 -c 5000 <victim>` | High SYN rate to one target with few completed handshakes |
| SSH brute force | `hydra -l testuser -P small-list.txt ssh://<victim>` on a throwaway account | Many connection attempts to port 22 from one source (SSH is encrypted, so failed passwords are not visible) |
| Rogue DHCP | `dnsmasq` as a second DHCP server | DHCP offers from an unapproved server |
| Unknown device | Start a new VM or change a VM's MAC | New MAC not in the inventory (already works) |

### Results table
Run each attack about 10 times and also run normal traffic (browsing, pings, updates):

| Attack | Runs | Detected | Detection rate | Average time to alert | False alarms in normal traffic |
|---|---|---|---|---|---|
| ... | | | | | |

Also try hard cases, such as a slow scan (`nmap -T1`), and report honestly if it is missed.

---

## 15. Roadmap

1. **Detection rules** for the five attacks, with packet capture (Scapy) and a mirror port.
2. **Alert thresholds** that use the latency and loss sliders.
3. **SNMP poller** for switch, port, VLAN and real interface counters from switches and routers.
4. **Auto-quarantine** through the switch (Netmiko).
5. **PDF reports** with the health score, new devices and threats.
6. **Login and roles** (admin and viewer).
7. **Manual name and type** editing on the Devices page.
8. Email alerts, WebSocket live push, multi-site support.

---

## 16. Credits and data sources

- IP geolocation and network data by **IPinfo.io**.
- Reputation data from **AbuseIPDB**.
- Vulnerability data from the **NIST National Vulnerability Database (NVD)**.
- Vendor names from **MacVendors**.
- Built with FastAPI, Uvicorn, Scapy, python-nmap, psutil and SQLite.
- Fonts: Manrope (Google Fonts), loaded from the internet. If offline, the browser falls back to the system font.

Use each service according to its own terms. Free plans have request limits that can change.
