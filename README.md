# TheWatcher: network monitoring and threat detection

One folder, one command: the backend (FastAPI) also serves the website.

## Windows: one double-click
Double-click **start.bat**. It checks Python, creates the environment, installs every library, offers to load demo data, starts the server and opens the website. Right-click it and choose *Run as administrator* when you want the Scan network button to work. Scanning works without extra installs (it pings the network and reads the ARP table). For faster, more exact scans install [Npcap](https://npcap.com) (optional), and for open-port detection install [Nmap](https://nmap.org/download.html) (open-port detection).

## Setup by hand (Linux, macOS)
```bash
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
sudo apt install nmap             # optional: open-port detection (Linux)
```

## Run the demo (no network needed)
```bash
python seed.py                    # sample devices, threats and metrics
uvicorn main:app --port 8000
```
Open **http://localhost:8000**. The top bar says "Live data" when the website is talking to the backend, and "Sample data (backend offline)" when it is not.
API docs for every endpoint: http://localhost:8000/docs

## How the scan avoids ghost devices and false risk
- A device is listed only if it **answered** during the scan (a real ping reply, or a verified ARP entry). Devices Windows merely remembers from earlier are ignored.
- The first real scan **removes the demo data** and trusts every device it finds, so nothing is flagged as unknown by mistake.
- **Risk** now comes from risky open services (Telnet, FTP, RDP, VNC, open databases), from being unapproved (small), and from active attacks. A harmless "unknown device joined" notice no longer raises risk. Normal Windows ports (135, 139, 445) stay Low.
- Settings has **Approve all devices** and **Clear devices and threats**. A device's detail panel has **Remove from list**.
- Risk levels saved by older versions are recalculated when the server starts.

## What the scan learns about each device
- **Type** is guessed from the vendor (MAC address), open ports and the network role, for example Router, Printer, IP camera, Windows PC, iPhone / iPad, Smart TV, Virtual machine, or This computer. "Phone / tablet" is used for devices with a private (randomized) MAC address. It is a guess, so a few devices stay Unknown.
- **Name** comes from the device's own network name when it has one, otherwise "Device 192.168.x.x".
- **Open ports** are checked with Nmap if installed, otherwise with a built-in quick check.

## Network health page
- Latency, packet loss and jitter charts show Current, Average, Min and Max, with values on the axis and on the line.
- **Interfaces** lists this computer's network adapters with status, speed, download and upload rate, utilization and errors.
- **Links to devices** pings every online device about every 20 seconds and rates each link Good, Fair, Poor or No reply.

## Use it on a real network
Only scan networks you own or have permission to test.
```bash
sudo venv/bin/python scanner.py 192.168.10.0/24 --baseline   # first run: trust what is there
sudo venv/bin/uvicorn main:app --port 8000                   # root is needed for the Scan button
python quality.py 192.168.10.1 8.8.8.8                       # latency, jitter, loss (run it every minute with cron)
```
After the baseline, any new device raises an "Unknown device joined" threat. Use **Approve this device** on the Devices page to trust it.

## What is connected to the backend
| Website part | Source |
|---|---|
| Devices, joined and last seen, risk, approve button | `/api/devices` |
| Threats, details, Mark as resolved | `/api/threats` |
| Stat boxes, health score | `/api/overview` |
| Latency, jitter, packet loss charts | `/api/metrics` (filled by `quality.py`) |
| Alert thresholds and switches | `/api/settings` (saved) |
| Scan network button | `/api/scan` |
| Export CSV | built in the browser from the device list |

Still sample data (marked on the page): bandwidth chart and the interface table, until the SNMP poller exists. PDF reports are not built yet.
Switch, port and VLAN per device also stay "Not mapped yet" on real scans until the SNMP poller exists.

## Files
| File | Job |
|---|---|
| `main.py` | API and website server |
| `static/index.html` | The website |
| `schema.sql`, `db.py` | Database (SQLite) |
| `scanner.py` | ARP discovery, vendor, open ports, new-device alert |
| `risk.py` | Risk score per device |
| `quality.py` | Latency, jitter, packet loss |
| `seed.py` | Demo data |

## Next steps
1. SNMP poller (switch, port, VLAN, interface traffic).
2. Packet sniffer and detection rules, one attack at a time.
3. Telegram alerts, then auto-quarantine.
