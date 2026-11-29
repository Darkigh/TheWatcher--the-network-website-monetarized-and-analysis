-- TheWatcher database schema (SQLite now, same tables work in PostgreSQL)

CREATE TABLE IF NOT EXISTS devices (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    mac         TEXT UNIQUE NOT NULL,
    ip          TEXT,
    name        TEXT,
    vendor      TEXT,
    type        TEXT DEFAULT 'Unknown',
    status      TEXT DEFAULT 'online',      -- online / offline
    approved    INTEGER DEFAULT 0,          -- 1 = known and trusted device
    open_ports  TEXT DEFAULT '[]',          -- JSON list of ints
    risk_score  INTEGER DEFAULT 0,
    risk        TEXT DEFAULT 'low',         -- low / med / high
    first_seen  TEXT,                       -- when it joined the network
    last_seen   TEXT,
    switch      TEXT,                       -- filled by the SNMP poller later
    port        TEXT,
    vlan        TEXT
);

CREATE TABLE IF NOT EXISTS threats (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    type            TEXT NOT NULL,          -- Port scan, ARP spoofing, ...
    severity        TEXT NOT NULL,          -- crit / high / med
    source_ip       TEXT,
    source_mac      TEXT,
    target          TEXT,
    origin          TEXT,                   -- Internal / External
    location        TEXT,                   -- switch port or WAN interface
    protocol        TEXT,
    volume          TEXT,
    details         TEXT,
    response        TEXT,
    first_detected  TEXT,
    last_detected   TEXT,
    status          TEXT DEFAULT 'Active'   -- Active / Resolved
);

CREATE TABLE IF NOT EXISTS metrics (
    ts       TEXT,
    target   TEXT,
    latency  REAL,
    jitter   REAL,
    loss     REAL
);

CREATE TABLE IF NOT EXISTS links (
    ip      TEXT PRIMARY KEY,
    latency REAL,
    jitter  REAL,
    loss    REAL,
    checked TEXT
);

CREATE TABLE IF NOT EXISTS bandwidth (
    ts      TEXT,
    iface   TEXT,
    rx_mbps REAL,
    tx_mbps REAL
);

CREATE TABLE IF NOT EXISTS intel_cache (
    kind    TEXT,
    key     TEXT,
    value   TEXT,
    fetched REAL,
    PRIMARY KEY (kind, key)
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT
);

INSERT OR IGNORE INTO settings VALUES
 ('latency_threshold_ms','80'),
 ('loss_threshold_pct','5'),
 ('alert_unknown_devices','true'),
 ('telegram_alerts','false'),
 ('email_alerts','false'),
 ('auto_quarantine','false'),
 ('subnet','auto'),
 ('auto_scan','true'),
 ('auto_monitor','true');
