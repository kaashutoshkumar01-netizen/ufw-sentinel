-- ============================================================
--  UFW Sentinel — Database Schema
--  File: schema.sql
--  Run: sqlite3 ufw_sentinel.db < schema.sql
-- ============================================================

PRAGMA foreign_keys = ON;

-- ------------------------------------------------------------
-- TABLE: users
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL DEFAULT 'viewer',
    email         TEXT,
    created_at    DATETIME DEFAULT CURRENT_TIMESTAMP,
    last_login    DATETIME,
    is_active     INTEGER DEFAULT 1,
    totp_secret TEXT DEFAULT NULL,
    totp_enabled INTEGER DEFAULT 0
);

INSERT OR IGNORE INTO users (username, password_hash, role, email)
VALUES ('admin', 'placeholder', 'admin', 'admin@localhost');

-- ------------------------------------------------------------
-- TABLE: rule_history
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS rule_history (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER REFERENCES users(id),
    action      TEXT    NOT NULL,
    rule_text   TEXT,
    port        TEXT,
    protocol    TEXT,
    direction   TEXT,
    source_ip   TEXT,
    ufw_action  TEXT,
    status      TEXT    NOT NULL,
    message     TEXT,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ------------------------------------------------------------
-- TABLE: firewall_events
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS firewall_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER REFERENCES users(id),
    event_type  TEXT    NOT NULL,
    status      TEXT    NOT NULL,
    message     TEXT,
    ip_address  TEXT,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ------------------------------------------------------------
-- TABLE: settings
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS settings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    key         TEXT    NOT NULL UNIQUE,
    value       TEXT    NOT NULL,
    description TEXT,
    updated_at  DATETIME DEFAULT CURRENT_TIMESTAMP
);

INSERT OR IGNORE INTO settings (key, value, description) VALUES
    ('auto_refresh_interval', '15',           'Dashboard refresh seconds'),
    ('log_retention_days',    '30',           'Days to keep history'),
    ('default_policy_in',     'deny',         'Default incoming policy'),
    ('default_policy_out',    'allow',        'Default outgoing policy'),
    ('logging_level',         'low',          'UFW logging level'),
    ('dashboard_theme',       'dark',         'UI theme'),
    ('max_rules',             '100',          'Max rules allowed'),
    ('session_timeout',       '1800',         'Session timeout seconds'),
    ('notify_on_block',       '1',            'Log blocked connections'),
    ('app_name',              'UFW Sentinel', 'Dashboard title'),
    ('smtp_host',        'smtp.gmail.com', 'SMTP server hostname'),
    ('smtp_port',        '587',            'SMTP port (587=TLS, 465=SSL)'),
    ('smtp_user',        '',               'SMTP login email address'),
    ('smtp_pass',        '',               'SMTP login password or app password'),
    ('alert_from',       '',               'From address for alert emails'),
    ('alert_email',      '',               'Admin email to receive alerts'),
    ('alert_threshold',  '100',            'Block count per hour to trigger alert') ;

INSERT OR IGNORE INTO settings (key, value, description) VALUES
  ('abuseipdb_key', '', 'AbuseIPDB API key — free at https://www.abuseipdb.com');

-- ------------------------------------------------------------
-- TABLE: saved_rules
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS saved_rules (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER REFERENCES users(id),
    name        TEXT    NOT NULL,
    description TEXT,
    port        TEXT    NOT NULL,
    protocol    TEXT    NOT NULL DEFAULT 'tcp',
    direction   TEXT    NOT NULL DEFAULT 'in',
    ufw_action  TEXT    NOT NULL DEFAULT 'allow',
    source_ip   TEXT    DEFAULT 'any',
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
);

INSERT OR IGNORE INTO saved_rules
    (user_id,name,description,port,protocol,direction,ufw_action,source_ip)
VALUES
    (1,'Allow SSH',       'Incoming SSH',          '22',  'tcp','in', 'allow','any'),
    (1,'Allow HTTP',      'Incoming HTTP',          '80',  'tcp','in', 'allow','any'),
    (1,'Allow HTTPS',     'Incoming HTTPS',         '443', 'tcp','in', 'allow','any'),
    (1,'Allow DNS',       'DNS queries',            '53',  'udp','in', 'allow','any'),
    (1,'Block Telnet',    'Block Telnet',           '23',  'tcp','in', 'deny', 'any'),
    (1,'Block FTP',       'Block plain FTP',        '21',  'tcp','in', 'deny', 'any'),
    (1,'Limit SSH',       'Rate-limit SSH',         '22',  'tcp','in', 'limit','any'),
    (1,'Allow MySQL',     'MySQL localhost only',   '3306','tcp','in', 'allow','127.0.0.1'),
    (1,'Allow SMTP',      'Outgoing email',         '587', 'tcp','out','allow','any'),
    (1,'Allow PostgreSQL','PostgreSQL local',       '5432','tcp','in', 'allow','127.0.0.1');

-- ------------------------------------------------------------
-- TABLE: login_logs
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS login_logs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT    NOT NULL,
    status      TEXT    NOT NULL,
    ip_address  TEXT,
    user_agent  TEXT,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ------------------------------------------------------------
-- TABLE: blocked_ips
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS blocked_ips (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER REFERENCES users(id),
    ip_address  TEXT    NOT NULL UNIQUE,
    reason      TEXT,
    rule_num    INTEGER,
    blocked_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    expires_at  DATETIME
);

-- ------------------------------------------------------------
-- VIEWS
-- ------------------------------------------------------------
CREATE VIEW IF NOT EXISTS v_recent_activity AS
SELECT rh.id, u.username, rh.action, rh.rule_text,
       rh.status, rh.message, rh.created_at
FROM rule_history rh
LEFT JOIN users u ON u.id = rh.user_id
ORDER BY rh.created_at DESC LIMIT 50;

CREATE VIEW IF NOT EXISTS v_rule_stats AS
SELECT
    COUNT(*) AS total_actions,
    SUM(CASE WHEN action='add'    THEN 1 ELSE 0 END) AS rules_added,
    SUM(CASE WHEN action='delete' THEN 1 ELSE 0 END) AS rules_deleted,
    SUM(CASE WHEN status='success' THEN 1 ELSE 0 END) AS successful,
    SUM(CASE WHEN status='failed'  THEN 1 ELSE 0 END) AS failed
FROM rule_history;

-- TABLE: servers
-- Stores multiple remote server connections
CREATE TABLE IF NOT EXISTS servers (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT    NOT NULL,
    host         TEXT    NOT NULL,
    port         INTEGER DEFAULT 22,
    username     TEXT    NOT NULL,
    ssh_key_path TEXT,
    description  TEXT,
    is_active    INTEGER DEFAULT 1,
    last_seen    DATETIME,
    created_at   DATETIME DEFAULT CURRENT_TIMESTAMP
);

INSERT OR IGNORE INTO servers (name, host, port, username, description)
VALUES ('localhost', '127.0.0.1', 22, 'local', 'This server (local UFW)');

INSERT OR IGNORE INTO settings (key, value, description) VALUES
    ('auto_backup_enabled',  '0',     'Enable automatic backups: 1=yes, 0=no'),
    ('auto_backup_interval', 'daily', 'Auto backup interval: daily/weekly/monthly'),
    ('auto_backup_last',     '',      'Timestamp of last automatic backup');

INSERT OR IGNORE INTO settings (key, value, description) VALUES
    ('auto_block_enabled',   '0',  'Enable automatic IP blocking: 1=yes, 0=no'),
    ('auto_block_threshold', '20', 'Number of attempts before auto-blocking'),
    ('auto_block_window',    '60', 'Time window in minutes for counting attempts');
INSERT OR IGNORE INTO settings (key, value, description) VALUES
    ('email_report_enabled',  '0',      'Send scheduled email reports: 1=yes'),
    ('email_report_schedule', 'weekly', 'Email report schedule: daily/weekly'),
    ('email_report_last',     '',       'Last email report timestamp');
INSERT OR IGNORE INTO settings (key, value, description) VALUES
    ('virustotal_key', '', 'VirusTotal API key — free at https://www.virustotal.com');
INSERT OR IGNORE INTO settings (key, value, description) VALUES
    ('siem_webhook_url', '', 'SIEM webhook URL for event forwarding (Splunk HEC/Logstash)');
