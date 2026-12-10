#!/usr/bin/env python3
"""
UFW Sentinel — app.py
17 Security Layers:
  L1  Login Authentication
  L2  Password Hashing (Werkzeug PBKDF2)
  L3  Session Management (timeout, HttpOnly, Secure, SameSite)
  L4  Role-Based Access Control (admin / viewer)
  L5  Input Validation (port, IP, protocol, action)
  L6  Safe Command Execution (subprocess.run, no shell=True)
  L7  CSRF Protection
  L8  HTTPS ready
  L9  Secure Cookies
  L10 Audit Logging
  L11 Database Security (parameterized queries)
  L12 API Protection (login + role on every route)
  L13 Restricted sudo (only /usr/sbin/ufw)
  L14 Rate Limiting
  L15 Automatic Logout (30 min)
  L16 Backup & Restore
  L17 Error Handling (no tracebacks to client)
"""

import subprocess, re, sqlite3, os, json, csv, io, logging, secrets, traceback
from datetime import datetime, timedelta
from functools import wraps
from flask import (Flask, jsonify, request, render_template,
                   session, g, make_response, send_file, has_request_context,
                   redirect, url_for)
from werkzeug.security import generate_password_hash, check_password_hash
import smtplib
from email.mime.text    import MIMEText
from email.mime.multipart import MIMEMultipart
import threading
import datetime as dt

try:
    from flask_limiter import Limiter
    from flask_limiter.util import get_remote_address
    HAS_LIMITER = True
except ImportError:
    HAS_LIMITER = False

# ============================================================
#  APP CONFIG
# ============================================================
app = Flask(__name__)
app.secret_key                         = os.environ.get("SECRET_KEY", secrets.token_hex(32))
app.config["SESSION_COOKIE_HTTPONLY"]  = True       # L9
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"       # L9
app.config["SESSION_COOKIE_SECURE"]   = False       # L8 — set True in prod HTTPS
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)  # L15

if HAS_LIMITER:
    limiter = Limiter(get_remote_address, app=app,
                      default_limits=["200 per minute"],
                      storage_uri="memory://")

# L10 — file audit log
logging.basicConfig(
    filename="ufw_sentinel_audit.log",
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)
audit_log = logging.getLogger("ufw_sentinel")

UFW_BIN    = "/usr/sbin/ufw"
DB_PATH    = "ufw_sentinel.db"
BACKUP_DIR = "backups"
REPORT_DIR = "reports"
os.makedirs(BACKUP_DIR, exist_ok=True)
os.makedirs(REPORT_DIR, exist_ok=True)

# ============================================================
#  L10 — AUDIT LOG HELPER
# ============================================================
def audit(action, detail="", status="OK"):
    if has_request_context():
        user = session.get("username", "anonymous")
        ip = request.remote_addr
    else:
        user = "system"
        ip = "127.0.0.1"

    audit_log.info(
        f"USER={user} IP={ip} ACTION={action} STATUS={status} {detail}"
    )

# ============================================================
#  L11 — DATABASE
# ============================================================
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, detect_types=sqlite3.PARSE_DECLTYPES)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

@app.teardown_appcontext
def close_db(e):
    db = g.pop("db", None)
    if db:
        db.close()

def init_db():
    with app.app_context():
        db = get_db()
        with open("schema.sql") as f:
            db.executescript(f.read())
        db.execute(
            "UPDATE users SET password_hash=? WHERE username='admin'",
            (generate_password_hash("admin123"),)
        )
        db.commit()

def get_setting(key, default=""):
    row = get_db().execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default

# ============================================================
#  L7 — CSRF
# ============================================================
def generate_csrf():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]

def check_csrf():
    token = (request.headers.get("X-CSRF-Token") or
             (request.get_json(silent=True) or {}).get("csrf_token") or
             request.form.get("csrf_token"))
    if not token or token != session.get("csrf_token"):
        audit("CSRF_FAIL", status="BLOCKED")
        return jsonify({"error": "CSRF token invalid"}), 403

# ============================================================
#  L4 / L12 — AUTH DECORATORS
# ============================================================
def require_login(f):
    @wraps(f)
    def decorated(*a, **kw):
        if "user_id" not in session:
            # Browser page requests should go to login.
            # API requests should receive a JSON authentication error.
            if request.path.startswith("/api/") or request.is_json:
                return jsonify({"error": "Login required", "redirect": "/login"}), 401
            return redirect(url_for("login_page"))
        session.modified = True
        return f(*a, **kw)
    return decorated

def require_admin(f):
    @wraps(f)
    def decorated(*a, **kw):
        if "user_id" not in session:
            return jsonify({"error": "Login required"}), 401
        if session.get("role") != "admin":
            audit("ADMIN_REQUIRED", status="DENIED")
            return jsonify({"error": "Admin role required"}), 403
        session.modified = True
        return f(*a, **kw)
    return decorated

# ============================================================
#  L5 — INPUT VALIDATION
# ============================================================
VALID_ACTIONS    = {"allow", "deny", "reject", "limit"}
VALID_PROTOCOLS  = {"tcp", "udp", "any"}
VALID_DIRECTIONS = {"in", "out"}

def validate_port(port):
    port = str(port).strip()
    if re.match(r"^\d{1,5}(:\d{1,5})?$", port):
        parts = port.split(":")
        if all(1 <= int(p) <= 65535 for p in parts):
            return port
    raise ValueError(f"Invalid port: {port}")

def validate_ip(ip):
    ip = str(ip).strip()
    if ip == "any":
        return ip
    if re.match(r"^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$", ip):
        return ip
    raise ValueError(f"Invalid IP: {ip}")

def validate_action(action):
    if action not in VALID_ACTIONS:
        raise ValueError(f"Invalid action: {action}")
    return action

# ============================================================
#  L6 / L13 — SAFE UFW EXECUTION
# ============================================================
def run_ufw(args):
    """
    L6 — subprocess.run with fixed list. Never shell=True.
    L13 — only /usr/sbin/ufw allowed via sudo.
    """
    cmd = ["sudo", "-n", UFW_BIN] + [str(a) for a in args]
    try:
        r = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=15,
            shell=False        # L6 — NEVER shell=True
        )
        out = (r.stdout + r.stderr).strip()
        audit(f"UFW {' '.join(args)}", out[:200], "OK" if r.returncode == 0 else "FAIL")
        return r.returncode == 0, out
    except FileNotFoundError:
        return False, "ufw not found"
    except subprocess.TimeoutExpired:
        return False, "Timeout"
    except Exception as e:
        import traceback
        traceback.print_exc()
        return False, str(e)    # L17

def parse_status(raw):
    lines = raw.splitlines()
    data  = {"active": False, "logging": "", "default": "", "rules": []}
    for line in lines:
        line = line.strip()
        if line.startswith("Status:"):
            data["active"] = "active" in line
        elif line.startswith("Logging:"):
            data["logging"] = line.split(":", 1)[1].strip()
        elif line.startswith("Default:"):
            data["default"] = line.split(":", 1)[1].strip()
    started = False
    for line in lines:
        if re.match(r"^-+\s+-+\s+-+$", line.strip()):
            started = True
            continue
        if started and line.strip():
            parts = re.split(r"\s{2,}", line.strip())
            if len(parts) >= 3:
                data["rules"].append({"to": parts[0], "action": parts[1], "from": parts[2]})
    return data

# ============================================================
#  L10 — DB LOG HELPERS
# ============================================================
def log_rule(action, rule_text, port, protocol, direction, source, ufw_action, status, msg):
    db = get_db()
    db.execute(
        """INSERT INTO rule_history
           (user_id,action,rule_text,port,protocol,direction,source_ip,ufw_action,status,message)
           VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (session.get("user_id", 1), action, rule_text,
         port, protocol, direction, source, ufw_action, status, msg)
    )
    db.commit()

def log_event(event_type, status, message):
    db = get_db()
    db.execute(
        "INSERT INTO firewall_events (user_id,event_type,status,message,ip_address) VALUES (?,?,?,?,?)",
        (session.get("user_id", 1), event_type, status, message, request.remote_addr)
    )
    db.commit()

# ============================================================
#  L3 — SESSION EXPIRY (before every request)
# ============================================================
@app.before_request
def check_session():
    public = {"login_page", "api_login", "static"}
    if request.endpoint in public:
        return
    if "user_id" in session:
        last = session.get("last_active")
        now  = datetime.now().timestamp()
        if last and (now - last) > 1800:
            session.clear()
            if request.path.startswith("/api/"):
                return jsonify({"error": "Session expired", "redirect": "/login"}), 401
            return make_response("", 302, {"Location": "/login"})
        session["last_active"] = now
        session.permanent      = True

# ============================================================
#  L9 — SECURITY RESPONSE HEADERS (after every response)
# ============================================================
@app.after_request
def security_headers(response):
    response.headers["X-Frame-Options"]           = "DENY"
    response.headers["X-Content-Type-Options"]    = "nosniff"
    response.headers["X-XSS-Protection"]          = "1; mode=block"
    response.headers["Referrer-Policy"]            = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"]         = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"]   = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net; "
        "font-src 'self' https://fonts.gstatic.com https://cdn.jsdelivr.net; "
        "img-src 'self' data:; connect-src 'self';"
    )
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response

# ============================================================
#  AUTH ROUTES
# ============================================================
@app.route("/login")
def login_page():
    return render_template("login.html")

# ============================================================
#  LANDING PAGE — modern marketing page → login → dashboard
# ============================================================
@app.route("/")
@app.route("/landing")
@app.route("/home")
def landing_page():
    """Modern landing page. Redirects to dashboard if already logged in."""
    if session.get("user_id"):
        return redirect(url_for("index"))
    return render_template("landing.html")


@app.route("/api/login", methods=["POST"])
def api_login():
    if HAS_LIMITER:
        limiter.limit("10 per minute")(lambda: None)()
    data     = request.get_json(force=True)
    username = str(data.get("username", "")).strip()[:50]
    password = str(data.get("password", ""))[:200]
    ip       = request.remote_addr
    ua       = request.headers.get("User-Agent", "")[:200]
    db       = get_db()
    try:
        user = db.execute(
            "SELECT * FROM users WHERE username=? AND is_active=1", (username,)
        ).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            # 2FA check
            if user["totp_enabled"]:
                session["pending_2fa_user"] = user["id"]
                return jsonify({
                   "success": True,
                   "requires_2fa": True,
                   "message": "Enter your authenticator OTP to continue"
            })
            
            session["user_id"]     = user["id"]
            session["username"]    = user["username"]
            session["role"]        = user["role"]
            session["last_active"] = datetime.now().timestamp()
            session.permanent      = True
            generate_csrf()                        # L7
            db.execute("UPDATE users SET last_login=? WHERE id=?", (datetime.now(), user["id"]))
            db.execute("INSERT INTO login_logs (username,status,ip_address,user_agent) VALUES (?,?,?,?)",
                       (username, "success", ip, ua))
            db.commit()
            audit("LOGIN", f"user={username}", "OK")
            return jsonify({"success": True, "username": username,
                            "role": user["role"], "csrf_token": session["csrf_token"]})
        db.execute("INSERT INTO login_logs (username,status,ip_address,user_agent) VALUES (?,?,?,?)",
                   (username, "failed", ip, ua))
        db.commit()
        audit("LOGIN_FAIL", f"user={username}", "DENIED")
        return jsonify({"success": False, "message": "Invalid credentials"}), 401
    except Exception:
        return jsonify({"success": False, "message": "Login error"}), 500

@app.route("/api/logout", methods=["POST"])
def api_logout():
    audit("LOGOUT")
    session.clear()
    return jsonify({"success": True})

@app.route("/api/csrf-token")
@require_login
def api_csrf_token():
    return jsonify({"csrf_token": generate_csrf()})

# ============================================================
#  MAIN PAGE
# ============================================================
@app.route("/dashboard")
@require_login
def index():
    return render_template("index.html", csrf_token=generate_csrf())

# ============================================================
#  FIREWALL STATUS
# ============================================================
@app.route("/api/status")
@require_login
def api_status():
    try:
        ok, out = run_ufw(["status", "verbose"])
        if not ok:
            return jsonify({"error": out}), 500
        status = parse_status(out)
        status["settings"] = {
            "auto_refresh_interval": get_setting("auto_refresh_interval", "15"),
            "app_name":              get_setting("app_name", "UFW Sentinel"),
        }
        return jsonify(status)
    except Exception as e:
        traceback.print_exc()
        return jsonify({
            "error": str(e),
            "type": type(e).__name__
        }), 500

@app.route("/api/numbered")
@require_login
def api_numbered():
    try:
        ok, out = run_ufw(["status", "numbered"])
        if not ok:
            return jsonify({"error": out}), 500
        rules = []
        for line in out.splitlines():
            m = re.match(r"^\[\s*(\d+)\]\s+(.*)$", line.strip())
            if m:
                rules.append({"num": int(m.group(1)), "text": m.group(2)})
        return jsonify({"rules": rules})
    except Exception as e:
        traceback.print_exc()
        return jsonify({
            "error": str(e),
            "type": type(e).__name__
        }), 500

# ============================================================
#  FIREWALL CONTROL — admin only
# ============================================================
@app.route("/api/enable", methods=["POST"])
@require_admin
def api_enable():
    err = check_csrf()
    if err: return err
    ok, out = run_ufw(["--force", "enable"])
    log_event("enabled", "success" if ok else "failed", out)
    return jsonify({"success": ok, "message": out})

@app.route("/api/disable", methods=["POST"])
@require_admin
def api_disable():
    err = check_csrf()
    if err: return err
    ok, out = run_ufw(["--force", "disable"])
    log_event("disabled", "success" if ok else "failed", out)
    return jsonify({"success": ok, "message": out})

@app.route("/api/reset", methods=["POST"])
@require_admin
def api_reset():
    err = check_csrf()
    if err: return err
    ok, out = run_ufw(["--force", "reset"])
    log_event("reset", "success" if ok else "failed", out)
    return jsonify({"success": ok, "message": out})

# ============================================================
#  RULES — ADD (admin, L5 validation)
# ============================================================
@app.route("/api/rules", methods=["POST"])
@require_admin
def api_add_rule():
    err = check_csrf()
    if err: return err
    data = request.get_json(force=True)
    try:
        action    = validate_action(data.get("action", "allow"))
        port      = validate_port(data.get("port", ""))
        proto     = data.get("protocol", "tcp")
        src       = validate_ip(data.get("from", "any") or "any")
        direction = data.get("direction", "in")
        if proto not in VALID_PROTOCOLS:
            return jsonify({"success": False, "message": "Invalid protocol"}), 400
        if direction not in VALID_DIRECTIONS:
            return jsonify({"success": False, "message": "Invalid direction"}), 400
    except ValueError as e:
        return jsonify({"success": False, "message": str(e)}), 400

    args = [action]
    if direction == "out":
        args.append("out")
    if src != "any":
        args += ["from", src, "to", "any", "port", port]
        if proto != "any":
            args += ["proto", proto]
    else:
        args.append(port if proto == "any" else f"{port}/{proto}")

    ok, out = run_ufw(args)
    log_rule("add", f"{action} {direction} {port}/{proto} from {src}",
             port, proto, direction, src, action,
             "success" if ok else "failed", out)
    return jsonify({"success": ok, "message": out})

# ============================================================
#  RULES — DELETE (admin)
# ============================================================
@app.route("/api/rules/<int:rule_num>", methods=["DELETE"])
@require_admin
def api_delete_rule(rule_num):
    err = check_csrf()
    if err: return err
    ok, out = run_ufw(["--force", "delete", str(rule_num)])
    log_rule("delete", f"rule #{rule_num}", str(rule_num), "", "", "", "delete",
             "success" if ok else "failed", out)
    return jsonify({"success": ok, "message": out})

# ============================================================
#  DATABASE API ROUTES
# ============================================================
@app.route("/api/db/history")
@require_login
def api_history():
    try:
        limit = min(int(request.args.get("limit", 50)), 500)
        rows  = get_db().execute(
            """SELECT rh.*, u.username FROM rule_history rh
               LEFT JOIN users u ON u.id=rh.user_id
               ORDER BY rh.created_at DESC LIMIT ?""", (limit,)
        ).fetchall()
        return jsonify({"history": [dict(r) for r in rows]})
    except Exception:
        return jsonify({"error": "Could not load history"}), 500

@app.route("/api/db/events")
@require_login
def api_events():
    try:
        rows = get_db().execute(
            """SELECT fe.*, u.username FROM firewall_events fe
               LEFT JOIN users u ON u.id=fe.user_id
               ORDER BY fe.created_at DESC LIMIT 100"""
        ).fetchall()
        return jsonify({"events": [dict(r) for r in rows]})
    except Exception:
        return jsonify({"error": "Could not load events"}), 500

@app.route("/api/db/settings", methods=["GET"])
@require_login
def api_get_settings():
    rows = get_db().execute("SELECT * FROM settings ORDER BY key").fetchall()
    return jsonify({"settings": [dict(r) for r in rows]})

@app.route("/api/db/settings", methods=["PUT"])
@require_admin
def api_update_settings():
    err = check_csrf()
    if err: return err
    data = request.get_json(force=True)
    db   = get_db()
    for key, value in data.items():
        if re.match(r"^[\w_]+$", key):
            db.execute("UPDATE settings SET value=?,updated_at=? WHERE key=?",
                       (str(value)[:500], datetime.now(), key))
    db.commit()
    return jsonify({"success": True, "message": "Settings updated"})

@app.route("/api/db/saved-rules", methods=["GET"])
@require_login
def api_get_saved_rules():
    rows = get_db().execute("SELECT * FROM saved_rules ORDER BY name").fetchall()
    return jsonify({"saved_rules": [dict(r) for r in rows]})

@app.route("/api/db/saved-rules", methods=["POST"])
@require_admin
def api_save_rule():
    err = check_csrf()
    if err: return err
    data = request.get_json(force=True)
    db   = get_db()
    try:
        port = validate_port(data.get("port", ""))
        src  = validate_ip(data.get("source_ip", "any") or "any")
    except ValueError as e:
        return jsonify({"success": False, "message": str(e)}), 400
    db.execute(
        """INSERT INTO saved_rules
           (user_id,name,description,port,protocol,direction,ufw_action,source_ip)
           VALUES (?,?,?,?,?,?,?,?)""",
        (session.get("user_id", 1), data.get("name","")[:100],
         data.get("description","")[:200], port,
         data.get("protocol","tcp"), data.get("direction","in"),
         data.get("ufw_action","allow"), src)
    )
    db.commit()
    return jsonify({"success": True, "message": "Template saved"})

@app.route("/api/db/saved-rules/<int:rule_id>", methods=["DELETE"])
@require_admin
def api_delete_saved_rule(rule_id):
    err = check_csrf()
    if err: return err
    get_db().execute("DELETE FROM saved_rules WHERE id=?", (rule_id,))
    get_db().commit()
    return jsonify({"success": True})

@app.route("/api/db/blocked-ips", methods=["GET"])
@require_login
def api_get_blocked():
    rows = get_db().execute("SELECT * FROM blocked_ips ORDER BY blocked_at DESC").fetchall()
    return jsonify({"blocked_ips": [dict(r) for r in rows]})

@app.route("/api/db/blocked-ips", methods=["POST"])
@require_admin
def api_block_ip():
    err = check_csrf()
    if err: return err
    data = request.get_json(force=True)
    try:
        ip = validate_ip(data.get("ip_address",""))
    except ValueError as e:
        return jsonify({"success": False, "message": str(e)}), 400
    reason = str(data.get("reason","Manually blocked"))[:200]
    ok, out = run_ufw(["deny", "from", ip])
    if ok:
        db = get_db()
        db.execute("INSERT OR IGNORE INTO blocked_ips (user_id,ip_address,reason) VALUES (?,?,?)",
                   (session.get("user_id",1), ip, reason))
        db.commit()
    return jsonify({"success": ok, "message": out})

@app.route("/api/db/blocked-ips/<int:entry_id>", methods=["DELETE"])
@require_admin
def api_unblock_ip(entry_id):
    err = check_csrf()
    if err: return err
    db  = get_db()
    row = db.execute("SELECT * FROM blocked_ips WHERE id=?", (entry_id,)).fetchone()
    if not row:
        return jsonify({"success": False, "message": "Not found"}), 404
    ok, out = run_ufw(["delete", "deny", "from", row["ip_address"]])
    if ok:
        db.execute("DELETE FROM blocked_ips WHERE id=?", (entry_id,))
        db.commit()
    return jsonify({"success": ok, "message": out})

@app.route("/api/db/users", methods=["GET"])
@require_admin
def api_get_users():
    rows = get_db().execute(
        "SELECT id,username,role,email,created_at,last_login,is_active FROM users"
    ).fetchall()
    return jsonify({"users": [dict(r) for r in rows]})

@app.route("/api/db/users", methods=["POST"])
@require_admin
def api_add_user():
    err = check_csrf()
    if err: return err
    data     = request.get_json(force=True)
    username = re.sub(r"[^\w]", "", str(data.get("username","")).strip())[:30]
    password = str(data.get("password",""))
    role     = data.get("role","viewer")
    email    = str(data.get("email",""))[:100]
    if not username or len(password) < 8:
        return jsonify({"success": False, "message": "Username required, password min 8 chars"}), 400
    if role not in ("admin","viewer"):
        return jsonify({"success": False, "message": "Role must be admin or viewer"}), 400
    try:
        get_db().execute(
            "INSERT INTO users (username,password_hash,role,email) VALUES (?,?,?,?)",
            (username, generate_password_hash(password), role, email)
        )
        get_db().commit()
        return jsonify({"success": True, "message": f"User '{username}' created"})
    except sqlite3.IntegrityError:
        return jsonify({"success": False, "message": "Username already exists"}), 409

@app.route("/api/db/login-logs")
@require_admin
def api_login_logs():
    rows = get_db().execute(
        "SELECT * FROM login_logs ORDER BY created_at DESC LIMIT 100"
    ).fetchall()
    return jsonify({"login_logs": [dict(r) for r in rows]})

@app.route("/api/db/stats")
@require_login
def api_stats():
    db          = get_db()
    rule_stats  = db.execute("SELECT * FROM v_rule_stats").fetchone()
    total_users = db.execute("SELECT COUNT(*) AS c FROM users WHERE is_active=1").fetchone()
    blocked     = db.execute("SELECT COUNT(*) AS c FROM blocked_ips").fetchone()
    recent      = db.execute("SELECT * FROM v_recent_activity LIMIT 10").fetchall()
    return jsonify({
        "rule_stats":        dict(rule_stats) if rule_stats else {},
        "total_users":       total_users["c"] if total_users else 0,
        "blocked_ips":       blocked["c"] if blocked else 0,
        "recent_activity":   [dict(r) for r in recent],
    })

# ============================================================
#  UFW LOG READER
# ============================================================
@app.route("/api/logs/ufw")
@require_login
def api_ufw_logs():
    limit = min(int(request.args.get("limit", 100)), 500)
    try:
        with open("/var/log/ufw.log") as f:
            lines = f.readlines()[-limit:]
        entries = []
        for line in reversed(lines):
            line  = line.strip()
            entry = {"raw": line, "action": "INFO", "src": "", "dst": "",
                     "proto": "", "dpt": "", "time": ""}
            # ISO format: 2026-07-07T17:56:01.123+05:30
            ts = re.match(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})", line)
            if ts:
                entry["time"] = ts.group(1) + " " + ts.group(2)
            else:
                # Old syslog format: Jul  7 17:56:01
                ts2 = re.match(r"^(\w{3}\s+\d+\s+[\d:]+)", line)
                if ts2:
                    entry["time"] = ts2.group(1)
            for kw, val in [("[UFW BLOCK]","BLOCK"),("[UFW ALLOW]","ALLOW"),("[UFW LIMIT]","LIMIT")]:
                if kw in line:
                    entry["action"] = val
            for field, key in [("SRC=","src"),("DST=","dst"),("PROTO=","proto"),("DPT=","dpt")]:
                m = re.search(field + r"([\w.:]+)", line)
                if m:
                    entry[key] = m.group(1)
            entries.append(entry)
        return jsonify({"logs": entries, "total": len(entries)})
    except FileNotFoundError:
        return jsonify({"error": "Log file not found"}), 404
    except PermissionError:
        return jsonify({"error": "Permission denied"}), 403

@app.route("/api/logs/ufw/stats")
@require_login
def api_ufw_log_stats():
    stats = {"BLOCK":0,"ALLOW":0,"LIMIT":0,"total":0,
             "top_blocked_ips":{},"top_ports":{},"proto_counts":{}}
    try:
        with open("/var/log/ufw.log") as f:
            for line in f:
                stats["total"] += 1
                if "[UFW BLOCK]" in line:
                    stats["BLOCK"] += 1
                    src = re.search(r"SRC=([\d.]+)", line)
                    dpt = re.search(r"DPT=(\d+)", line)
                    if src:
                        ip = src.group(1)
                        stats["top_blocked_ips"][ip] = stats["top_blocked_ips"].get(ip,0)+1
                    if dpt:
                        p = dpt.group(1)
                        stats["top_ports"][p] = stats["top_ports"].get(p,0)+1
                elif "[UFW ALLOW]" in line:
                    stats["ALLOW"] += 1
                elif "[UFW LIMIT]" in line:
                    stats["LIMIT"] += 1
                proto = re.search(r"PROTO=(\w+)", line)
                if proto:
                    p = proto.group(1)
                    stats["proto_counts"][p] = stats["proto_counts"].get(p,0)+1
        stats["top_blocked_ips"] = dict(
            sorted(stats["top_blocked_ips"].items(), key=lambda x:x[1], reverse=True)[:10])
        stats["top_ports"] = dict(
            sorted(stats["top_ports"].items(), key=lambda x:x[1], reverse=True)[:10])
    except Exception:
        pass
    return jsonify(stats)

# ============================================================
#  ANALYTICS
# ============================================================
@app.route("/api/analytics/rules")
@require_login
def api_analytics_rules():
    db     = get_db()
    daily  = db.execute("""
        SELECT DATE(created_at) AS day, COUNT(*) AS total,
               SUM(CASE WHEN status='success' THEN 1 ELSE 0 END) AS success
        FROM rule_history GROUP BY DATE(created_at) ORDER BY day DESC LIMIT 30
    """).fetchall()
    breakdown = db.execute(
        "SELECT ufw_action, COUNT(*) AS count FROM rule_history GROUP BY ufw_action"
    ).fetchall()
    top_users = db.execute("""
        SELECT u.username, COUNT(*) AS actions FROM rule_history rh
        LEFT JOIN users u ON u.id=rh.user_id GROUP BY rh.user_id ORDER BY actions DESC LIMIT 5
    """).fetchall()
    return jsonify({
        "daily":     [dict(r) for r in daily],
        "breakdown": [dict(r) for r in breakdown],
        "top_users": [dict(r) for r in top_users],
    })

@app.route("/api/analytics/events")
@require_login
def api_analytics_events():
    rows = get_db().execute("""
        SELECT DATE(created_at) AS day, event_type, COUNT(*) AS count
        FROM firewall_events GROUP BY day,event_type ORDER BY day DESC LIMIT 30
    """).fetchall()
    return jsonify({"events": [dict(r) for r in rows]})

# ============================================================
#  BACKUP & RESTORE
# ============================================================
@app.route("/api/backup/create", methods=["POST"])
@require_admin
def api_backup_create():
    err = check_csrf()
    if err: return err
    db   = get_db()
    ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
    name = f"ufw_sentinel_backup_{ts}.json"
    path = os.path.join(BACKUP_DIR, name)
    ok, ufw_out = run_ufw(["status", "numbered"])
    backup = {
        "version":     "1.0",
        "created_at":  datetime.now().isoformat(),
        "ufw_rules":   ufw_out,
        "settings":    [dict(r) for r in db.execute("SELECT * FROM settings").fetchall()],
        "saved_rules": [dict(r) for r in db.execute("SELECT * FROM saved_rules").fetchall()],
        "history":     [dict(r) for r in db.execute(
            "SELECT * FROM rule_history ORDER BY created_at DESC LIMIT 500"
        ).fetchall()],
    }
    with open(path, "w") as f:
        json.dump(backup, f, indent=2, default=str)
    log_event("backup", "success", f"Backup: {name}")
    return jsonify({"success": True, "filename": name, "message": f"Backup saved: {name}"})

@app.route("/api/backup/list")
@require_login
def api_backup_list():
    files = []
    for f in sorted(os.listdir(BACKUP_DIR), reverse=True):
        if f.endswith(".json"):
            p = os.path.join(BACKUP_DIR, f)
            files.append({"filename": f,
                          "size_kb":  round(os.path.getsize(p)/1024, 1),
                          "created":  datetime.fromtimestamp(os.path.getctime(p)).isoformat()})
    return jsonify({"backups": files})

@app.route("/api/backup/download/<filename>")
@require_admin
def api_backup_download(filename):
    filename = os.path.basename(filename)
    path     = os.path.join(BACKUP_DIR, filename)
    if not os.path.exists(path):
        return jsonify({"error": "Not found"}), 404
    return send_file(path, as_attachment=True, download_name=filename)

@app.route("/api/backup/restore", methods=["POST"])
@require_admin
def api_backup_restore():
    if "file" not in request.files:
        return jsonify({"success": False, "message": "No file uploaded"}), 400
    data     = json.load(request.files["file"])
    db       = get_db()
    restored = []
    if "settings" in data:
        for s in data["settings"]:
            db.execute("UPDATE settings SET value=?,updated_at=? WHERE key=?",
                       (s["value"], datetime.now(), s["key"]))
        restored.append("settings")
    if "saved_rules" in data:
        db.execute("DELETE FROM saved_rules")
        for r in data["saved_rules"]:
            db.execute(
                """INSERT OR IGNORE INTO saved_rules
                   (name,description,port,protocol,direction,ufw_action,source_ip)
                   VALUES (?,?,?,?,?,?,?)""",
                (r.get("name"), r.get("description"), r.get("port"),
                 r.get("protocol"), r.get("direction"),
                 r.get("ufw_action"), r.get("source_ip"))
            )
        restored.append("saved_rules")
    db.commit()
    log_event("restore", "success", f"Restored: {', '.join(restored)}")
    return jsonify({"success": True, "restored": restored,
                    "message": f"Restored: {', '.join(restored)}"})

@app.route("/api/backup/delete/<filename>", methods=["DELETE"])
@require_admin
def api_backup_delete(filename):
    filename = os.path.basename(filename)
    path     = os.path.join(BACKUP_DIR, filename)
    if not os.path.exists(path):
        return jsonify({"error": "Not found"}), 404
    os.remove(path)
    return jsonify({"success": True, "message": f"{filename} deleted"})

# ============================================================
#  REPORTS
# ============================================================
def build_report_data():
    db = get_db()
    ok, ufw_out  = run_ufw(["status", "numbered"])
    raw_rules    = []
    if ok:
        for line in ufw_out.splitlines():
            m = re.match(r"^\[\s*(\d+)\]\s+(.*)$", line.strip())
            if m:
                raw_rules.append({"num": m.group(1), "rule": m.group(2)})
    return {
        "generated_at": datetime.now().isoformat(sep=" ", timespec="seconds"),
        "firewall":     parse_status(ufw_out) if ok else {},
        "rules":        raw_rules,
        "history":      [dict(r) for r in db.execute(
            "SELECT * FROM rule_history ORDER BY created_at DESC LIMIT 200").fetchall()],
        "events":       [dict(r) for r in db.execute(
            "SELECT * FROM firewall_events ORDER BY created_at DESC LIMIT 100").fetchall()],
        "settings":     [dict(r) for r in db.execute("SELECT * FROM settings").fetchall()],
        "blocked_ips":  [dict(r) for r in db.execute("SELECT * FROM blocked_ips").fetchall()],
        "users":        [dict(r) for r in db.execute(
            "SELECT id,username,role,email,created_at,last_login FROM users").fetchall()],
        "stats":        dict(db.execute("SELECT * FROM v_rule_stats").fetchone() or {}),
    }

@app.route("/api/reports/json")
@require_login
def api_report_json():
    data     = build_report_data()
    response = make_response(json.dumps(data, indent=2, default=str))
    response.headers["Content-Type"]        = "application/json"
    response.headers["Content-Disposition"] = \
        f"attachment; filename=ufw_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    return response

@app.route("/api/reports/csv")
@require_login
def api_report_csv():
    section  = request.args.get("section", "history")
    data     = build_report_data()
    output   = io.StringIO()
    writer   = csv.writer(output)
    sections = {
        "history":     ("Rule History",    data["history"]),
        "events":      ("Events",          data["events"]),
        "rules":       ("Active Rules",    data["rules"]),
        "blocked_ips": ("Blocked IPs",     data["blocked_ips"]),
        "users":       ("Users",           data["users"]),
    }
    title, rows = sections.get(section, ("History", data["history"]))
    writer.writerow([f"UFW Sentinel — {title}"])
    writer.writerow([f"Generated: {data['generated_at']}"])
    writer.writerow([])
    if rows:
        writer.writerow(rows[0].keys())
        for r in rows:
            writer.writerow([str(v) for v in r.values()])
    response = make_response(output.getvalue())
    response.headers["Content-Type"]        = "text/csv"
    response.headers["Content-Disposition"] = \
        f"attachment; filename=ufw_{section}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    return response

@app.route("/api/reports/html")
@require_login
def api_report_html():
    data = build_report_data()
    fw   = data["firewall"]
    st   = data["stats"]

    def tbl(headers, rows, keys):
        head = "".join(f"<th>{h}</th>" for h in headers)
        body = "".join(
            "<tr>" + "".join(f"<td>{r.get(k,'—')}</td>" for k in keys) + "</tr>"
            for r in rows
        ) or "<tr><td colspan='99' class='empty'>No data</td></tr>"
        return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"

    html = f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>UFW Report {data['generated_at']}</title>
<style>
  body{{font-family:system-ui;background:#f6f8fa;color:#24292f;padding:24px}}
  .page{{max-width:1100px;margin:0 auto;background:#fff;border:1px solid #d0d7de;border-radius:8px;overflow:hidden}}
  .hdr{{background:#0d1117;color:#e6edf3;padding:24px 32px;display:flex;justify-content:space-between}}
  .hdr h1{{font-size:20px}}.hdr-meta{{font-size:12px;font-family:monospace;color:#8b949e;text-align:right}}
  .sec{{padding:20px 32px;border-bottom:1px solid #d0d7de}}
  h2{{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:#57606a;margin-bottom:12px}}
  .cards{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:4px}}
  .card{{background:#f6f8fa;border:1px solid #d0d7de;border-radius:6px;padding:14px;text-align:center}}
  .cv{{font-size:24px;font-weight:700;font-family:monospace}}
  .green{{color:#1a7f37}}.red{{color:#cf222e}}.blue{{color:#0969da}}.amber{{color:#9a6700}}
  table{{width:100%;border-collapse:collapse;font-size:12px}}
  th{{background:#f6f8fa;border:1px solid #d0d7de;padding:6px 10px;text-align:left;font-size:10px;text-transform:uppercase;color:#57606a}}
  td{{border:1px solid #d0d7de;padding:6px 10px;word-break:break-word}}
  tr:nth-child(even) td{{background:#f6f8fa}}
  .empty{{text-align:center;color:#8b949e;font-style:italic;padding:16px}}
  .ftr{{background:#f6f8fa;padding:12px 32px;font-size:11px;color:#8b949e;text-align:center;border-top:1px solid #d0d7de}}
  @media print{{body{{padding:0}}.page{{border:none}}}}
</style></head><body><div class="page">
<div class="hdr"><h1>🛡️ UFW Sentinel — Firewall Report</h1>
<div class="hdr-meta">Generated: {data['generated_at']}<br>Host: {os.uname().nodename}</div></div>

<div class="sec"><h2>📊 Summary</h2><div class="cards">
  <div class="card"><div class="cv {'green' if fw.get('active') else 'red'}">{'ACTIVE' if fw.get('active') else 'INACTIVE'}</div><div>State</div></div>
  <div class="card"><div class="cv blue">{len(data['rules'])}</div><div>Active Rules</div></div>
  <div class="card"><div class="cv amber">{st.get('rules_added',0)}</div><div>Rules Added</div></div>
  <div class="card"><div class="cv red">{len(data['blocked_ips'])}</div><div>Blocked IPs</div></div>
</div></div>

<div class="sec"><h2>📋 Active Rules</h2>{tbl(['#','Rule'],data['rules'],['num','rule'])}</div>
<div class="sec"><h2>🚫 Blocked IPs</h2>{tbl(['IP','Reason','Blocked At'],data['blocked_ips'],['ip_address','reason','blocked_at'])}</div>
<div class="sec"><h2>📜 Rule History</h2>{tbl(['Time','Action','Rule','Port','Protocol','Status'],data['history'],['created_at','action','rule_text','port','protocol','status'])}</div>
<div class="sec"><h2>⚡ Firewall Events</h2>{tbl(['Time','Event','Status','IP'],data['events'],['created_at','event_type','status','ip_address'])}</div>
<div class="sec"><h2>⚙️ Settings</h2>{tbl(['Key','Value','Description'],data['settings'],['key','value','description'])}</div>
<div class="sec"><h2>👤 Users</h2>{tbl(['Username','Role','Email','Created','Last Login'],data['users'],['username','role','email','created_at','last_login'])}</div>
<div class="ftr">UFW Sentinel Report — {data['generated_at']} — Confidential</div>
</div></body></html>"""

    response = make_response(html)
    response.headers["Content-Type"]        = "text/html"
    response.headers["Content-Disposition"] = \
        f"attachment; filename=ufw_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    return response

@app.route("/api/reports/list")
@require_login
def api_report_list():
    files = []
    for f in sorted(os.listdir(REPORT_DIR), reverse=True):
        p = os.path.join(REPORT_DIR, f)
        files.append({"filename": f,
                      "size_kb":  round(os.path.getsize(p)/1024, 1),
                      "created":  datetime.fromtimestamp(os.path.getctime(p)).isoformat()})
    return jsonify({"reports": files})

# ============================================================
#  L17 — GLOBAL ERROR HANDLERS
# ============================================================
@app.errorhandler(400)
def e400(e): return jsonify({"error": "Bad request"}), 400

@app.errorhandler(401)
def e401(e): return jsonify({"error": "Login required", "redirect": "/login"}), 401

@app.errorhandler(403)
def e403(e): return jsonify({"error": "Access denied"}), 403

@app.errorhandler(404)
def e404(e): return jsonify({"error": "Not found"}), 404

@app.errorhandler(429)
def e429(e): return jsonify({"error": "Too many requests"}), 429

@app.errorhandler(500)
def e500(e):
    audit_log.error(f"Internal error: {e}")
    return jsonify({"error": "Internal server error"}), 500


# ============================================================
#  ACCOUNT SETTINGS ROUTES
# ============================================================

@app.route("/api/change-password", methods=["POST"])
@require_login
def api_change_password():
    """L1/L2 — Verify current password, hash new password, update DB."""
    err = check_csrf()
    if err: return err

    data     = request.get_json(force=True)
    curr_pw  = str(data.get("current_password", ""))
    new_pw   = str(data.get("new_password", ""))
    user_id  = session.get("user_id")
    db       = get_db()

    # Validate
    if len(new_pw) < 8:
        return jsonify({"success": False, "message": "New password must be at least 8 characters"}), 400

    # Verify current password
    user = db.execute(
        "SELECT * FROM users WHERE id = ?", (user_id,)
    ).fetchone()

    if not user or not check_password_hash(user["password_hash"], curr_pw):
        audit("CHANGE_PASSWORD", "wrong current password", "DENIED")
        return jsonify({"success": False, "message": "Current password is incorrect"}), 401

    # Update with new hashed password
    db.execute(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (generate_password_hash(new_pw), user_id)
    )
    db.commit()
    audit("CHANGE_PASSWORD", f"user_id={user_id}", "OK")
    return jsonify({"success": True, "message": "Password updated successfully"})


@app.route("/api/change-username", methods=["POST"])
@require_login
def api_change_username():
    """Change own username — requires password confirmation."""
    err = check_csrf()
    if err: return err

    data         = request.get_json(force=True)
    curr_uname   = str(data.get("current_username", "")).strip()
    new_uname    = re.sub(r"[^\w]", "", str(data.get("new_username", "")).strip())[:30]
    password     = str(data.get("password", ""))
    user_id      = session.get("user_id")
    db           = get_db()

    if not new_uname or len(new_uname) < 3:
        return jsonify({"success": False, "message": "Username must be 3–30 alphanumeric characters"}), 400

    # Verify ownership and password
    user = db.execute(
        "SELECT * FROM users WHERE id = ? AND username = ?", (user_id, curr_uname)
    ).fetchone()

    if not user:
        return jsonify({"success": False, "message": "Current username does not match"}), 400

    if not check_password_hash(user["password_hash"], password):
        audit("CHANGE_USERNAME", "wrong password", "DENIED")
        return jsonify({"success": False, "message": "Password is incorrect"}), 401

    # Check new username not taken
    existing = db.execute(
        "SELECT id FROM users WHERE username = ?", (new_uname,)
    ).fetchone()
    if existing:
        return jsonify({"success": False, "message": "Username already taken"}), 409

    db.execute(
        "UPDATE users SET username = ? WHERE id = ?", (new_uname, user_id)
    )
    db.commit()
    session.clear()  # Force re-login with new username
    audit("CHANGE_USERNAME", f"new={new_uname}", "OK")
    return jsonify({"success": True, "message": "Username updated. Please log in again."})


@app.route("/api/change-role", methods=["POST"])
@require_admin
def api_change_role():
    """Admin only — change another user's role."""
    err = check_csrf()
    if err: return err

    data    = request.get_json(force=True)
    user_id = int(data.get("user_id", 0))
    role    = data.get("role", "")
    db      = get_db()

    if role not in ("admin", "viewer"):
        return jsonify({"success": False, "message": "Role must be admin or viewer"}), 400

    # Prevent admin from demoting themselves
    if user_id == session.get("user_id"):
        return jsonify({"success": False, "message": "Cannot change your own role"}), 400

    db.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
    db.commit()
    audit("CHANGE_ROLE", f"user_id={user_id} new_role={role}", "OK")
    return jsonify({"success": True, "message": f"Role updated to {role}"})


@app.route("/api/delete-user/<int:user_id>", methods=["DELETE"])
@require_admin
def api_delete_user(user_id):
    """Admin only — delete a user account."""
    err = check_csrf()
    if err: return err

    # Prevent self-deletion
    if user_id == session.get("user_id"):
        return jsonify({"success": False, "message": "Cannot delete your own account"}), 400

    db   = get_db()
    user = db.execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        return jsonify({"success": False, "message": "User not found"}), 404

    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.commit()
    audit("DELETE_USER", f"deleted user_id={user_id} username={user['username']}", "OK")
    return jsonify({"success": True, "message": f"User '{user['username']}' deleted"})

# ============================================================
#  ENHANCED UFW LOG READER
# ============================================================

@app.route("/api/logs/ufw/enhanced")
@require_login
def api_ufw_logs_enhanced():
    """
    Enhanced log reader with search, filter, date range,
    protocol filter, IPv4/IPv6 filter, and stats for charts.
    """
    log_file  = "/var/log/ufw.log"
    limit     = min(int(request.args.get("limit", 2000)), 5000)
    search    = request.args.get("search", "").lower().strip()
    action_f  = request.args.get("action", "").upper().strip()
    proto_f   = request.args.get("proto",  "").upper().strip()
    ipver_f   = request.args.get("ipver",  "").lower().strip()
    start_d   = request.args.get("start",  "").strip()
    end_d     = request.args.get("end",    "").strip()

    entries   = []
    stats     = {
        "BLOCK": 0, "ALLOW": 0, "LIMIT": 0,
        "top_blocked_ips": {}, "top_ports": {},
        "proto_counts": {}, "timeline": {}
    }

    try:
        with open(log_file, "r") as f:
            lines = f.readlines()[-limit:]
    except FileNotFoundError:
        return jsonify({"error": "Log file not found. Enable UFW logging: sudo ufw logging on"}), 404
    except PermissionError:
        return jsonify({"error": "Permission denied reading /var/log/ufw.log"}), 403

    for line in reversed(lines):
        line = line.strip()
        if not line:
            continue

        entry = {
            "raw": line, "action": "INFO",
            "src": "", "dst": "", "proto": "",
            "dpt": "", "spt": "", "time": "",
            "mac": "", "ttl": "", "len": "",
            "window": "", "flags": ""
        }

        # ── Timestamp ──────────────────────────────────────
        ts = re.match(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})", line)
        if ts:
            entry["time"] = ts.group(1) + " " + ts.group(2)
        else:
            ts2 = re.match(r"^(\w{3}\s+\d+\s+[\d:]+)", line)
            if ts2:
                entry["time"] = ts2.group(1)

        # ── Action ─────────────────────────────────────────
        if "[UFW BLOCK]" in line:   entry["action"] = "BLOCK"
        elif "[UFW ALLOW]" in line: entry["action"] = "ALLOW"
        elif "[UFW LIMIT]" in line: entry["action"] = "LIMIT"
        elif "[UFW AUDIT]" in line: entry["action"] = "AUDIT"

        # ── Fields ─────────────────────────────────────────
        for field, key in [
            ("SRC=","src"), ("DST=","dst"), ("PROTO=","proto"),
            ("DPT=","dpt"), ("SPT=","spt"), ("MAC=","mac"),
            ("TTL=","ttl"), ("LEN=","len"),
            ("WINDOW=","window")
        ]:
            m = re.search(field + r"([\w.:]+)", line)
            if m:
                entry[key] = m.group(1)

        # TCP flags
        if "SYN" in line: entry["flags"] = "SYN"
        if "ACK" in line: entry["flags"] += " ACK"
        if "PSH" in line: entry["flags"] += " PSH"
        if "RST" in line: entry["flags"] += " RST"
        entry["flags"] = entry["flags"].strip()

        # ── Apply filters ──────────────────────────────────
        if action_f and entry["action"] != action_f:
            continue
        if proto_f and entry["proto"].upper() != proto_f:
            continue
        if ipver_f == "ipv4" and ":" in entry["src"]:
            continue
        if ipver_f == "ipv6" and "." in entry["src"] and entry["src"]:
            continue
        if start_d and entry["time"] and entry["time"][:10] < start_d:
            continue
        if end_d and entry["time"] and entry["time"][:10] > end_d:
            continue
        if search:
            haystack = (entry["src"] + entry["dst"] +
                        entry["proto"] + entry["dpt"] + entry["spt"]).lower()
            if search not in haystack and search not in line.lower():
                continue

        entries.append(entry)

        # ── Stats for charts ───────────────────────────────
        act = entry["action"]
        if act in stats:
            stats[act] += 1

        if act == "BLOCK" and entry["src"]:
            ip = entry["src"]
            stats["top_blocked_ips"][ip] = stats["top_blocked_ips"].get(ip, 0) + 1

        if act == "BLOCK" and entry["dpt"]:
            p = entry["dpt"]
            stats["top_ports"][p] = stats["top_ports"].get(p, 0) + 1

        if entry["proto"]:
            p = entry["proto"]
            stats["proto_counts"][p] = stats["proto_counts"].get(p, 0) + 1

        # Timeline — per hour
        if entry["time"] and len(entry["time"]) >= 13 and act == "BLOCK":
            hr = entry["time"][11:13]
            stats["timeline"][hr] = stats["timeline"].get(hr, 0) + 1

    # Sort and limit top lists
    stats["top_blocked_ips"] = dict(
        sorted(stats["top_blocked_ips"].items(), key=lambda x: x[1], reverse=True)[:10]
    )
    stats["top_ports"] = dict(
        sorted(stats["top_ports"].items(), key=lambda x: x[1], reverse=True)[:10]
    )

    return jsonify({"logs": entries, "total": len(entries), "stats": stats})


# ── CSV Export ─────────────────────────────────────────────
@app.route("/api/logs/export/csv")
@require_login
def api_logs_export_csv():
    log_file = "/var/log/ufw.log"
    output   = io.StringIO()
    writer   = csv.writer(output)
    writer.writerow(["Time", "Action", "Source IP", "Dest IP",
                     "Protocol", "Dest Port", "Src Port", "TTL", "Length"])
    try:
        with open(log_file) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue

                entry = {"action":"INFO","src":"","dst":"","proto":"",
                         "dpt":"","spt":"","ttl":"","len":"","time":""}

                ts = re.match(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})", line)
                if ts:
                    entry["time"] = ts.group(1) + " " + ts.group(2)
                else:
                    ts2 = re.match(r"^(\w{3}\s+\d+\s+[\d:]+)", line)
                    if ts2:
                        entry["time"] = ts2.group(1)

                if "[UFW BLOCK]" in line:   entry["action"] = "BLOCK"
                elif "[UFW ALLOW]" in line: entry["action"] = "ALLOW"
                elif "[UFW LIMIT]" in line: entry["action"] = "LIMIT"

                for field, key in [("SRC=","src"),("DST=","dst"),
                                    ("PROTO=","proto"),("DPT=","dpt"),
                                    ("SPT=","spt"),("TTL=","ttl"),("LEN=","len")]:
                    m = re.search(field + r"([\w.:]+)", line)
                    if m:
                        entry[key] = m.group(1)

                writer.writerow([entry["time"], entry["action"], entry["src"],
                                 entry["dst"],  entry["proto"],  entry["dpt"],
                                 entry["spt"],  entry["ttl"],    entry["len"]])

    except (FileNotFoundError, PermissionError) as e:
        return jsonify({"error": str(e)}), 404

    ts_str   = datetime.now().strftime("%Y%m%d_%H%M%S")
    response = make_response(output.getvalue())
    response.headers["Content-Type"]        = "text/csv"
    response.headers["Content-Disposition"] = f"attachment; filename=ufw_logs_{ts_str}.csv"
    return response


# ── PDF Export ─────────────────────────────────────────────
@app.route("/api/logs/export/pdf")
@require_login
def api_logs_export_pdf():
    try:
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.platypus       import (SimpleDocTemplate, Table,
                                               TableStyle, Paragraph, Spacer)
        from reportlab.lib.styles     import getSampleStyleSheet
        from reportlab.lib            import colors
        from reportlab.lib.units      import cm
        import tempfile
    except ImportError:
        return jsonify({
            "error": "reportlab not installed. Run: pip install reportlab"
        }), 500

    log_file = "/var/log/ufw.log"
    rows     = []

    try:
        with open(log_file) as f:
            lines = f.readlines()[-500:]
    except (FileNotFoundError, PermissionError) as e:
        return jsonify({"error": str(e)}), 404

    for line in lines:
        line = line.strip()
        if not line:
            continue
        e = {"time":"","action":"INFO","src":"","dst":"","proto":"","dpt":""}
        ts = re.match(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})", line)
        if ts:
            e["time"] = ts.group(1) + " " + ts.group(2)
        if "[UFW BLOCK]" in line:   e["action"] = "BLOCK"
        elif "[UFW ALLOW]" in line: e["action"] = "ALLOW"
        elif "[UFW LIMIT]" in line: e["action"] = "LIMIT"
        for field, key in [("SRC=","src"),("DST=","dst"),
                             ("PROTO=","proto"),("DPT=","dpt")]:
            m = re.search(field + r"([\w.:]+)", line)
            if m: e[key] = m.group(1)
        rows.append(e)

    total   = len(rows)
    blocked = sum(1 for r in rows if r["action"] == "BLOCK")
    allowed = sum(1 for r in rows if r["action"] == "ALLOW")

    tmp  = tempfile.NamedTemporaryFile(suffix=".pdf", delete=False)
    doc  = SimpleDocTemplate(tmp.name, pagesize=landscape(A4),
                              leftMargin=1*cm, rightMargin=1*cm,
                              topMargin=1.5*cm, bottomMargin=1*cm)
    styles = getSampleStyleSheet()
    story  = []

    story.append(Paragraph("UFW Sentinel — Firewall Log Report", styles["Title"]))
    story.append(Spacer(1, 0.3*cm))
    story.append(Paragraph(
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  |  "
        f"Total: {total}  |  Blocked: {blocked}  |  Allowed: {allowed}",
        styles["Normal"]
    ))
    story.append(Spacer(1, 0.5*cm))

    # Table
    headers = ["Time", "Action", "Source IP", "Dest IP", "Proto", "Port"]
    data    = [headers]
    for r in rows[-200:]:  # last 200 entries
        data.append([r["time"], r["action"], r["src"], r["dst"], r["proto"], r["dpt"]])

    t = Table(data, colWidths=[4.2*cm,2*cm,4.5*cm,4.5*cm,2*cm,2*cm])
    t.setStyle(TableStyle([
        ("BACKGROUND",  (0,0),(-1,0), colors.HexColor("#0d2e6e")),
        ("TEXTCOLOR",   (0,0),(-1,0), colors.white),
        ("FONTSIZE",    (0,0),(-1,0), 9),
        ("FONTNAME",    (0,0),(-1,0), "Helvetica-Bold"),
        ("BACKGROUND",  (0,1),(-1,-1), colors.HexColor("#f8f9fa")),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white, colors.HexColor("#f1f5f9")]),
        ("FONTSIZE",    (0,1),(-1,-1), 7),
        ("GRID",        (0,0),(-1,-1), 0.3, colors.HexColor("#dee2e6")),
        ("ALIGN",       (0,0),(-1,-1), "LEFT"),
        ("VALIGN",      (0,0),(-1,-1), "MIDDLE"),
        ("TOPPADDING",  (0,0),(-1,-1), 3),
        ("BOTTOMPADDING",(0,0),(-1,-1), 3),
    ]))

    # Color BLOCK rows red
    for i, r in enumerate(rows[-200:], start=1):
        if r["action"] == "BLOCK":
            t.setStyle(TableStyle([("TEXTCOLOR",(1,i),(1,i), colors.red)]))
        elif r["action"] == "ALLOW":
            t.setStyle(TableStyle([("TEXTCOLOR",(1,i),(1,i), colors.green)]))

    story.append(t)
    doc.build(story)

    ts_str   = datetime.now().strftime("%Y%m%d_%H%M%S")
    response = make_response(open(tmp.name, "rb").read())
    response.headers["Content-Type"]        = "application/pdf"
    response.headers["Content-Disposition"] = f"attachment; filename=ufw_logs_{ts_str}.pdf"
    os.unlink(tmp.name)
    return response

# ============================================================
#  EMAIL ALERTS
# ============================================================

def send_email_alert(subject, body, to_email):
    """Send email alert using SMTP settings from DB."""
    try:
        db   = None
        smtp_host = get_setting("smtp_host",     "smtp.gmail.com")
        smtp_port = int(get_setting("smtp_port", "587"))
        smtp_user = get_setting("smtp_user",     "")
        smtp_pass = get_setting("smtp_pass",     "")
        from_addr = get_setting("alert_from",    smtp_user)

        if not smtp_user or not smtp_pass:
            audit_log.warning("Email alert skipped — SMTP not configured")
            return False

        msg              = MIMEMultipart("alternative")
        msg["Subject"]   = subject
        msg["From"]      = from_addr
        msg["To"]        = to_email
        msg.attach(MIMEText(body, "html"))

        with smtplib.SMTP(smtp_host, smtp_port) as server:
            server.ehlo()
            server.starttls()
            server.login(smtp_user, smtp_pass)
            server.sendmail(from_addr, to_email, msg.as_string())

        audit_log.info(f"Email alert sent to {to_email}: {subject}")
        return True
    except Exception as e:
        audit_log.error(f"Email alert failed: {e}")
        return False


@app.route("/api/alerts/email/test", methods=["POST"])
@require_admin
def api_test_email():
    """Send a test email alert."""
    err = check_csrf()
    if err: return err
    to   = request.get_json(force=True).get("to", "")
    if not to:
        return jsonify({"success": False, "message": "No email address provided"}), 400
    body = f"""
    <h2>🛡️ UFW Sentinel — Test Alert</h2>
    <p>This is a test email from your UFW Sentinel dashboard.</p>
    <p>If you received this, email alerts are configured correctly.</p>
    <p><b>Time:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    """
    ok = send_email_alert("UFW Sentinel — Test Alert", body, to)
    return jsonify({"success": ok, "message": "Test email sent" if ok else "Failed — check SMTP settings"})


@app.route("/api/alerts/email/check", methods=["POST"])
@require_login
def api_check_alert_threshold():
    """
    Check if BLOCK count exceeds threshold and send alert.
    Called periodically from frontend.
    """
    try:
        log_file  = "/var/log/ufw.log"
        threshold = int(get_setting("alert_threshold", "100"))
        to_email  = get_setting("alert_email", "")

        if not to_email:
            return jsonify({"success": False, "message": "No alert email configured"})

        # Count blocks in last hour
        block_count = 0
        top_ip      = {}
        one_hour_ago = (datetime.now().timestamp() - 3600)

        with open(log_file) as f:
            for line in f:
                if "[UFW BLOCK]" not in line:
                    continue
                block_count += 1
                src = re.search(r"SRC=([\d.]+)", line)
                if src:
                    ip = src.group(1)
                    top_ip[ip] = top_ip.get(ip, 0) + 1

        if block_count >= threshold:
            top_attacker = max(top_ip, key=top_ip.get) if top_ip else "Unknown"
            body = f"""
            <h2>🚫 UFW Sentinel — High Block Alert</h2>
            <p><b>{block_count}</b> blocks detected in the last hour.</p>
            <p>Threshold: {threshold}</p>
            <p><b>Top attacker:</b> {top_attacker} ({top_ip.get(top_attacker,0)} attempts)</p>
            <p><b>Time:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
            <hr>
            <p>Login to your UFW Sentinel dashboard to investigate.</p>
            """
            t = threading.Thread(
                target=send_email_alert,
                args=(f"🚫 UFW Alert — {block_count} blocks detected", body, to_email)
            )
            t.daemon = True
            t.start()
            return jsonify({"success": True, "blocks": block_count,
                            "alert_sent": True, "threshold": threshold})

        return jsonify({"success": True, "blocks": block_count,
                        "alert_sent": False, "threshold": threshold})

    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


@app.route("/api/alerts/settings", methods=["GET"])
@require_login
def api_get_alert_settings():
    keys = ["smtp_host","smtp_port","smtp_user","alert_email","alert_threshold","alert_from"]
    db   = get_db()
    rows = db.execute(
        "SELECT key,value FROM settings WHERE key IN ({})".format(
            ",".join("?"*len(keys))), keys
    ).fetchall()
    return jsonify({"settings": {r["key"]: r["value"] for r in rows}})

# ============================================================
#  LOG RETENTION
# ============================================================

@app.route("/api/logs/retention", methods=["GET"])
@require_login
def api_log_retention_status():
    """Show current log file info and retention settings."""
    log_file  = "/var/log/ufw.log"
    retention = get_setting("log_retention_days", "30")
    try:
        size_mb = round(os.path.getsize(log_file) / (1024*1024), 2)
        with open(log_file) as f:
            lines = f.readlines()
        total_lines = len(lines)
        oldest = ""
        for line in lines:
            ts = re.match(r"^(\d{4}-\d{2}-\d{2})", line.strip())
            if ts:
                oldest = ts.group(1)
                break
        newest = ""
        for line in reversed(lines):
            ts = re.match(r"^(\d{4}-\d{2}-\d{2})", line.strip())
            if ts:
                newest = ts.group(1)
                break
    except Exception:
        size_mb = 0; total_lines = 0; oldest = ""; newest = ""

    return jsonify({
        "log_file":       log_file,
        "size_mb":        size_mb,
        "total_lines":    total_lines,
        "oldest_entry":   oldest,
        "newest_entry":   newest,
        "retention_days": retention
    })


@app.route("/api/logs/retention/clean", methods=["POST"])
@require_admin
def api_log_retention_clean():
    """
    Delete log entries older than retention_days setting.
    Rewrites the UFW log file keeping only recent entries.
    """
    err = check_csrf()
    if err: return err

    log_file = "/var/log/ufw.log"
    days     = int(get_setting("log_retention_days", "30"))
    cutoff   = (datetime.now() - __import__('datetime').timedelta(days=days)).strftime("%Y-%m-%d")

    try:
        with open(log_file, "r") as f:
            lines = f.readlines()

        kept    = []
        removed = 0
        for line in lines:
            ts = re.match(r"^(\d{4}-\d{2}-\d{2})", line.strip())
            if ts and ts.group(1) < cutoff:
                removed += 1
            else:
                kept.append(line)

        if removed > 0:
            with open(log_file, "w") as f:
                f.writelines(kept)

        log_event("log_retention_clean", "success",
                  f"Removed {removed} log lines older than {cutoff}")
        return jsonify({
            "success": True,
            "removed": removed,
            "kept":    len(kept),
            "cutoff":  cutoff,
            "message": f"Removed {removed} entries older than {days} days"
        })

    except PermissionError:
        return jsonify({"success": False, "message": "Permission denied. Run with sudo."}), 403
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


# ============================================================
#  WEEKLY / MONTHLY REPORTS
# ============================================================
@app.route("/api/reports/weekly")
@require_login
def api_report_weekly():
    """Generate a weekly report — last 7 days of rule history."""
    db        = get_db()
    week_ago  = (dt.datetime.now() - dt.timedelta(days=7)).strftime("%Y-%m-%d")
    today     = dt.datetime.now().strftime("%Y-%m-%d")

    daily = db.execute("""
        SELECT DATE(created_at) AS day,
               COUNT(*) AS total,
               SUM(CASE WHEN status='success' THEN 1 ELSE 0 END) AS success,
               SUM(CASE WHEN action='add'     THEN 1 ELSE 0 END) AS added,
               SUM(CASE WHEN action='delete'  THEN 1 ELSE 0 END) AS deleted
        FROM rule_history
        WHERE DATE(created_at) >= ?
        GROUP BY DATE(created_at)
        ORDER BY day
    """, (week_ago,)).fetchall()

    events = db.execute("""
        SELECT event_type, COUNT(*) AS count
        FROM firewall_events
        WHERE DATE(created_at) >= ?
        GROUP BY event_type
    """, (week_ago,)).fetchall()

    top_users = db.execute("""
        SELECT u.username, COUNT(*) AS actions
        FROM rule_history rh
        LEFT JOIN users u ON u.id = rh.user_id
        WHERE DATE(rh.created_at) >= ?
        GROUP BY rh.user_id
        ORDER BY actions DESC LIMIT 5
    """, (week_ago,)).fetchall()

    # UFW log stats for the week
    ufw_stats = {"BLOCK":0,"ALLOW":0,"LIMIT":0,"top_ips":{}}
    try:
        with open("/var/log/ufw.log") as f:
            for line in f:
                ts = re.match(r"^(\d{4}-\d{2}-\d{2})", line)
                if not ts or ts.group(1) < week_ago:
                    continue
                if "[UFW BLOCK]" in line:
                    ufw_stats["BLOCK"] += 1
                    src = re.search(r"SRC=([\d.]+)", line)
                    if src:
                        ip = src.group(1)
                        ufw_stats["top_ips"][ip] = ufw_stats["top_ips"].get(ip,0)+1
                elif "[UFW ALLOW]" in line:
                    ufw_stats["ALLOW"] += 1
                elif "[UFW LIMIT]" in line:
                    ufw_stats["LIMIT"] += 1
    except Exception:
        pass

    ufw_stats["top_ips"] = dict(
        sorted(ufw_stats["top_ips"].items(), key=lambda x:x[1], reverse=True)[:5]
    )

    return jsonify({
        "period":    f"{week_ago} to {today}",
        "type":      "weekly",
        "daily":     [dict(r) for r in daily],
        "events":    [dict(r) for r in events],
        "top_users": [dict(r) for r in top_users],
        "ufw_stats": ufw_stats,
    })


@app.route("/api/reports/monthly")
@require_login
def api_report_monthly():
    """Generate a monthly report — last 30 days."""
    db         = get_db()
    month_ago  = (dt.datetime.now() - dt.timedelta(days=30)).strftime("%Y-%m-%d")
    today      = dt.datetime.now().strftime("%Y-%m-%d")

    weekly = db.execute("""
        SELECT strftime('%Y-W%W', created_at) AS week,
               COUNT(*) AS total,
               SUM(CASE WHEN status='success' THEN 1 ELSE 0 END) AS success
        FROM rule_history
        WHERE DATE(created_at) >= ?
        GROUP BY week
        ORDER BY week
    """, (month_ago,)).fetchall()

    top_rules = db.execute("""
        SELECT ufw_action, port, protocol, COUNT(*) AS count
        FROM rule_history
        WHERE DATE(created_at) >= ? AND action='add'
        GROUP BY ufw_action, port, protocol
        ORDER BY count DESC LIMIT 10
    """, (month_ago,)).fetchall()

    ufw_stats = {"BLOCK":0,"ALLOW":0,"LIMIT":0,"by_day":{},"top_ips":{}}
    try:
        with open("/var/log/ufw.log") as f:
            for line in f:
                ts = re.match(r"^(\d{4}-\d{2}-\d{2})", line)
                if not ts or ts.group(1) < month_ago:
                    continue
                day = ts.group(1)
                if "[UFW BLOCK]" in line:
                    ufw_stats["BLOCK"] += 1
                    ufw_stats["by_day"][day] = ufw_stats["by_day"].get(day,0)+1
                    src = re.search(r"SRC=([\d.]+)", line)
                    if src:
                        ip = src.group(1)
                        ufw_stats["top_ips"][ip] = ufw_stats["top_ips"].get(ip,0)+1
                elif "[UFW ALLOW]" in line:
                    ufw_stats["ALLOW"] += 1
                elif "[UFW LIMIT]" in line:
                    ufw_stats["LIMIT"] += 1
    except Exception:
        pass

    ufw_stats["top_ips"] = dict(
        sorted(ufw_stats["top_ips"].items(), key=lambda x:x[1], reverse=True)[:10]
    )

    return jsonify({
        "period":     f"{month_ago} to {today}",
        "type":       "monthly",
        "weekly":     [dict(r) for r in weekly],
        "top_rules":  [dict(r) for r in top_rules],
        "ufw_stats":  ufw_stats,
    })


@app.route("/api/reports/html/<period>")
@require_login
def api_report_html_period(period):
    """Generate styled HTML report for weekly or monthly period."""
    if period not in ("weekly","monthly"):
        return jsonify({"error":"Invalid period"}), 400

    if period == "weekly":
        ok, data = True, {}
        with app.test_request_context():
            pass
        import urllib.request as ur
        # call our own endpoint
        pass

    # Build using same logic
    from flask import url_for
    data_fn  = api_report_weekly if period=="weekly" else api_report_monthly
    raw      = data_fn().get_json()

    rows_html = ""
    if period == "weekly":
        for r in raw.get("daily",[]):
            rows_html += f"<tr><td>{r['day']}</td><td>{r['total']}</td><td>{r['success']}</td><td>{r['added']}</td><td>{r['deleted']}</td></tr>"
        table_html = f"""<table>
            <thead><tr><th>Day</th><th>Total</th><th>Success</th><th>Added</th><th>Deleted</th></tr></thead>
            <tbody>{rows_html}</tbody></table>"""
    else:
        for r in raw.get("weekly",[]):
            rows_html += f"<tr><td>{r['week']}</td><td>{r['total']}</td><td>{r['success']}</td></tr>"
        table_html = f"""<table>
            <thead><tr><th>Week</th><th>Total</th><th>Success</th></tr></thead>
            <tbody>{rows_html}</tbody></table>"""

    ufw   = raw.get("ufw_stats",{})
    label = "Weekly" if period=="weekly" else "Monthly"

    html = f"""<!DOCTYPE html><html><head><meta charset="UTF-8">
<title>UFW Sentinel — {label} Report</title>
<style>
  body{{font-family:system-ui;background:#f6f8fa;color:#24292f;padding:24px}}
  .page{{max-width:1000px;margin:0 auto;background:#fff;border:1px solid #d0d7de;border-radius:8px;overflow:hidden}}
  .hdr{{background:#0d1117;color:#e6edf3;padding:24px 32px}}
  .hdr h1{{font-size:22px;margin:0}}
  .hdr p{{color:#8b949e;margin:6px 0 0;font-size:14px}}
  .sec{{padding:20px 32px;border-bottom:1px solid #d0d7de}}
  h2{{font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:#57606a;margin-bottom:12px}}
  .cards{{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-bottom:4px}}
  .card{{background:#f6f8fa;border:1px solid #d0d7de;border-radius:6px;padding:14px;text-align:center}}
  .cv{{font-size:28px;font-weight:700;font-family:monospace}}
  .green{{color:#1a7f37}}.red{{color:#cf222e}}.blue{{color:#0969da}}
  table{{width:100%;border-collapse:collapse;font-size:13px}}
  th{{background:#f6f8fa;border:1px solid #d0d7de;padding:8px 12px;text-align:left;font-size:11px;text-transform:uppercase;color:#57606a}}
  td{{border:1px solid #d0d7de;padding:8px 12px}}
  tr:nth-child(even) td{{background:#f6f8fa}}
  .ftr{{background:#f6f8fa;padding:12px 32px;font-size:11px;color:#8b949e;text-align:center}}
</style></head><body><div class="page">
<div class="hdr"><h1>🛡️ UFW Sentinel — {label} Report</h1>
<p>Period: {raw.get('period','')} | Generated: {dt.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p></div>

<div class="sec"><h2>UFW Traffic Summary</h2>
<div class="cards">
  <div class="card"><div class="cv red">{ufw.get('BLOCK',0)}</div><div>Blocked</div></div>
  <div class="card"><div class="cv green">{ufw.get('ALLOW',0)}</div><div>Allowed</div></div>
  <div class="card"><div class="cv blue">{ufw.get('LIMIT',0)}</div><div>Limited</div></div>
</div></div>

<div class="sec"><h2>{label} Rule Activity</h2>{table_html}</div>

<div class="sec"><h2>Top Blocked IPs</h2>
<table><thead><tr><th>IP Address</th><th>Block Count</th></tr></thead><tbody>
{"".join(f"<tr><td>{ip}</td><td>{cnt}</td></tr>" for ip,cnt in ufw.get('top_ips',{}).items())}
</tbody></table></div>

<div class="ftr">UFW Sentinel {label} Report — {dt.datetime.now().strftime('%Y-%m-%d')}</div>
</div></body></html>"""

    ts  = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    res = make_response(html)
    res.headers["Content-Type"]        = "text/html"
    res.headers["Content-Disposition"] = f"attachment; filename=ufw_{period}_report_{ts}.html"
    return res

# ============================================================
#  GEOIP LOOKUP
# ============================================================

@app.route("/api/geoip/<ip>")
@require_login
def api_geoip(ip):
    """Lookup IP geolocation using free ipinfo.io API."""
    if not re.match(r"^[\d.:a-fA-F]+$", ip):
        return jsonify({"error": "Invalid IP"}), 400
    try:
        import urllib.request
        url      = f"https://ipinfo.io/{ip}/json"
        req      = urllib.request.Request(url, headers={"User-Agent": "UFW-Sentinel/1.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode())
        return jsonify({
            "ip":       data.get("ip", ip),
            "city":     data.get("city", "Unknown"),
            "region":   data.get("region", ""),
            "country":  data.get("country", "Unknown"),
            "org":      data.get("org", "Unknown"),
            "timezone": data.get("timezone", ""),
            "loc":      data.get("loc", ""),
            "hostname": data.get("hostname", ""),
        })
    except Exception as e:
        return jsonify({"error": f"GeoIP lookup failed: {str(e)}"}), 500

@app.route("/api/ai/attack-summary", methods=["GET"])
@require_login
def api_ai_attack_summary():
    """Generate AI attack summary from UFW logs."""
    import urllib.request
    import json

    # Collect log stats
    log_file = "/var/log/ufw.log"
    stats = {"total_blocks":0, "top_ips":{}, "top_ports":{},
             "hourly":{}, "protocols":{}}

    try:
        with open(log_file) as f:
            for line in f:
                if "[UFW BLOCK]" not in line:
                    continue
                stats["total_blocks"] += 1
                src = re.search(r"SRC=([\d.]+)", line)
                dpt = re.search(r"DPT=(\d+)", line)
                hr  = re.match(r"^\d{4}-\d{2}-\d{2}T(\d{2})", line)
                proto = re.search(r"PROTO=(\w+)", line)
                if src:
                    ip = src.group(1)
                    stats["top_ips"][ip] = stats["top_ips"].get(ip,0)+1
                if dpt:
                    p = dpt.group(1)
                    stats["top_ports"][p] = stats["top_ports"].get(p,0)+1
                if hr:
                    h = hr.group(1)
                    stats["hourly"][h] = stats["hourly"].get(h,0)+1
                if proto:
                    p = proto.group(1)
                    stats["protocols"][p] = stats["protocols"].get(p,0)+1
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    # Sort
    top_ip   = sorted(stats["top_ips"].items(),   key=lambda x:x[1], reverse=True)[:3]
    top_port = sorted(stats["top_ports"].items(),  key=lambda x:x[1], reverse=True)[:3]
    peak_hr  = max(stats["hourly"].items(),        key=lambda x:x[1]) if stats["hourly"] else ("N/A",0)

    # Known port names
    PORT_NAMES = {"22":"SSH","80":"HTTP","443":"HTTPS","3306":"MySQL",
                  "5432":"PostgreSQL","23":"Telnet","3389":"RDP"}

    # Build summary without external AI API
    threat_level = "LOW"
    if stats["total_blocks"] > 1000: threat_level = "MEDIUM"
    if stats["total_blocks"] > 5000: threat_level = "HIGH"
    if stats["total_blocks"] > 10000: threat_level = "CRITICAL"

    top_ip_lines = []
    for ip, count in top_ip:
        top_ip_lines.append(f"{ip} — {count} attempts")

    top_port_lines = []
    for port, count in top_port:
        name = PORT_NAMES.get(port, f"Port {port}")
        top_ip_lines.append(f"{name} ({port}) — {count} hits")

    # Check for port scan (many different ports from same IP)
    port_scan_detected = False
    ip_port_map = {}
    try:
        with open(log_file) as f:
            for line in f:
                src = re.search(r"SRC=([\d.]+)", line)
                dpt = re.search(r"DPT=(\d+)", line)
                if src and dpt:
                    ip = src.group(1)
                    if ip not in ip_port_map:
                        ip_port_map[ip] = set()
                    ip_port_map[ip].add(dpt.group(1))
        for ip, ports in ip_port_map.items():
            if len(ports) > 50:
                port_scan_detected = True
                break
    except:
        pass

    summary = {
        "threat_level": threat_level,
        "total_blocks": stats["total_blocks"],
        "peak_hour": f"{peak_hr[0]}:00 — {peak_hr[1]} blocks",
        "top_attacking_ips": [{"ip":ip,"count":c} for ip,c in top_ip],
        "top_targeted_ports": [{"port":p,"name":PORT_NAMES.get(p,p),"count":c} for p,c in top_port],
        "port_scan_detected": port_scan_detected,
        "protocol_breakdown": stats["protocols"],
        "recommendations": []
    }

    # Auto recommendations
    if stats["total_blocks"] > 5000:
        summary["recommendations"].append("HIGH block count detected — review top attacking IPs")
    if port_scan_detected:
        summary["recommendations"].append("Port scan detected — consider blocking subnet of scanning IP")
    if "22" in dict(top_port):
        summary["recommendations"].append("SSH attacks detected — ensure 'limit' rule is on port 22")
    if "3306" in dict(top_port):
        summary["recommendations"].append("MySQL port targeted — ensure 3306 is denied from internet")
    if not summary["recommendations"]:
        summary["recommendations"].append("No critical threats detected — system appears secure")

    return jsonify(summary)

@app.route("/api/logs/live")
@require_login
def api_live_logs():
    """Return last 20 log lines for live monitor."""
    try:
        with open("/var/log/ufw.log") as f:
            lines = f.readlines()[-20:]
        entries = []
        for line in reversed(lines):
            line = line.strip()
            if not line: continue
            entry = {"time":"","action":"INFO","src":"","dst":"","proto":"","dpt":""}
            ts = re.match(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})", line)
            if ts: entry["time"] = ts.group(2)
            if "[UFW BLOCK]" in line:   entry["action"] = "BLOCK"
            elif "[UFW ALLOW]" in line: entry["action"] = "ALLOW"
            elif "[UFW LIMIT]" in line: entry["action"] = "LIMIT"
            for field,key in [("SRC=","src"),("DST=","dst"),
                               ("PROTO=","proto"),("DPT=","dpt")]:
                m = re.search(field+r"([\w.:]+)", line)
                if m: entry[key] = m.group(1)
            entries.append(entry)
        return jsonify({"entries": entries})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/threat/<ip>")
@require_login
def api_threat_intel(ip):
    """Check IP reputation using AbuseIPDB free API."""
    if not re.match(r"^[\d.:a-fA-F]+$", ip):
        return jsonify({"error": "Invalid IP"}), 400

    api_key = get_setting("abuseipdb_key", "")
    if not api_key:
        return jsonify({
            "error": "AbuseIPDB API key not configured",
            "tip": "Get a free key at https://www.abuseipdb.com and add it in Settings"
        }), 503

    try:
        import urllib.request
        url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
        req = urllib.request.Request(url, headers={
            "Key": api_key,
            "Accept": "application/json"
        })
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode())

        d = data.get("data", {})
        return jsonify({
            "ip":              d.get("ipAddress", ip),
            "is_public":       d.get("isPublic", True),
            "abuse_score":     d.get("abuseConfidenceScore", 0),
            "country":         d.get("countryCode", "Unknown"),
            "isp":             d.get("isp", "Unknown"),
            "domain":          d.get("domain", "Unknown"),
            "total_reports":   d.get("totalReports", 0),
            "last_reported":   d.get("lastReportedAt", "Never"),
            "is_tor":          d.get("isTor", False),
            "usage_type":      d.get("usageType", "Unknown"),
            "risk_level": (
                "CRITICAL" if d.get("abuseConfidenceScore",0) >= 75 else
                "HIGH"     if d.get("abuseConfidenceScore",0) >= 50 else
                "MEDIUM"   if d.get("abuseConfidenceScore",0) >= 25 else
                "LOW"
            )
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ============================================================
#  WHOIS LOOKUP
# ============================================================
@app.route("/api/whois/<ip>")
@require_login
def api_whois(ip):
    """WHOIS lookup for any IP address."""
    if not re.match(r"^[\d.:a-fA-F]+$", ip):
        return jsonify({"error": "Invalid IP"}), 400
    try:
        import socket
        import urllib.request

        # Use whois.arin.net REST API (free, no key needed)
        url = f"https://whois.arin.net/rest/ip/{ip}.json"
        req = urllib.request.Request(url, headers={
            "Accept": "application/json",
            "User-Agent": "UFW-Sentinel/1.0"
        })
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode())

        net  = data.get("net", {})
        org  = net.get("orgRef", {})
        rdns = ""

        # Reverse DNS lookup
        try:
            rdns = socket.gethostbyaddr(ip)[0]
        except Exception:
            rdns = "No reverse DNS"

        return jsonify({
            "ip":           ip,
            "rdns":         rdns,
            "net_name":     net.get("name", {}).get("$", "Unknown"),
            "net_handle":   net.get("handle", {}).get("$", "Unknown"),
            "net_range":    net.get("startAddress",{}).get("$","?") + " — " +
                            net.get("endAddress",{}).get("$","?"),
            "org_name":     org.get("@name", "Unknown"),
            "org_handle":   org.get("@handle", "Unknown"),
            "registered":   net.get("registrationDate",{}).get("$","Unknown"),
            "updated":      net.get("updateDate",{}).get("$","Unknown"),
            "ref":          net.get("ref",{}).get("$",""),
        })
    except Exception as e:
        return jsonify({"error": f"WHOIS lookup failed: {str(e)}"}), 500

# ============================================================
#  MULTI-SERVER SUPPORT
# ============================================================
import paramiko  # pip install paramiko

def run_ufw_remote(server_id, args):
    """Run UFW command on a remote server via SSH."""
    db     = get_db()
    server = db.execute(
        "SELECT * FROM servers WHERE id=? AND is_active=1",
        (server_id,)
    ).fetchone()

    if not server:
        return False, "Server not found"

    # Local server — use normal subprocess
    if server["host"] in ("127.0.0.1", "localhost"):
        return run_ufw(args)

    # Remote server — use SSH
    try:
        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        if server["ssh_key_path"]:
            ssh.connect(server["host"], port=server["port"],
                       username=server["username"],
                       key_filename=server["ssh_key_path"],
                       timeout=10)
        else:
            return False, "SSH key required for remote servers"

        cmd = "sudo -n /usr/sbin/ufw " + " ".join(str(a) for a in args)
        _, stdout, stderr = ssh.exec_command(cmd, timeout=15)
        out = stdout.read().decode() + stderr.read().decode()
        rc  = stdout.channel.recv_exit_status()
        ssh.close()

        # Update last_seen
        db.execute("UPDATE servers SET last_seen=? WHERE id=?",
                   (datetime.now(), server_id))
        db.commit()

        return rc == 0, out.strip()
    except Exception as e:
        return False, f"SSH error: {str(e)}"


@app.route("/api/servers", methods=["GET"])
@require_login
def api_get_servers():
    rows = get_db().execute(
        "SELECT id,name,host,port,username,description,is_active,last_seen FROM servers"
    ).fetchall()
    return jsonify({"servers": [dict(r) for r in rows]})


@app.route("/api/servers", methods=["POST"])
@require_admin
def api_add_server():
    err = check_csrf()
    if err: return err
    data = request.get_json(force=True)
    db   = get_db()
    try:
        db.execute(
            """INSERT INTO servers (name,host,port,username,ssh_key_path,description)
               VALUES (?,?,?,?,?,?)""",
            (data.get("name",""), data.get("host",""),
             int(data.get("port",22)), data.get("username",""),
             data.get("ssh_key_path",""), data.get("description",""))
        )
        db.commit()
        return jsonify({"success": True, "message": "Server added"})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


@app.route("/api/servers/<int:server_id>/status", methods=["GET"])
@require_login
def api_server_status(server_id):
    ok, out = run_ufw_remote(server_id, ["status", "verbose"])
    if not ok:
        return jsonify({"error": out}), 500
    return jsonify(parse_status(out))


@app.route("/api/servers/<int:server_id>/rules", methods=["POST"])
@require_admin
def api_server_add_rule(server_id):
    err = check_csrf()
    if err: return err
    data   = request.get_json(force=True)
    try:
        action = validate_action(data.get("action","allow"))
        port   = validate_port(data.get("port",""))
        proto  = data.get("protocol","tcp")
        src    = validate_ip(data.get("from","any") or "any")
    except ValueError as e:
        return jsonify({"success": False, "message": str(e)}), 400

    args = [action]
    if src != "any":
        args += ["from", src, "to", "any", "port", port]
        if proto != "any": args += ["proto", proto]
    else:
        args.append(port if proto=="any" else f"{port}/{proto}")

    ok, out = run_ufw_remote(server_id, args)
    return jsonify({"success": ok, "message": out})


@app.route("/api/servers/<int:server_id>", methods=["DELETE"])
@require_admin
def api_delete_server(server_id):
    err = check_csrf()
    if err: return err
    db = get_db()
    db.execute("UPDATE servers SET is_active=0 WHERE id=?", (server_id,))
    db.commit()
    return jsonify({"success": True, "message": "Server removed"})

# ============================================================
#  SCHEDULED AUTO BACKUP
# ============================================================
import threading
import time as time_module

backup_scheduler_thread = None
backup_scheduler_running = False

def backup_scheduler_loop():
    """Background thread that checks if backup is due."""
    global backup_scheduler_running
    while backup_scheduler_running:
        try:
            with app.app_context():
                db       = get_db()
                enabled  = get_setting("auto_backup_enabled",  "0")
                interval = get_setting("auto_backup_interval", "daily")
                last_bk  = get_setting("auto_backup_last",     "")

                if enabled != "1":
                    time_module.sleep(3600)
                    continue

                now   = datetime.now()
                do_backup = False

                if not last_bk:
                    do_backup = True
                else:
                    last_dt = datetime.fromisoformat(last_bk)
                    diff    = (now - last_dt).total_seconds()
                    if interval == "daily"   and diff >= 86400:  do_backup = True
                    if interval == "weekly"  and diff >= 604800: do_backup = True
                    if interval == "monthly" and diff >= 2592000: do_backup = True

                if do_backup:
                    # Create backup
                    ts       = now.strftime("%Y%m%d_%H%M%S")
                    filename = f"auto_backup_{ts}.json"
                    filepath = os.path.join(BACKUP_DIR, filename)

                    ok, ufw_out = run_ufw(["status", "numbered"])
                    backup_data = {
                        "version":     "1.0",
                        "type":        "auto",
                        "created_at":  now.isoformat(),
                        "interval":    interval,
                        "ufw_rules":   ufw_out,
                        "settings":    [dict(r) for r in db.execute(
                                            "SELECT * FROM settings").fetchall()],
                        "saved_rules": [dict(r) for r in db.execute(
                                            "SELECT * FROM saved_rules").fetchall()],
                        "history":     [dict(r) for r in db.execute(
                                            "SELECT * FROM rule_history ORDER BY created_at DESC LIMIT 500"
                                        ).fetchall()],
                    }

                    with open(filepath, "w") as f:
                        json.dump(backup_data, f, indent=2, default=str)

                    # Update last backup time
                    db.execute(
                        "UPDATE settings SET value=?,updated_at=? WHERE key='auto_backup_last'",
                        (now.isoformat(), now)
                    )
                    db.commit()
                    audit_log.info(f"Auto backup created: {filename}")

                    # Enforce retention — keep max 10 auto backups
                    auto_files = sorted([
                        f for f in os.listdir(BACKUP_DIR)
                        if f.startswith("auto_backup_")
                    ])
                    while len(auto_files) > 10:
                        os.remove(os.path.join(BACKUP_DIR, auto_files.pop(0)))

        except Exception as e:
            audit_log.error(f"Auto backup error: {e}")

        time_module.sleep(3600)  # Check every hour


def start_backup_scheduler():
    global backup_scheduler_thread, backup_scheduler_running
    if backup_scheduler_thread and backup_scheduler_thread.is_alive():
        return
    backup_scheduler_running = True
    backup_scheduler_thread = threading.Thread(
        target=backup_scheduler_loop, daemon=True
    )
    backup_scheduler_thread.start()
    audit_log.info("Backup scheduler started")


@app.route("/api/backup/schedule", methods=["GET"])
@require_login
def api_backup_schedule_get():
    return jsonify({
        "enabled":  get_setting("auto_backup_enabled",  "0"),
        "interval": get_setting("auto_backup_interval", "daily"),
        "last":     get_setting("auto_backup_last",     "Never"),
    })


@app.route("/api/backup/schedule", methods=["POST"])
@require_admin
def api_backup_schedule_set():
    err = check_csrf()
    if err: return err
    data     = request.get_json(force=True)
    enabled  = "1" if data.get("enabled") else "0"
    interval = data.get("interval", "daily")

    if interval not in ("daily", "weekly", "monthly"):
        return jsonify({"success": False, "message": "Invalid interval"}), 400

    db = get_db()
    for key, val in [("auto_backup_enabled", enabled),
                     ("auto_backup_interval", interval)]:
        db.execute("UPDATE settings SET value=?,updated_at=? WHERE key=?",
                   (val, datetime.now(), key))
    db.commit()

    if enabled == "1":
        start_backup_scheduler()

    return jsonify({
        "success": True,
        "message": f"Auto backup {'enabled' if enabled=='1' else 'disabled'} — {interval}"
    })

# ============================================================
#  GEOIP WORLD MAP DATA
# ============================================================
@app.route("/api/geoip/map-data")
@require_login
def api_geoip_map_data():
    """
    Returns aggregated attack data by country for world map.
    Uses ipinfo.io batch — groups top blocked IPs by country.
    """
    log_file = "/var/log/ufw.log"
    ip_counts = {}

    try:
        with open(log_file) as f:
            for line in f:
                if "[UFW BLOCK]" not in line:
                    continue
                src = re.search(r"SRC=([\d.]+)", line)
                if src:
                    ip = src.group(1)
                    # Skip private IPs
                    if ip.startswith(("10.","192.168.","172.16.","127.")):
                        continue
                    ip_counts[ip] = ip_counts.get(ip, 0) + 1
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    # Get top 20 IPs and look up their country
    top_ips = sorted(ip_counts.items(), key=lambda x:x[1], reverse=True)[:20]
    country_data = {}

    import urllib.request
    for ip, count in top_ips:
        try:
            url = f"https://ipinfo.io/{ip}/json"
            req = urllib.request.Request(
                url, headers={"User-Agent":"UFW-Sentinel/1.0"}
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                data     = json.loads(resp.read().decode())
                country  = data.get("country", "Unknown")
                loc      = data.get("loc", "0,0").split(",")
                lat, lng = float(loc[0]), float(loc[1])

                if country not in country_data:
                    country_data[country] = {
                        "country": country,
                        "lat": lat, "lng": lng,
                        "count": 0, "ips": []
                    }
                country_data[country]["count"] += count
                country_data[country]["ips"].append(ip)
        except Exception:
            continue

    return jsonify({
        "countries": list(country_data.values()),
        "total_blocked_ips": len(ip_counts),
        "total_blocks": sum(ip_counts.values())
    })
# ============================================================
#  TWO-FACTOR AUTHENTICATION (TOTP)
# ============================================================
import pyotp
import qrcode
import io
import base64

@app.route("/api/2fa/setup", methods=["GET"])
@require_login
def api_2fa_setup():
    """Generate TOTP secret and QR code for setup."""
    user_id  = session.get("user_id")
    username = session.get("username")
    db       = get_db()

    # Generate new secret
    secret   = pyotp.random_base32()
    totp_uri = pyotp.totp.TOTP(secret).provisioning_uri(
        name=username,
        issuer_name="UFW Sentinel"
    )

    # Generate QR code as base64 image
    qr  = qrcode.QRCode(version=1, box_size=6, border=2)
    qr.add_data(totp_uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    qr_b64 = base64.b64encode(buf.getvalue()).decode()

    # Store secret temporarily (not enabled yet until verified)
    db.execute("UPDATE users SET totp_secret=? WHERE id=?", (secret, user_id))
    db.commit()

    return jsonify({
        "secret":   secret,
        "qr_code":  f"data:image/png;base64,{qr_b64}",
        "totp_uri": totp_uri,
        "message":  "Scan QR code with Google Authenticator, then verify below"
    })


@app.route("/api/2fa/verify", methods=["POST"])
@require_login
def api_2fa_verify():
    """Verify OTP and enable 2FA."""
    err = check_csrf()
    if err: return err

    data    = request.get_json(force=True)
    otp     = str(data.get("otp", "")).strip()
    user_id = session.get("user_id")
    db      = get_db()

    user = db.execute(
        "SELECT totp_secret FROM users WHERE id=?", (user_id,)
    ).fetchone()

    if not user or not user["totp_secret"]:
        return jsonify({"success": False, "message": "Run setup first"}), 400

    totp = pyotp.TOTP(user["totp_secret"])
    if totp.verify(otp, valid_window=1):
        db.execute(
            "UPDATE users SET totp_enabled=1 WHERE id=?", (user_id,)
        )
        db.commit()
        audit("2FA_ENABLED", f"user_id={user_id}", "OK")
        return jsonify({"success": True, "message": "2FA enabled successfully"})
    else:
        return jsonify({"success": False, "message": "Invalid OTP — try again"}), 401


@app.route("/api/2fa/disable", methods=["POST"])
@require_login
def api_2fa_disable():
    """Disable 2FA for current user."""
    err = check_csrf()
    if err: return err

    user_id = session.get("user_id")
    db      = get_db()
    db.execute(
        "UPDATE users SET totp_enabled=0, totp_secret=NULL WHERE id=?",
        (user_id,)
    )
    db.commit()
    audit("2FA_DISABLED", f"user_id={user_id}", "OK")
    return jsonify({"success": True, "message": "2FA disabled"})


@app.route("/api/2fa/validate", methods=["POST"])
def api_2fa_validate():
    """Validate OTP during login when 2FA is enabled."""
    data    = request.get_json(force=True)
    otp     = str(data.get("otp", "")).strip()
    user_id = session.get("pending_2fa_user")

    if not user_id:
        return jsonify({"success": False, "message": "No pending 2FA session"}), 401

    db   = get_db()
    user = db.execute(
        "SELECT * FROM users WHERE id=? AND is_active=1", (user_id,)
    ).fetchone()

    if not user:
        return jsonify({"success": False, "message": "User not found"}), 401

    totp = pyotp.TOTP(user["totp_secret"])
    if totp.verify(otp, valid_window=1):
        # Complete login
        session.pop("pending_2fa_user", None)
        session["user_id"]     = user["id"]
        session["username"]    = user["username"]
        session["role"]        = user["role"]
        session["last_active"] = datetime.now().timestamp()
        generate_csrf()
        audit("LOGIN_2FA_OK", f"user={user['username']}", "OK")
        return jsonify({
            "success":    True,
            "username":   user["username"],
            "role":       user["role"],
            "csrf_token": session["csrf_token"]
        })
    else:
        audit("LOGIN_2FA_FAIL", f"user_id={user_id}", "DENIED")
        return jsonify({"success": False, "message": "Invalid OTP"}), 401

# ============================================================
#  AI THREAT DETECTION
# ============================================================
@app.route("/api/threat/detect")
@require_login
def api_threat_detect():
    """
    Analyze UFW logs and detect attack patterns.
    Returns per-IP threat classification with evidence.
    """
    log_file  = "/var/log/ufw.log"
    window    = int(request.args.get("minutes", 60))
    threshold = int(request.args.get("threshold", 20))

    ip_data   = {}  # ip -> {ports, times, count, protocols}

    try:
        with open(log_file) as f:
            lines = f.readlines()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    cutoff_ts = None
    for line in lines:
        line = line.strip()
        if "[UFW BLOCK]" not in line:
            continue

        ts = re.match(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})", line)
        src   = re.search(r"SRC=([\d.]+)", line)
        dpt   = re.search(r"DPT=(\d+)", line)
        proto = re.search(r"PROTO=(\w+)", line)

        if not src:
            continue

        ip = src.group(1)
        if ip not in ip_data:
            ip_data[ip] = {
                "count": 0, "ports": set(), "times": [],
                "protocols": set(), "sample_line": line
            }

        ip_data[ip]["count"] += 1
        if dpt:   ip_data[ip]["ports"].add(dpt.group(1))
        if proto: ip_data[ip]["protocols"].add(proto.group(1))
        if ts:    ip_data[ip]["times"].append(ts.group(1)+"T"+ts.group(2))

    PORT_NAMES = {
        "22":"SSH","80":"HTTP","443":"HTTPS","3306":"MySQL",
        "5432":"PostgreSQL","23":"Telnet","21":"FTP",
        "3389":"RDP","5900":"VNC","6379":"Redis"
    }

    threats = []
    for ip, d in ip_data.items():
        if d["count"] < 5:
            continue

        ports         = list(d["ports"])
        port_names    = [PORT_NAMES.get(p, p) for p in ports[:5]]
        count         = d["count"]
        unique_ports  = len(d["ports"])
        protocols     = list(d["protocols"])

        # Classify attack type
        attack_type = "UNKNOWN"
        evidence    = []
        threat_lvl  = "LOW"

        # SSH Brute Force
        if "22" in d["ports"] and count >= 10:
            attack_type = "SSH_BRUTE_FORCE"
            evidence.append(f"{count} SSH connection attempts")
            threat_lvl = "HIGH" if count >= 50 else "MEDIUM"

        # Port Scan
        elif unique_ports >= 15:
            attack_type = "PORT_SCAN"
            evidence.append(f"Scanned {unique_ports} different ports")
            threat_lvl = "HIGH" if unique_ports >= 50 else "MEDIUM"

        # Database Attack
        elif any(p in d["ports"] for p in ["3306","5432","6379","27017"]):
            attack_type = "DATABASE_PROBE"
            db_ports = [p for p in ["3306","5432","6379"] if p in d["ports"]]
            evidence.append(f"Probing database ports: {', '.join(db_ports)}")
            threat_lvl = "HIGH"

        # RDP Brute Force
        elif "3389" in d["ports"] and count >= 5:
            attack_type = "RDP_BRUTE_FORCE"
            evidence.append(f"{count} RDP connection attempts")
            threat_lvl = "HIGH"

        # Web Attack
        elif "80" in d["ports"] or "443" in d["ports"]:
            attack_type = "WEB_PROBE"
            evidence.append(f"Probing web ports")
            threat_lvl = "MEDIUM"

        # General repeat
        elif count >= threshold:
            attack_type  = "REPEAT_ATTACKER"
            evidence.append(f"{count} total blocked attempts")
            threat_lvl   = "MEDIUM"

        else:
            continue

        # Time analysis — rapid fire?
        if len(d["times"]) >= 2:
            times_sorted = sorted(d["times"])
            if len(times_sorted) >= 10:
                first = times_sorted[0]
                last  = times_sorted[-1]
                evidence.append(f"Active from {first[11:16]} to {last[11:16]}")

        threats.append({
            "ip":          ip,
            "threat_level": threat_lvl,
            "attack_type":  attack_type,
            "count":        count,
            "unique_ports": unique_ports,
            "ports":        port_names[:5],
            "protocols":    protocols,
            "evidence":     evidence,
            "recommendation": (
                f"Permanently block {ip}" if threat_lvl == "HIGH" else
                f"Monitor {ip} closely" if threat_lvl == "MEDIUM" else
                f"Watch {ip}"
            )
        })

    # Sort by threat level then count
    level_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    threats.sort(key=lambda x: (level_order.get(x["threat_level"], 3), -x["count"]))

    return jsonify({
        "threats": threats,
        "total_ips_analyzed": len(ip_data),
        "high_threats":   sum(1 for t in threats if t["threat_level"] == "HIGH"),
        "medium_threats": sum(1 for t in threats if t["threat_level"] == "MEDIUM"),
        "summary": f"Analyzed {len(ip_data)} IPs. Found {len(threats)} threats."
    })

# ============================================================
#  AUTOMATIC IP BLOCKING
# ============================================================
auto_block_running = False
auto_block_thread  = None

def auto_block_loop():
    """
    Background thread — checks logs every 60 seconds.
    Auto-blocks any IP exceeding the threshold.
    """
    global auto_block_running
    while auto_block_running:
        try:
            with app.app_context():
                enabled   = get_setting("auto_block_enabled",   "0")
                threshold = int(get_setting("auto_block_threshold", "20"))
                window    = int(get_setting("auto_block_window",     "60"))

                if enabled != "1":
                    time_module.sleep(60)
                    continue

                log_file  = "/var/log/ufw.log"
                ip_counts = {}

                with open(log_file) as f:
                    for line in f:
                        if "[UFW BLOCK]" not in line:
                            continue
                        src = re.search(r"SRC=([\d.]+)", line)
                        if src:
                            ip = src.group(1)
                            # Skip private IPs
                            if ip.startswith(("10.","192.168.","172.","127.")):
                                continue
                            ip_counts[ip] = ip_counts.get(ip, 0) + 1

                db = get_db()
                for ip, count in ip_counts.items():
                    if count < threshold:
                        continue

                    # Check if already blocked
                    existing = db.execute(
                        "SELECT id FROM blocked_ips WHERE ip_address=?", (ip,)
                    ).fetchone()
                    if existing:
                        continue

                    # Auto-block
                    ok, out = run_ufw(["deny", "from", ip])
                    if ok:
                        db.execute(
                            """INSERT OR IGNORE INTO blocked_ips
                               (user_id, ip_address, reason)
                               VALUES (1, ?, ?)""",
                            (ip, f"Auto-blocked: {count} attempts exceeded threshold {threshold}")
                        )
                        db.execute(
                            """INSERT INTO firewall_events
                               (user_id, event_type, status, message, ip_address)
                               VALUES (1, 'auto_block', 'success', ?, ?)""",
                            (f"Auto-blocked {ip}: {count} attempts", ip)
                        )
                        db.commit()
                        audit_log.warning(
                            f"AUTO_BLOCK IP={ip} COUNT={count} THRESHOLD={threshold}"
                        )

        except Exception as e:
            audit_log.error(f"Auto-block loop error: {e}")

        time_module.sleep(60)


def start_auto_block():
    global auto_block_thread, auto_block_running
    if auto_block_thread and auto_block_thread.is_alive():
        return
    auto_block_running = True
    auto_block_thread  = threading.Thread(target=auto_block_loop, daemon=True)
    auto_block_thread.start()
    audit_log.info("Auto-block service started")


@app.route("/api/autoblock/settings", methods=["GET"])
@require_login
def api_autoblock_get():
    return jsonify({
        "enabled":   get_setting("auto_block_enabled",   "0"),
        "threshold": get_setting("auto_block_threshold", "20"),
        "window":    get_setting("auto_block_window",    "60"),
    })


@app.route("/api/autoblock/settings", methods=["POST"])
@require_admin
def api_autoblock_set():
    err = check_csrf()
    if err: return err
    data      = request.get_json(force=True)
    enabled   = "1" if data.get("enabled") else "0"
    threshold = str(int(data.get("threshold", 20)))
    window    = str(int(data.get("window",    60)))
    db        = get_db()
    for k, v in [("auto_block_enabled",   enabled),
                 ("auto_block_threshold", threshold),
                 ("auto_block_window",    window)]:
        db.execute("UPDATE settings SET value=?,updated_at=? WHERE key=?",
                   (v, datetime.now(), k))
    db.commit()
    if enabled == "1":
        start_auto_block()
    return jsonify({"success": True,
                    "message": f"Auto-block {'enabled' if enabled=='1' else 'disabled'} — threshold {threshold}"})


@app.route("/api/autoblock/history", methods=["GET"])
@require_login
def api_autoblock_history():
    rows = get_db().execute(
        """SELECT ip_address, reason, blocked_at FROM blocked_ips
           WHERE reason LIKE 'Auto-blocked%'
           ORDER BY blocked_at DESC LIMIT 50"""
    ).fetchall()
    return jsonify({"auto_blocked": [dict(r) for r in rows]})

# ============================================================
#  AI ASSISTANT CHATBOT
# ============================================================
@app.route("/api/ai/chat", methods=["POST"])
@require_login
def api_ai_chat():
    """
    Simple rule-based AI assistant for UFW questions.
    Answers questions about firewall logs and rules.
    """
    err = check_csrf()
    if err: return err

    data     = request.get_json(force=True)
    question = str(data.get("question", "")).lower().strip()

    if not question:
        return jsonify({"answer": "Please ask me a question about your firewall."})

    log_file = "/var/log/ufw.log"
    ip_counts = {}
    port_counts = {}
    total_blocks = 0
    total_allows = 0

    try:
        with open(log_file) as f:
            for line in f:
                if "[UFW BLOCK]" in line:
                    total_blocks += 1
                    src = re.search(r"SRC=([\d.]+)", line)
                    dpt = re.search(r"DPT=(\d+)", line)
                    if src: ip_counts[src.group(1)] = ip_counts.get(src.group(1),0)+1
                    if dpt: port_counts[dpt.group(1)] = port_counts.get(dpt.group(1),0)+1
                elif "[UFW ALLOW]" in line:
                    total_allows += 1
    except Exception:
        pass

    top_ip   = max(ip_counts, key=ip_counts.get) if ip_counts else None
    top_port = max(port_counts, key=port_counts.get) if port_counts else None
    PORT_NAMES = {
        "22":"SSH","80":"HTTP","443":"HTTPS","3306":"MySQL",
        "5432":"PostgreSQL","23":"Telnet","21":"FTP","3389":"RDP"
    }

    # Rule engine
    answer = ""

    # Port 22 / SSH
    if "port 22" in question or "ssh" in question:
        ssh_count = port_counts.get("22", 0)
        top_ssh_ip = max(
            {ip:c for ip,c in ip_counts.items() if ssh_count > 0},
            key=lambda x: ip_counts.get(x,0), default=None
        ) if ip_counts else None
        if ssh_count > 0:
            answer = (f"Port 22 (SSH) has been blocked {ssh_count} times in your logs. "
                     f"{'Top attacker: ' + top_ssh_ip + ' with ' + str(ip_counts.get(top_ssh_ip,0)) + ' attempts. ' if top_ssh_ip else ''}"
                     f"This is typical SSH brute-force scanning from automated bots. "
                     f"{'Your limit rule is helping — IPs are being rate-limited.' if ssh_count > 100 else 'Consider adding: ufw limit 22/tcp'}")
        else:
            answer = "No SSH (port 22) blocks found in current logs. Your SSH is either not exposed or well protected."

    # Most attacked port
    elif any(k in question for k in ["most attacked","most blocked","top port","which port"]):
        if top_port:
            name = PORT_NAMES.get(top_port, f"port {top_port}")
            answer = (f"The most attacked port is {top_port} ({name}) "
                     f"with {port_counts[top_port]} blocked attempts. ")
            if top_port == "22":
                answer += "This is SSH brute-force — very common on internet-facing servers. Ensure 'limit 22/tcp' rule is active."
            elif top_port == "3306":
                answer += "MySQL port is being probed. Ensure it is blocked from internet: ufw deny 3306/tcp"
            else:
                answer += f"Consider reviewing if {name} needs to be accessible."
        else:
            answer = "No blocked traffic found in logs."

    # Top attacker
    elif any(k in question for k in ["top attacker","most attacks","worst ip","who is attacking"]):
        if top_ip:
            answer = (f"The top attacker is {top_ip} with {ip_counts[top_ip]} blocked attempts. "
                     f"Click GeoIP to see their location, or click Block to permanently deny this IP.")
        else:
            answer = "No significant attackers found in current logs."

    # Block count
    elif any(k in question for k in ["how many block","total block","how many attack"]):
        answer = (f"Your firewall has blocked {total_blocks} connections and allowed {total_allows}. "
                 f"Block rate: {round(total_blocks/(total_blocks+total_allows)*100,1) if (total_blocks+total_allows) > 0 else 0}% of all traffic is blocked.")

    # Is firewall safe
    elif any(k in question for k in ["is it safe","am i safe","is firewall ok","firewall status"]):
        ok, out = run_ufw(["status"])
        is_active = "active" in out.lower()
        answer = (f"Your firewall is {'ACTIVE ✅' if is_active else 'INACTIVE ❌'}. "
                 f"{'Good — you are protected.' if is_active else 'WARNING: Enable with ufw enable immediately!'} "
                 f"Total blocks today: {total_blocks}. "
                 f"{'High attack volume detected — review AI Threat Detection tab.' if total_blocks > 1000 else 'Attack volume is normal.'}")

    # What is port X
    elif "what is port" in question or "port " in question:
        port_match = re.search(r"port\s*(\d+)", question)
        if port_match:
            port = port_match.group(1)
            name = PORT_NAMES.get(port, "Unknown service")
            count = port_counts.get(port, 0)
            answer = (f"Port {port} is {name}. "
                     f"{'It has been blocked ' + str(count) + ' times in your logs. ' if count > 0 else 'No blocks found for this port. '}"
                     f"{'⚠️ This is a sensitive port — ensure it is properly secured.' if port in ['22','3306','5432','3389'] else ''}")
        else:
            answer = "Please specify a port number. Example: 'What is port 22?'"

    # Brute force
    elif "brute force" in question:
        ssh_count = port_counts.get("22", 0)
        if top_ip and ip_counts.get(top_ip, 0) > 20:
            answer = (f"Yes, brute-force activity detected. "
                     f"{top_ip} made {ip_counts[top_ip]} attempts. "
                     f"SSH has {ssh_count} total blocked attempts. "
                     f"Recommendation: ufw limit 22/tcp and consider fail2ban.")
        else:
            answer = "No significant brute-force activity detected in current logs."

    # Why was X blocked
    elif "why" in question and "block" in question:
        ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+)", question)
        if ip_match:
            ip = ip_match.group(1)
            count = ip_counts.get(ip, 0)
            if count > 0:
                ports_hit = []
                try:
                    with open(log_file) as f:
                        for line in f:
                            if ip in line and "[UFW BLOCK]" in line:
                                dpt = re.search(r"DPT=(\d+)", line)
                                if dpt: ports_hit.append(dpt.group(1))
                except Exception:
                    pass
                unique_p = list(set(ports_hit))[:5]
                named    = [PORT_NAMES.get(p,p) for p in unique_p]
                answer   = (f"{ip} was blocked {count} times. "
                           f"Targeted ports: {', '.join(named) if named else 'various'}. "
                           f"{'This looks like a port scan — multiple ports targeted.' if len(unique_p) > 5 else 'This looks like a service-specific attack.'}")
            else:
                answer = f"{ip} has no blocks in current logs. It may not have tried to connect, or logs may have been rotated."
        else:
            answer = "Please include an IP address. Example: 'Why was 34.107.243.93 blocked?'"

    # Recommend action
    elif any(k in question for k in ["recommend","what should i do","advice","suggest"]):
        recs = []
        if total_blocks > 5000:
            recs.append(f"High block volume ({total_blocks}) — enable auto-block for IPs exceeding 20 attempts")
        if top_ip and ip_counts.get(top_ip,0) > 100:
            recs.append(f"Permanently block top attacker {top_ip} ({ip_counts[top_ip]} attempts)")
        if port_counts.get("22",0) > 50:
            recs.append("High SSH attack rate — ensure 'limit 22/tcp' rule is active")
        if port_counts.get("23",0) > 0:
            recs.append("Telnet (port 23) traffic detected — block it: ufw deny 23/tcp")
        if not recs:
            recs.append("Firewall looks healthy. Keep monitoring with the Analytics and Threat Detection tabs.")
        answer = "My recommendations:\n• " + "\n• ".join(recs)

    # Hello / help
    elif any(k in question for k in ["hello","hi","help","what can you do"]):
        answer = ("I am the UFW Sentinel AI Assistant. Ask me:\n"
                 "• 'Why was port 22 blocked?'\n"
                 "• 'Who is the top attacker?'\n"
                 "• 'How many blocks today?'\n"
                 "• 'Is my firewall safe?'\n"
                 "• 'What should I do?'\n"
                 "• 'What is port 3306?'\n"
                 "• 'Why was 34.107.x.x blocked?'")

    else:
        answer = (f"I understand you asked about: '{question}'. "
                 f"I can answer questions about blocked IPs, attack patterns, port security, and firewall recommendations. "
                 f"Try: 'Who is the top attacker?' or 'What should I do?'")

    return jsonify({"answer": answer, "question": question})

# ============================================================
#  FIREWALL HEALTH SCORE
# ============================================================
@app.route("/api/health/score")
@require_login
def api_health_score():
    """
    Calculate a 0-100 firewall health score based on
    current rules, settings, and log patterns.
    """
    score   = 100
    checks  = []
    db      = get_db()

    # Check 1 — Is firewall active?
    ok, out = run_ufw(["status"])
    is_active = "active" in out.lower()
    if is_active:
        checks.append({"pass":True,  "msg":"Firewall is ACTIVE", "points":0})
    else:
        checks.append({"pass":False, "msg":"Firewall is INACTIVE — critical!", "points":-40})
        score -= 40

    # Check 2 — Is logging enabled?
    ok2, out2 = run_ufw(["status", "verbose"])
    logging_on = "logging:" in out2.lower() and "off" not in out2.lower().split("logging:")[1][:10]
    if logging_on:
        checks.append({"pass":True,  "msg":"UFW logging is enabled", "points":0})
    else:
        checks.append({"pass":False, "msg":"UFW logging is OFF — enable with: ufw logging on", "points":-15})
        score -= 15

    # Check 3 — SSH has limit rule?
    ok3, numbered = run_ufw(["status", "numbered"])
    has_ssh_limit = "limit" in numbered.lower() and "22" in numbered
    has_ssh_allow = "allow" in numbered.lower() and "22" in numbered
    if has_ssh_limit:
        checks.append({"pass":True,  "msg":"SSH (port 22) has LIMIT rule — brute force protection", "points":0})
    elif has_ssh_allow:
        checks.append({"pass":False, "msg":"SSH uses ALLOW instead of LIMIT — change to limit 22/tcp", "points":-10})
        score -= 10
    else:
        checks.append({"pass":True,  "msg":"SSH port not exposed (or custom port)", "points":0})

    # Check 4 — Telnet blocked?
    telnet_exposed = "23" in numbered and "allow" in numbered
    if not telnet_exposed:
        checks.append({"pass":True,  "msg":"Telnet (port 23) is not exposed", "points":0})
    else:
        checks.append({"pass":False, "msg":"Telnet (port 23) is OPEN — unencrypted, close it", "points":-15})
        score -= 15

    # Check 5 — FTP blocked?
    ftp_exposed = "21" in numbered and "allow" in numbered
    if not ftp_exposed:
        checks.append({"pass":True,  "msg":"FTP (port 21) is not exposed", "points":0})
    else:
        checks.append({"pass":False, "msg":"FTP (port 21) is OPEN — unencrypted, use SFTP instead", "points":-10})
        score -= 10

    # Check 6 — MySQL not public?
    mysql_public = "3306" in numbered and "anywhere" in numbered.lower() and "allow" in numbered
    if not mysql_public:
        checks.append({"pass":True,  "msg":"MySQL (port 3306) not publicly exposed", "points":0})
    else:
        checks.append({"pass":False, "msg":"MySQL (port 3306) is PUBLIC — restrict to localhost only", "points":-20})
        score -= 20

    # Check 7 — Has any rules?
    rule_count = numbered.count("ALLOW") + numbered.count("DENY") + numbered.count("LIMIT")
    if rule_count > 0:
        checks.append({"pass":True,  "msg":f"{rule_count} active firewall rules configured", "points":0})
    else:
        checks.append({"pass":False, "msg":"No firewall rules defined — firewall is empty", "points":-20})
        score -= 20

    # Check 8 — Auto-block enabled?
    auto_block = get_setting("auto_block_enabled", "0")
    if auto_block == "1":
        checks.append({"pass":True,  "msg":"Automatic IP blocking is enabled", "points":0})
    else:
        checks.append({"pass":False, "msg":"Auto-block is OFF — enable to block repeat attackers", "points":-5})
        score -= 5

    score = max(0, min(100, score))

    return jsonify({
        "score":  score,
        "grade":  "A" if score>=90 else "B" if score>=80 else "C" if score>=70 else "D" if score>=60 else "F",
        "status": "Excellent" if score>=90 else "Good" if score>=80 else "Fair" if score>=70 else "Poor" if score>=60 else "Critical",
        "checks": checks
    })
# ============================================================
#  SCHEDULED EMAIL REPORTS
# ============================================================
email_report_thread  = None
email_report_running = False

def build_weekly_email_body():
    """Build HTML email body for weekly report."""
    import socket

    db = get_db()
    week_ago = (datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d")

    # DB stats
    added   = db.execute("SELECT COUNT(*) FROM rule_history WHERE action='add' AND DATE(created_at)>=?",    (week_ago,)).fetchone()[0]
    deleted = db.execute("SELECT COUNT(*) FROM rule_history WHERE action='delete' AND DATE(created_at)>=?", (week_ago,)).fetchone()[0]
    events  = db.execute("SELECT COUNT(*) FROM firewall_events WHERE DATE(created_at)>=?",                  (week_ago,)).fetchone()[0]

    # UFW stats
    block_count = 0
    allow_count = 0
    top_ips     = {}
    try:
        with open("/var/log/ufw.log") as f:
            for line in f:
                ts = re.match(r"^(\d{4}-\d{2}-\d{2})", line)
                if not ts or ts.group(1) < week_ago:
                    continue
                if "[UFW BLOCK]" in line:
                    block_count += 1
                    src = re.search(r"SRC=([\d.]+)", line)
                    if src:
                        ip = src.group(1)
                        top_ips[ip] = top_ips.get(ip,0)+1
                elif "[UFW ALLOW]" in line:
                    allow_count += 1
    except Exception:
        pass

    top5 = sorted(top_ips.items(), key=lambda x:x[1], reverse=True)[:5]

    return f"""
    <html><body style="font-family:system-ui;background:#f6f8fa;padding:20px">
    <div style="max-width:600px;margin:0 auto;background:white;
                border-radius:8px;overflow:hidden;box-shadow:0 2px 8px rgba(0,0,0,0.1)">
      <div style="background:#0d2e6e;color:white;padding:24px">
        <h1 style="margin:0;font-size:20px">🛡️ UFW Sentinel — Weekly Report</h1>
        <p style="margin:6px 0 0;color:#a5b4fc;font-size:13px">
          {week_ago} to {datetime.now().strftime('%Y-%m-%d')} | {socket.gethostname()}
        </p>
      </div>

      <div style="padding:20px">
        <h2 style="font-size:13px;text-transform:uppercase;color:#57606a;letter-spacing:.06em">
          Firewall Activity
        </h2>
        <div style="display:grid;grid-template-columns:repeat(2,1fr);gap:12px;margin-bottom:20px">
          <div style="background:#fef2f2;border-radius:6px;padding:14px;text-align:center">
            <div style="font-size:28px;font-weight:700;color:#ef4444;font-family:monospace">{block_count}</div>
            <div style="font-size:12px;color:#57606a">Connections Blocked</div>
          </div>
          <div style="background:#f0fdf4;border-radius:6px;padding:14px;text-align:center">
            <div style="font-size:28px;font-weight:700;color:#22c55e;font-family:monospace">{allow_count}</div>
            <div style="font-size:12px;color:#57606a">Connections Allowed</div>
          </div>
          <div style="background:#eff6ff;border-radius:6px;padding:14px;text-align:center">
            <div style="font-size:28px;font-weight:700;color:#3b82f6;font-family:monospace">{added}</div>
            <div style="font-size:12px;color:#57606a">Rules Added</div>
          </div>
          <div style="background:#fefce8;border-radius:6px;padding:14px;text-align:center">
            <div style="font-size:28px;font-weight:700;color:#f59e0b;font-family:monospace">{events}</div>
            <div style="font-size:12px;color:#57606a">Firewall Events</div>
          </div>
        </div>

        <h2 style="font-size:13px;text-transform:uppercase;color:#57606a;letter-spacing:.06em">
          Top Attackers This Week
        </h2>
        <table style="width:100%;border-collapse:collapse;font-size:12px">
          <tr style="background:#f6f8fa">
            <th style="padding:8px;text-align:left;border:1px solid #d0d7de">#</th>
            <th style="padding:8px;text-align:left;border:1px solid #d0d7de">IP Address</th>
            <th style="padding:8px;text-align:left;border:1px solid #d0d7de">Blocks</th>
          </tr>
          {"".join(f'<tr><td style="padding:8px;border:1px solid #d0d7de">{i+1}</td><td style="padding:8px;border:1px solid #d0d7de;font-family:monospace">{ip}</td><td style="padding:8px;border:1px solid #d0d7de;color:#ef4444;font-weight:600">{cnt}</td></tr>' for i,(ip,cnt) in enumerate(top5)) or '<tr><td colspan="3" style="padding:8px;text-align:center;color:#8b949e">No attack data</td></tr>'}
        </table>
      </div>

      <div style="background:#f6f8fa;padding:12px 20px;font-size:11px;color:#8b949e;text-align:center;border-top:1px solid #d0d7de">
        UFW Sentinel Weekly Report — {datetime.now().strftime('%Y-%m-%d %H:%M')} — Confidential
      </div>
    </div>
    </body></html>"""


def email_report_loop():
    """Background thread — sends weekly email reports."""
    global email_report_running
    while email_report_running:
        try:
            with app.app_context():
                enabled  = get_setting("email_report_enabled", "0")
                schedule = get_setting("email_report_schedule", "weekly")
                last     = get_setting("email_report_last", "")
                to_email = get_setting("alert_email", "")

                if enabled != "1" or not to_email:
                    time_module.sleep(3600)
                    continue

                now      = datetime.now()
                do_send  = False

                if not last:
                    do_send = True
                else:
                    last_dt = datetime.fromisoformat(last)
                    diff    = (now - last_dt).total_seconds()
                    if schedule == "daily"  and diff >= 86400:  do_send = True
                    if schedule == "weekly" and diff >= 604800: do_send = True

                if do_send:
                    body = build_weekly_email_body()
                    ok   = send_email_alert(
                        f"UFW Sentinel — {schedule.title()} Firewall Report — {now.strftime('%Y-%m-%d')}",
                        body, to_email
                    )
                    if ok:
                        db = get_db()
                        db.execute("UPDATE settings SET value=?,updated_at=? WHERE key='email_report_last'",
                                  (now.isoformat(), now))
                        db.commit()
                        audit_log.info(f"Weekly email report sent to {to_email}")

        except Exception as e:
            audit_log.error(f"Email report loop error: {e}")

        time_module.sleep(3600)


def start_email_report_scheduler():
    global email_report_thread, email_report_running
    if email_report_thread and email_report_thread.is_alive():
        return
    email_report_running = True
    email_report_thread  = threading.Thread(target=email_report_loop, daemon=True)
    email_report_thread.start()


@app.route("/api/reports/email-schedule", methods=["GET"])
@require_login
def api_email_report_get():
    return jsonify({
        "enabled":  get_setting("email_report_enabled",  "0"),
        "schedule": get_setting("email_report_schedule", "weekly"),
        "last":     get_setting("email_report_last",     "Never"),
        "to_email": get_setting("alert_email",           ""),
    })


@app.route("/api/reports/email-schedule", methods=["POST"])
@require_admin
def api_email_report_set():
    err = check_csrf()
    if err: return err
    data     = request.get_json(force=True)
    enabled  = "1" if data.get("enabled") else "0"
    schedule = data.get("schedule", "weekly")
    db       = get_db()
    for k,v in [("email_report_enabled", enabled),
                ("email_report_schedule", schedule)]:
        db.execute("UPDATE settings SET value=?,updated_at=? WHERE key=?",
                   (v, datetime.now(), k))
    db.commit()
    if enabled == "1":
        start_email_report_scheduler()
    return jsonify({"success": True, "message": f"Email reports {'enabled' if enabled=='1' else 'disabled'}"})


@app.route("/api/reports/email-now", methods=["POST"])
@require_admin
def api_email_report_now():
    err = check_csrf()
    if err: return err
    to_email = get_setting("alert_email", "")
    if not to_email:
        return jsonify({"success": False, "message": "Configure alert_email in settings first"}), 400
    body = build_weekly_email_body()
    ok   = send_email_alert(
        f"UFW Sentinel — Firewall Report — {datetime.now().strftime('%Y-%m-%d')}",
        body, to_email
    )
    return jsonify({"success": ok, "message": "Report emailed" if ok else "Failed — check SMTP settings"})
# ============================================================
#  NETWORK SCANNER — open ports vs UFW rules
# ============================================================
@app.route("/api/network/scan")
@require_admin
def api_network_scan():
    """
    Scan common ports on localhost and compare with UFW rules.
    Finds open ports with no UFW rule — potential security gaps.
    """
    import socket

    COMMON_PORTS = {
        21:"FTP", 22:"SSH", 23:"Telnet", 25:"SMTP", 53:"DNS",
        80:"HTTP", 110:"POP3", 143:"IMAP", 443:"HTTPS", 445:"SMB",
        3306:"MySQL", 3389:"RDP", 5432:"PostgreSQL",
        5900:"VNC", 6379:"Redis", 8080:"HTTP-Alt", 8443:"HTTPS-Alt",
        27017:"MongoDB", 9200:"Elasticsearch"
    }

    open_ports = []
    for port, name in COMMON_PORTS.items():
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            result = s.connect_ex(("127.0.0.1", port))
            s.close()
            if result == 0:
                open_ports.append({"port": port, "service": name, "state": "OPEN"})
        except Exception:
            pass

    # Get UFW rules
    ok, numbered = run_ufw(["status", "numbered"])
    ufw_rules_raw = numbered

    # Cross-reference
    findings = []
    for op in open_ports:
        port_str  = str(op["port"])
        has_allow = f"ALLOW" in ufw_rules_raw and port_str in ufw_rules_raw
        has_deny  = f"DENY"  in ufw_rules_raw and port_str in ufw_rules_raw
        has_limit = f"LIMIT" in ufw_rules_raw and port_str in ufw_rules_raw

        risk = "LOW"
        note = "Port is open and allowed"

        if op["port"] in [23, 21]:
            risk = "HIGH"
            note = f"{op['service']} is INSECURE — use SSH/SFTP instead"
        elif op["port"] in [3306, 5432, 6379, 27017, 9200]:
            risk = "HIGH"
            note = f"Database port {op['port']} is open — should be restricted to localhost only"
        elif op["port"] in [3389, 5900]:
            risk = "MEDIUM"
            note = "Remote desktop exposed — ensure strong authentication"
        elif not has_allow and not has_deny and not has_limit:
            risk = "MEDIUM"
            note = "Port is open but no explicit UFW rule found"
        elif has_limit:
            risk = "LOW"
            note = "Rate-limited — good protection against brute force"

        findings.append({
            "port":    op["port"],
            "service": op["service"],
            "state":   "OPEN",
            "risk":    risk,
            "note":    note,
            "has_ufw_rule": has_allow or has_deny or has_limit
        })

    findings.sort(key=lambda x: {"HIGH":0,"MEDIUM":1,"LOW":2}.get(x["risk"],3))

    return jsonify({
        "open_ports":     findings,
        "total_open":     len(open_ports),
        "high_risk":      sum(1 for f in findings if f["risk"]=="HIGH"),
        "medium_risk":    sum(1 for f in findings if f["risk"]=="MEDIUM"),
        "ufw_rules_raw":  numbered,
        "scanned_ports":  len(COMMON_PORTS),
    })
# ============================================================
#  AI WEEKLY SUMMARY — Natural Language
# ============================================================
@app.route("/api/ai/weekly-summary")
@require_login
def api_ai_weekly_summary():
    """Generate a natural language paragraph summary of the past week."""
    week_ago = (datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d")
    db       = get_db()

    # Collect stats
    block_count = 0
    allow_count = 0
    top_ips     = {}
    top_ports   = {}
    port_scan_ips = {}

    try:
        with open("/var/log/ufw.log") as f:
            for line in f:
                ts = re.match(r"^(\d{4}-\d{2}-\d{2})", line)
                if not ts or ts.group(1) < week_ago:
                    continue
                if "[UFW BLOCK]" in line:
                    block_count += 1
                    src = re.search(r"SRC=([\d.]+)", line)
                    dpt = re.search(r"DPT=(\d+)", line)
                    if src:
                        ip = src.group(1)
                        top_ips[ip] = top_ips.get(ip,0)+1
                        if dpt:
                            if ip not in port_scan_ips:
                                port_scan_ips[ip] = set()
                            port_scan_ips[ip].add(dpt.group(1))
                    if dpt:
                        top_ports[dpt.group(1)] = top_ports.get(dpt.group(1),0)+1
                elif "[UFW ALLOW]" in line:
                    allow_count += 1
    except Exception:
        pass

    PORT_NAMES = {
        "22":"SSH","80":"HTTP","443":"HTTPS","3306":"MySQL",
        "5432":"PostgreSQL","23":"Telnet","21":"FTP","3389":"RDP"
    }

    top_ip   = max(top_ips,   key=top_ips.get)   if top_ips   else None
    top_port = max(top_ports, key=top_ports.get) if top_ports else None

    # Detect port scanners
    scanners = [(ip,len(ports)) for ip,ports in port_scan_ips.items() if len(ports)>20]
    scanners.sort(key=lambda x:x[1], reverse=True)

    # DB stats
    rules_added   = db.execute("SELECT COUNT(*) FROM rule_history WHERE action='add' AND DATE(created_at)>=?",    (week_ago,)).fetchone()[0]
    rules_deleted = db.execute("SELECT COUNT(*) FROM rule_history WHERE action='delete' AND DATE(created_at)>=?", (week_ago,)).fetchone()[0]
    auto_blocked  = db.execute("SELECT COUNT(*) FROM blocked_ips WHERE reason LIKE 'Auto%' AND DATE(blocked_at)>=?", (week_ago,)).fetchone()[0]

    # Build natural language summary
    paragraphs = []

    # Opening
    if block_count == 0:
        paragraphs.append("During the past week, your firewall recorded no blocked connections. This is unusual — verify that UFW logging is enabled with 'sudo ufw logging on'.")
    elif block_count < 100:
        paragraphs.append(f"During the past week, your firewall blocked {block_count} connection attempts and allowed {allow_count}. Activity was relatively low, suggesting your server is not heavily targeted.")
    elif block_count < 1000:
        paragraphs.append(f"During the past week, your firewall blocked {block_count} connection attempts and allowed {allow_count}. This is a moderate level of activity typical for internet-facing servers.")
    else:
        paragraphs.append(f"During the past week, your firewall blocked {block_count:,} connection attempts and allowed {allow_count:,}. This is a HIGH volume of blocked traffic indicating active targeting of your server.")

    # Top attacked port
    if top_port:
        port_name = PORT_NAMES.get(top_port, f"port {top_port}")
        paragraphs.append(f"The most targeted service was {port_name} (port {top_port}) with {top_ports[top_port]:,} blocked attempts. {'This is consistent with widespread SSH brute-force scanning by automated botnets.' if top_port=='22' else 'Review whether this service needs to be publicly accessible.' if top_port in ['3306','5432'] else ''}")

    # Top attacker
    if top_ip:
        paragraphs.append(f"The most active attacker was {top_ip} with {top_ips[top_ip]:,} blocked attempts. {'This IP made an unusually high number of attempts and should be permanently blocked.' if top_ips[top_ip]>100 else 'Consider blocking this IP if attacks continue.'}")

    # Port scanners
    if scanners:
        scanner_ip, scanner_ports = scanners[0]
        paragraphs.append(f"A port scan was detected from {scanner_ip}, which probed {scanner_ports} different ports. Port scanning is typically reconnaissance before a targeted attack — this IP should be blocked immediately.")

    # Rule changes
    if rules_added > 0 or rules_deleted > 0:
        paragraphs.append(f"During this period, {rules_added} firewall rules were added and {rules_deleted} were removed by administrators.")

    # Auto blocks
    if auto_blocked > 0:
        paragraphs.append(f"The automatic blocking system blocked {auto_blocked} IP addresses this week after they exceeded the attempt threshold.")

    # Conclusion
    if block_count > 5000:
        conclusion = "Overall threat level this week was HIGH. Immediate action is recommended: enable auto-blocking, review top attacker IPs, and ensure all sensitive ports have appropriate rules."
    elif block_count > 500:
        conclusion = "Overall threat level this week was MEDIUM. Your firewall is functioning correctly. Consider enabling automatic IP blocking for repeat offenders."
    else:
        conclusion = "No successful intrusion attempts were detected. Your firewall configuration appears effective. Continue monitoring with the Analytics and Threat Detection tabs."

    paragraphs.append(conclusion)

    return jsonify({
        "summary":      " ".join(paragraphs),
        "paragraphs":   paragraphs,
        "stats": {
            "block_count":  block_count,
            "allow_count":  allow_count,
            "top_ip":       top_ip,
            "top_port":     top_port,
            "top_port_name":PORT_NAMES.get(top_port,"") if top_port else "",
            "rules_added":  rules_added,
            "auto_blocked": auto_blocked,
            "scanners":     len(scanners),
        }
    })
@app.route("/api/threat/multi/<ip>")
@require_login
def api_threat_multi(ip):
    """Check IP against AbuseIPDB + VirusTotal + AlienVault OTX."""
    if not re.match(r"^[\d.]+$", ip):
        return jsonify({"error": "Invalid IP"}), 400

    import urllib.request
    results = {"ip": ip, "sources": []}

    # 1 — AbuseIPDB
    abuse_key = get_setting("abuseipdb_key", "")
    if abuse_key:
        try:
            url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
            req = urllib.request.Request(url, headers={
                "Key": abuse_key, "Accept": "application/json"
            })
            with urllib.request.urlopen(req, timeout=5) as r:
                d = json.loads(r.read().decode()).get("data", {})
            score = d.get("abuseConfidenceScore", 0)
            results["sources"].append({
                "name":       "AbuseIPDB",
                "score":      score,
                "risk":       "MALICIOUS" if score>=75 else "SUSPICIOUS" if score>=25 else "SAFE",
                "color":      "#ef4444"   if score>=75 else "#f59e0b"   if score>=25 else "#00c471",
                "reports":    d.get("totalReports", 0),
                "country":    d.get("countryCode", "?"),
                "isp":        d.get("isp", "Unknown"),
                "confidence": f"{score}%",
                "url":        f"https://www.abuseipdb.com/check/{ip}"
            })
        except Exception as e:
            results["sources"].append({"name":"AbuseIPDB","error":str(e),"risk":"UNKNOWN","color":"#8b949e","confidence":"N/A"})
    else:
        results["sources"].append({"name":"AbuseIPDB","error":"API key not configured — add abuseipdb_key in Settings","risk":"UNKNOWN","color":"#8b949e","confidence":"N/A"})

    # 2 — VirusTotal
    vt_key = get_setting("virustotal_key", "")
    if vt_key:
        try:
            url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
            req = urllib.request.Request(url, headers={
                "x-apikey": vt_key, "Accept": "application/json"
            })
            with urllib.request.urlopen(req, timeout=5) as r:
                d = json.loads(r.read().decode())
            attr     = d.get("data", {}).get("attributes", {})
            stats    = attr.get("last_analysis_stats", {})
            mal      = stats.get("malicious", 0)
            sus      = stats.get("suspicious", 0)
            total    = sum(stats.values()) or 1
            score    = round((mal + sus) / total * 100)
            results["sources"].append({
                "name":       "VirusTotal",
                "score":      score,
                "risk":       "MALICIOUS" if mal>3 else "SUSPICIOUS" if sus>0 else "SAFE",
                "color":      "#ef4444"   if mal>3 else "#f59e0b"   if sus>0 else "#00c471",
                "malicious":  mal,
                "suspicious": sus,
                "clean":      stats.get("harmless", 0),
                "confidence": f"{mal}/{total} engines",
                "country":    attr.get("country", "?"),
                "url":        f"https://www.virustotal.com/gui/ip-address/{ip}"
            })
        except Exception as e:
            results["sources"].append({"name":"VirusTotal","error":str(e),"risk":"UNKNOWN","color":"#8b949e","confidence":"N/A"})
    else:
        results["sources"].append({"name":"VirusTotal","error":"API key not configured — add virustotal_key in Settings","risk":"UNKNOWN","color":"#8b949e","confidence":"N/A"})

    # 3 — AlienVault OTX (no key needed for basic)
    try:
        url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
        req = urllib.request.Request(url, headers={
            "User-Agent": "UFW-Sentinel/1.0", "Accept": "application/json"
        })
        with urllib.request.urlopen(req, timeout=5) as r:
            d = json.loads(r.read().decode())
        pulse_count = d.get("pulse_info", {}).get("count", 0)
        results["sources"].append({
            "name":       "AlienVault OTX",
            "score":      min(100, pulse_count * 10),
            "risk":       "MALICIOUS" if pulse_count>5 else "SUSPICIOUS" if pulse_count>0 else "SAFE",
            "color":      "#ef4444"   if pulse_count>5 else "#f59e0b"   if pulse_count>0 else "#00c471",
            "pulses":     pulse_count,
            "confidence": f"{pulse_count} threat pulses",
            "country":    d.get("country_code", "?"),
            "url":        f"https://otx.alienvault.com/indicator/ip/{ip}"
        })
    except Exception as e:
        results["sources"].append({"name":"AlienVault OTX","error":str(e),"risk":"UNKNOWN","color":"#8b949e","confidence":"N/A"})

    # Overall verdict
    risk_scores = {"MALICIOUS":3,"SUSPICIOUS":2,"SAFE":1,"UNKNOWN":0}
    worst = max(results["sources"], key=lambda x: risk_scores.get(x.get("risk","UNKNOWN"),0))
    results["overall_risk"]  = worst.get("risk","UNKNOWN")
    results["overall_color"] = worst.get("color","#8b949e")

    return jsonify(results)
@app.route("/api/security/recommendations")
@require_login
def api_security_recommendations():
    """Generate actionable security recommendations based on current state."""
    recommendations = []
    ok, numbered = run_ufw(["status", "numbered"])
    ok2, verbose = run_ufw(["status", "verbose"])
    db = get_db()

    PORT_RISKS = {
        "21":  ("FTP",        "HIGH",   "FTP is unencrypted. Use SFTP (port 22) instead. Block with: ufw deny 21/tcp"),
        "23":  ("Telnet",     "HIGH",   "Telnet sends passwords in plaintext. Use SSH instead. Block with: ufw deny 23/tcp"),
        "3389":("RDP",        "HIGH",   "RDP is frequently targeted. Restrict to known IPs only."),
        "5900":("VNC",        "HIGH",   "VNC is insecure over internet. Use SSH tunnel instead."),
        "3306":("MySQL",      "MEDIUM", "MySQL should not be public. Restrict: ufw allow from 127.0.0.1 to any port 3306"),
        "5432":("PostgreSQL", "MEDIUM", "PostgreSQL should not be public. Restrict to localhost."),
        "6379":("Redis",      "HIGH",   "Redis has no authentication by default. Block: ufw deny 6379"),
        "27017":("MongoDB",   "HIGH",   "MongoDB exposed to internet is a critical risk. Block: ufw deny 27017"),
        "9200":("Elasticsearch","HIGH", "Elasticsearch exposed publicly allows data theft. Block: ufw deny 9200"),
        "8080":("HTTP-Alt",   "LOW",    "Verify port 8080 is intentionally open for your application."),
    }

    # Check for insecure open ports
    for port, (service, severity, advice) in PORT_RISKS.items():
        if port in numbered and "ALLOW" in numbered:
            recommendations.append({
                "severity": severity,
                "icon":     "🔴" if severity=="HIGH" else "🟠" if severity=="MEDIUM" else "🟡",
                "title":    f"{service} (port {port}) is publicly accessible",
                "detail":   advice,
                "action":   f"ufw deny {port}/tcp",
                "category": "PORT_EXPOSURE"
            })

    # Check SSH uses limit not allow
    if "22" in numbered:
        if "LIMIT" not in numbered:
            recommendations.append({
                "severity": "MEDIUM",
                "icon":     "🟠",
                "title":    "SSH uses ALLOW instead of LIMIT",
                "detail":   "LIMIT rule blocks IPs after 6 failed attempts in 30 seconds — prevents brute force.",
                "action":   "ufw delete allow 22/tcp && ufw limit 22/tcp",
                "category": "SSH_SECURITY"
            })
        else:
            recommendations.append({
                "severity": "OK",
                "icon":     "✅",
                "title":    "SSH is rate-limited — brute force protection active",
                "detail":   "Good. The limit rule blocks repeated SSH login attempts.",
                "action":   "",
                "category": "SSH_SECURITY"
            })

    # Check logging
    if "logging: off" in verbose.lower() or "logging:off" in verbose.lower().replace(" ",""):
        recommendations.append({
            "severity": "HIGH",
            "icon":     "🔴",
            "title":    "UFW logging is disabled",
            "detail":   "Without logging, you cannot detect attacks or investigate incidents.",
            "action":   "sudo ufw logging on",
            "category": "LOGGING"
        })
    else:
        recommendations.append({
            "severity": "OK",
            "icon":     "✅",
            "title":    "UFW logging is enabled",
            "detail":   "Good. All blocked traffic is being logged to /var/log/ufw.log.",
            "action":   "",
            "category": "LOGGING"
        })

    # Check auto-block
    if get_setting("auto_block_enabled","0") != "1":
        recommendations.append({
            "severity": "MEDIUM",
            "icon":     "🟠",
            "title":    "Automatic IP blocking is disabled",
            "detail":   "Enable auto-block to automatically deny IPs that exceed the attempt threshold.",
            "action":   "Enable in Account Settings → Auto-Block",
            "category": "AUTO_BLOCK"
        })

    # Check default policy
    if "deny (incoming)" not in verbose.lower() and "reject (incoming)" not in verbose.lower():
        recommendations.append({
            "severity": "HIGH",
            "icon":     "🔴",
            "title":    "Default incoming policy is not DENY",
            "detail":   "Default policy should be DENY. Only explicitly allowed ports should be open.",
            "action":   "ufw default deny incoming",
            "category": "DEFAULT_POLICY"
        })
    else:
        recommendations.append({
            "severity": "OK",
            "icon":     "✅",
            "title":    "Default incoming policy is DENY",
            "detail":   "Good. Only explicitly allowed ports are accessible.",
            "action":   "",
            "category": "DEFAULT_POLICY"
        })

    # Check backup age
    backup_files = [f for f in os.listdir(BACKUP_DIR) if f.endswith(".json") and "auto" not in f]
    if not backup_files:
        recommendations.append({
            "severity": "MEDIUM",
            "icon":     "🟠",
            "title":    "No manual backup found",
            "detail":   "Create a backup before making major firewall changes.",
            "action":   "Create backup in Backup tab",
            "category": "BACKUP"
        })

    # Sort by severity
    order = {"HIGH":0, "MEDIUM":1, "LOW":2, "OK":3}
    recommendations.sort(key=lambda x: order.get(x["severity"],4))

    high   = sum(1 for r in recommendations if r["severity"]=="HIGH")
    medium = sum(1 for r in recommendations if r["severity"]=="MEDIUM")
    ok_cnt = sum(1 for r in recommendations if r["severity"]=="OK")

    return jsonify({
        "recommendations": recommendations,
        "high":   high,
        "medium": medium,
        "ok":     ok_cnt,
        "score":  max(0, 100 - high*20 - medium*10)
    })
@app.route("/api/suggestions")
@require_login
def api_rule_suggestions():
    """Suggest permanent blocks for repeat offenders."""
    log_file  = "/var/log/ufw.log"
    threshold = int(request.args.get("threshold", 50))
    ip_counts = {}
    ip_ports  = {}

    try:
        with open(log_file) as f:
            for line in f:
                if "[UFW BLOCK]" not in line:
                    continue
                src = re.search(r"SRC=([\d.]+)", line)
                dpt = re.search(r"DPT=(\d+)", line)
                if src:
                    ip = src.group(1)
                    if ip.startswith(("10.","192.168.","172.","127.")):
                        continue
                    ip_counts[ip] = ip_counts.get(ip,0)+1
                    if dpt:
                        if ip not in ip_ports: ip_ports[ip] = set()
                        ip_ports[ip].add(dpt.group(1))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    db = get_db()
    already_blocked = {r["ip_address"] for r in db.execute(
        "SELECT ip_address FROM blocked_ips"
    ).fetchall()}

    PORT_NAMES = {
        "22":"SSH","80":"HTTP","443":"HTTPS","3306":"MySQL",
        "5432":"PostgreSQL","23":"Telnet","21":"FTP","3389":"RDP"
    }

    suggestions = []
    for ip, count in sorted(ip_counts.items(), key=lambda x:x[1], reverse=True)[:20]:
        if count < threshold or ip in already_blocked:
            continue
        ports      = list(ip_ports.get(ip, set()))
        port_names = [PORT_NAMES.get(p,p) for p in ports[:4]]
        is_scanner = len(ports) > 20
        suggestions.append({
            "ip":           ip,
            "count":        count,
            "ports":        port_names,
            "unique_ports": len(ports),
            "reason":       (
                f"Port scanner — probed {len(ports)} ports" if is_scanner else
                f"Repeat attacker — {count} blocked attempts on {', '.join(port_names)}"
            ),
            "urgency": "HIGH" if count>200 or is_scanner else "MEDIUM"
        })

    return jsonify({"suggestions": suggestions, "total": len(suggestions)})
@app.route("/api/simulate", methods=["POST"])
@require_login
def api_simulate_rule():
    """
    Simulate a firewall rule without applying it.
    Shows what the rule would do and any conflicts.
    """
    err = check_csrf()
    if err: return err
    data = request.get_json(force=True)

    try:
        action = validate_action(data.get("action","allow"))
        port   = validate_port(data.get("port",""))
        proto  = data.get("protocol","tcp")
        src    = validate_ip(data.get("from","any") or "any")
    except ValueError as e:
        return jsonify({"success":False,"message":str(e)}), 400

    ok, numbered = run_ufw(["status", "numbered"])
    rule_text = f"{action} in {port}/{proto} from {src}"
    conflicts  = []
    warnings   = []
    impact     = []

    # Check for conflicts
    lines = numbered.splitlines()
    for line in lines:
        if port in line:
            if "DENY" in line and action=="allow":
                conflicts.append(f"Existing DENY rule for port {port} may override this ALLOW")
            if "ALLOW" in line and action=="deny":
                conflicts.append(f"Existing ALLOW rule for port {port} — new DENY will block those connections")
            if "LIMIT" in line and port=="22":
                warnings.append("Existing LIMIT rule on SSH — adding ALLOW may reduce brute-force protection")

    # Security impact assessment
    PORT_RISKS = {
        "21":"FTP is unencrypted — use SFTP (port 22) instead",
        "23":"Telnet sends credentials in plaintext — use SSH",
        "3306":"Opening MySQL to internet is a security risk — restrict to specific IPs",
        "5432":"Opening PostgreSQL to internet is a security risk",
        "3389":"RDP is frequently targeted by ransomware attacks",
        "6379":"Redis has no auth by default — do not expose publicly",
    }

    if action in ("allow","limit"):
        if port in PORT_RISKS:
            warnings.append(PORT_RISKS[port])
        if src == "any":
            impact.append(f"This rule allows {port}/{proto} connections from ANY IP address worldwide")
        else:
            impact.append(f"This rule allows {port}/{proto} connections only from {src}")
        if proto == "tcp":
            impact.append("TCP protocol — connection-oriented, used for SSH/HTTP/HTTPS/databases")
        elif proto == "udp":
            impact.append("UDP protocol — connectionless, used for DNS/VoIP/streaming")
    elif action == "deny":
        impact.append(f"This rule silently drops {port}/{proto} packets — attacker gets no response")
        impact.append("DENY is preferred over REJECT — does not reveal that the port exists")
    elif action == "reject":
        impact.append(f"This rule rejects {port}/{proto} packets — sends error back to sender")
        impact.append("Consider DENY instead — REJECT reveals that the port exists")

    # UFW command preview
    args = [action]
    if src != "any":
        args += ["from", src, "to", "any", "port", port]
        if proto != "any": args += ["proto", proto]
    else:
        args.append(port if proto=="any" else f"{port}/{proto}")
    ufw_command = "sudo ufw " + " ".join(str(a) for a in args)

    return jsonify({
        "success":     True,
        "rule_text":   rule_text,
        "ufw_command": ufw_command,
        "conflicts":   conflicts,
        "warnings":    warnings,
        "impact":      impact,
        "safe_to_apply": len(conflicts) == 0
    })
@app.route("/api/intrusion/detect")
@require_login
def api_intrusion_detect():
    """Detect intrusion patterns: port scan, SYN flood, brute force."""
    log_file = "/var/log/ufw.log"
    ip_data  = {}

    try:
        with open(log_file) as f:
            lines = f.readlines()[-5000:]
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    for line in lines:
        if "[UFW BLOCK]" not in line:
            continue
        src   = re.search(r"SRC=([\d.]+)",  line)
        dpt   = re.search(r"DPT=(\d+)",     line)
        proto = re.search(r"PROTO=(\w+)",   line)
        flags = re.search(r"(SYN|ACK|RST|FIN|PSH)", line)
        ts    = re.match(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})", line)

        if not src:
            continue
        ip = src.group(1)
        if ip.startswith(("10.","192.168.","172.","127.")):
            continue

        if ip not in ip_data:
            ip_data[ip] = {"count":0,"ports":set(),"times":[],"flags":[],"protocols":set()}

        ip_data[ip]["count"] += 1
        if dpt:   ip_data[ip]["ports"].add(dpt.group(1))
        if proto: ip_data[ip]["protocols"].add(proto.group(1))
        if flags: ip_data[ip]["flags"].append(flags.group(1))
        if ts:    ip_data[ip]["times"].append(ts.group(2))

    detections = []
    for ip, d in ip_data.items():
        count   = d["count"]
        ports   = d["ports"]
        flags   = d["flags"]
        times   = sorted(d["times"])

        # PORT SCAN — many different ports
        if len(ports) >= 20:
            detections.append({
                "ip":         ip,
                "type":       "PORT_SCAN",
                "severity":   "HIGH",
                "icon":       "🔍",
                "detail":     f"Probed {len(ports)} different ports",
                "evidence":   f"Ports: {', '.join(list(ports)[:8])}{'...' if len(ports)>8 else ''}",
                "count":      count
            })
            continue

        # SSH BRUTE FORCE
        if "22" in ports and count >= 10:
            syn_count = flags.count("SYN")
            detections.append({
                "ip":       ip,
                "type":     "SSH_BRUTE_FORCE",
                "severity": "HIGH",
                "icon":     "🔑",
                "detail":   f"{count} SSH login attempts blocked",
                "evidence": f"SYN packets: {syn_count}, Target: port 22 (SSH)",
                "count":    count
            })
            continue

        # SYN FLOOD — many SYN flags rapidly
        syn_only = [f for f in flags if f=="SYN"]
        if len(syn_only) >= 20:
            detections.append({
                "ip":       ip,
                "type":     "SYN_FLOOD",
                "severity": "HIGH",
                "icon":     "🌊",
                "detail":   f"{len(syn_only)} SYN packets — possible DoS attack",
                "evidence": f"Total blocks: {count}, SYN ratio: {round(len(syn_only)/count*100)}%",
                "count":    count
            })
            continue

        # REPEATED ATTACK
        if count >= 30:
            detections.append({
                "ip":       ip,
                "type":     "REPEATED_ATTACK",
                "severity": "MEDIUM",
                "icon":     "🔄",
                "detail":   f"{count} blocked attempts — persistent attacker",
                "evidence": f"Ports: {', '.join(list(ports)[:4])}",
                "count":    count
            })

    detections.sort(key=lambda x:(-x["count"], x["severity"]))

    return jsonify({
        "detections":  detections,
        "total":       len(detections),
        "high":        sum(1 for d in detections if d["severity"]=="HIGH"),
        "medium":      sum(1 for d in detections if d["severity"]=="MEDIUM"),
        "ips_analyzed": len(ip_data)
    })
@app.route("/api/live/stats")
@require_login
def api_live_stats():
    """Live system stats — packets/sec, blocked/sec, CPU, memory."""
    import subprocess as sp
    stats = {}

    # CPU usage
    try:
        r = sp.run(["top","-bn1"], capture_output=True, text=True, timeout=5)
        cpu_match = re.search(r"Cpu\(s\):\s*([\d.]+)\s*us", r.stdout)
        stats["cpu"] = float(cpu_match.group(1)) if cpu_match else 0
    except Exception:
        try:
            with open("/proc/stat") as f:
                line = f.readline()
            vals = list(map(int, line.split()[1:]))
            idle = vals[3]
            total = sum(vals)
            stats["cpu"] = round((1 - idle/total) * 100, 1) if total else 0
        except Exception:
            stats["cpu"] = 0

    # Memory usage
    try:
        with open("/proc/meminfo") as f:
            lines = f.readlines()
        mem = {}
        for line in lines:
            key, val = line.split(":")
            mem[key.strip()] = int(val.strip().split()[0])
        total_mb = mem.get("MemTotal",1) / 1024
        avail_mb = mem.get("MemAvailable",0) / 1024
        used_mb  = total_mb - avail_mb
        stats["memory_used_mb"]  = round(used_mb, 0)
        stats["memory_total_mb"] = round(total_mb, 0)
        stats["memory_pct"]      = round(used_mb / total_mb * 100, 1) if total_mb else 0
    except Exception:
        stats["memory_used_mb"] = 0
        stats["memory_total_mb"] = 0
        stats["memory_pct"] = 0

    # Last 60 seconds of UFW log — blocks/allows per second
    log_file    = "/var/log/ufw.log"
    block_count = 0
    allow_count = 0

    try:
        with open(log_file) as f:
            recent = f.readlines()[-200:]
        now_str = datetime.now().strftime("%Y-%m-%d")
        for line in recent:
            if now_str not in line:
                continue
            if "[UFW BLOCK]" in line: block_count += 1
            elif "[UFW ALLOW]" in line: allow_count += 1
    except Exception:
        pass

    # UFW status
    ok, out = run_ufw(["status"])
    stats["firewall_active"] = "active" in out.lower()
    stats["blocks_today"]    = block_count
    stats["allows_today"]    = allow_count
    stats["timestamp"]       = datetime.now().strftime("%H:%M:%S")

    return jsonify(stats)
# ============================================================
#  WEBSOCKET REAL-TIME LOG STREAMING
# ============================================================
from flask_socketio import SocketIO, emit, disconnect

socketio = SocketIO(app, cors_allowed_origins="*", async_mode="eventlet")

import eventlet
import eventlet.queue

log_clients = set()

def tail_ufw_log():
    """Background task — tail /var/log/ufw.log and emit to all clients."""
    log_file = "/var/log/ufw.log"
    try:
        with open(log_file, "r") as f:
            f.seek(0, 2)  # Go to end of file
            while True:
                line = f.readline()
                if line:
                    line = line.strip()
                    if not line:
                        eventlet.sleep(0.1)
                        continue
                    # Parse line
                    entry = {
                        "raw":    line,
                        "action": "INFO",
                        "src":    "",
                        "dst":    "",
                        "proto":  "",
                        "dpt":    "",
                        "time":   ""
                    }
                    ts = re.match(
                        r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})", line
                    )
                    if ts:
                        entry["time"] = ts.group(1) + " " + ts.group(2)
                    if "[UFW BLOCK]" in line:   entry["action"] = "BLOCK"
                    elif "[UFW ALLOW]" in line: entry["action"] = "ALLOW"
                    elif "[UFW LIMIT]" in line: entry["action"] = "LIMIT"
                    for field, key in [
                        ("SRC=","src"),("DST=","dst"),
                        ("PROTO=","proto"),("DPT=","dpt")
                    ]:
                        m = re.search(field + r"([\w.:]+)", line)
                        if m: entry[key] = m.group(1)

                    # Emit to all connected clients
                    socketio.emit("log_entry", entry, namespace="/logs")
                else:
                    eventlet.sleep(0.5)
    except Exception as e:
        audit_log.error(f"Log tail error: {e}")


@socketio.on("connect", namespace="/logs")
def on_log_connect():
    if "user_id" not in session:
        disconnect()
        return
    log_clients.add(request.sid)
    emit("connected", {"message": "Live log stream connected"})
    # Start tail in background if not already running
    socketio.start_background_task(tail_ufw_log)


@socketio.on("disconnect", namespace="/logs")
def on_log_disconnect():
    log_clients.discard(request.sid)
# ============================================================
#  ML ANOMALY DETECTION
# ============================================================
@app.route("/api/ml/anomaly")
@require_login
def api_ml_anomaly():
    """
    Use Isolation Forest (sklearn) to detect anomalous
    traffic spikes in UFW logs.
    No training data needed — unsupervised learning.
    """
    try:
        import numpy as np
        from sklearn.ensemble import IsolationForest
    except ImportError:
        return jsonify({
            "error": "scikit-learn not installed. Run: pip install numpy scikit-learn"
        }), 500

    log_file = "/var/log/ufw.log"
    hourly   = {}  # hour -> block count

    try:
        with open(log_file) as f:
            for line in f:
                if "[UFW BLOCK]" not in line:
                    continue
                ts = re.match(
                    r"^(\d{4}-\d{2}-\d{2})T(\d{2}):", line
                )
                if ts:
                    key = ts.group(1) + "T" + ts.group(2)
                    hourly[key] = hourly.get(key, 0) + 1
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    if len(hourly) < 10:
        return jsonify({
            "error": "Not enough data — need at least 10 hours of log data",
            "hours_available": len(hourly)
        })

    # Prepare data
    sorted_hours  = sorted(hourly.items())
    hours         = [h[0] for h in sorted_hours]
    counts        = [h[1] for h in sorted_hours]

    X = np.array(counts).reshape(-1, 1)

    # Train Isolation Forest
    model = IsolationForest(
        contamination=0.1,  # expect 10% anomalies
        random_state=42,
        n_estimators=100
    )
    labels = model.fit_predict(X)  # -1 = anomaly, 1 = normal
    scores = model.score_samples(X)

    # Build results
    anomalies = []
    normal    = []

    for i, (hour, count) in enumerate(sorted_hours):
        is_anomaly = labels[i] == -1
        entry = {
            "hour":       hour,
            "count":      count,
            "anomaly":    is_anomaly,
            "score":      round(float(scores[i]), 4),
            "severity":   (
                "CRITICAL" if is_anomaly and count > np.mean(counts)*3 else
                "HIGH"     if is_anomaly and count > np.mean(counts)*2 else
                "MEDIUM"   if is_anomaly else
                "NORMAL"
            )
        }
        if is_anomaly:
            anomalies.append(entry)
        else:
            normal.append(entry)

    mean_count  = round(float(np.mean(counts)), 1)
    std_count   = round(float(np.std(counts)),  1)
    max_count   = max(counts)
    max_hour    = hours[counts.index(max_count)]

    return jsonify({
        "total_hours":    len(hours),
        "anomalies":      sorted(anomalies, key=lambda x:x["count"], reverse=True),
        "total_anomalies": len(anomalies),
        "normal_hours":   len(normal),
        "stats": {
            "mean_blocks_per_hour": mean_count,
            "std_deviation":        std_count,
            "max_blocks":           max_count,
            "max_hour":             max_hour,
            "anomaly_threshold":    round(mean_count + 2*std_count, 1)
        },
        "timeline": [
            {"hour":h, "count":c, "anomaly": labels[i]==-1}
            for i,(h,c) in enumerate(sorted_hours)
        ]
    })
@app.route("/static/sw.js")
def service_worker():
    return app.send_static_file("sw.js"), 200, {
        "Content-Type": "application/javascript",
        "Service-Worker-Allowed": "/"
    }
# ============================================================
#  SIEM INTEGRATION
# ============================================================

@app.route("/api/siem/splunk", methods=["GET"])
@require_login
def api_siem_splunk():
    """
    Export UFW events in Splunk HEC (HTTP Event Collector) format.
    Configure Splunk to poll this endpoint.
    """
    db    = get_db()
    limit = min(int(request.args.get("limit", 100)), 1000)
    since = request.args.get("since", "")

    query = "SELECT rh.*, u.username FROM rule_history rh LEFT JOIN users u ON u.id=rh.user_id ORDER BY rh.created_at DESC LIMIT ?"
    rows  = db.execute(query, (limit,)).fetchall()

    # Splunk HEC format
    events = []
    for r in rows:
        events.append({
            "time":       r["created_at"],
            "sourcetype": "ufw_sentinel",
            "source":     "ufw-sentinel",
            "index":      "security",
            "event": {
                "action":     r["action"],
                "rule":       r["rule_text"],
                "port":       r["port"],
                "protocol":   r["protocol"],
                "direction":  r["direction"],
                "ufw_action": r["ufw_action"],
                "status":     r["status"],
                "username":   r["username"],
                "timestamp":  r["created_at"]
            }
        })

    return jsonify({
        "format":  "splunk_hec",
        "count":   len(events),
        "events":  events
    })


@app.route("/api/siem/elastic", methods=["GET"])
@require_login
def api_siem_elastic():
    """
    Export UFW log data in Elasticsearch bulk index format.
    Use with Logstash or direct ES bulk API.
    """
    log_file = "/var/log/ufw.log"
    limit    = min(int(request.args.get("limit", 500)), 2000)
    docs     = []

    try:
        with open(log_file) as f:
            lines = f.readlines()[-limit:]
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    for line in lines:
        line = line.strip()
        if "[UFW BLOCK]" not in line and "[UFW ALLOW]" not in line:
            continue
        entry = {
            "@timestamp": "",
            "action":     "INFO",
            "src_ip":     "",
            "dst_ip":     "",
            "protocol":   "",
            "dst_port":   "",
            "src_port":   "",
            "host":       "ufw-sentinel",
            "log_type":   "firewall"
        }
        ts = re.match(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})", line)
        if ts:
            entry["@timestamp"] = ts.group(1) + "T" + ts.group(2) + "Z"
        if "[UFW BLOCK]" in line:   entry["action"] = "BLOCK"
        elif "[UFW ALLOW]" in line: entry["action"] = "ALLOW"
        elif "[UFW LIMIT]" in line: entry["action"] = "LIMIT"
        for field, key in [("SRC=","src_ip"),("DST=","dst_ip"),
                            ("PROTO=","protocol"),("DPT=","dst_port"),("SPT=","src_port")]:
            m = re.search(field + r"([\w.:]+)", line)
            if m: entry[key] = m.group(1)
        docs.append(entry)

    return jsonify({
        "format": "elasticsearch",
        "index":  "ufw-sentinel-logs",
        "count":  len(docs),
        "docs":   docs
    })


@app.route("/api/siem/grafana", methods=["GET"])
@require_login
def api_siem_grafana():
    """
    Grafana SimpleJSON datasource format.
    Install Grafana SimpleJSON plugin and point to this endpoint.
    """
    db = get_db()

    # Hourly block counts for last 24 hours
    hourly = {}
    log_file = "/var/log/ufw.log"
    try:
        with open(log_file) as f:
            for line in f:
                if "[UFW BLOCK]" not in line:
                    continue
                ts = re.match(r"^(\d{4}-\d{2}-\d{2})T(\d{2})", line)
                if ts:
                    key = ts.group(1) + "T" + ts.group(2) + ":00:00"
                    hourly[key] = hourly.get(key, 0) + 1
    except Exception:
        pass

    # Format for Grafana
    datapoints = [
        [count, int(datetime.fromisoformat(hour).timestamp() * 1000)]
        for hour, count in sorted(hourly.items())[-24:]
    ]

    return jsonify([{
        "target":     "UFW Blocks per Hour",
        "datapoints": datapoints
    }])


@app.route("/api/siem/webhook", methods=["POST"])
@require_admin
def api_siem_webhook():
    """
    Send firewall events to an external SIEM via webhook.
    Configure webhook URL in settings.
    """
    err = check_csrf()
    if err: return err

    webhook_url = get_setting("siem_webhook_url", "")
    if not webhook_url:
        return jsonify({
            "success": False,
            "message": "No webhook URL configured — add siem_webhook_url in Settings"
        }), 400

    import urllib.request

    db   = get_db()
    rows = db.execute(
        "SELECT * FROM rule_history ORDER BY created_at DESC LIMIT 50"
    ).fetchall()

    payload = json.dumps({
        "source":    "ufw-sentinel",
        "timestamp": datetime.now().isoformat(),
        "events":    [dict(r) for r in rows]
    }, default=str).encode()

    try:
        req = urllib.request.Request(
            webhook_url,
            data=payload,
            headers={
                "Content-Type":  "application/json",
                "User-Agent":    "UFW-Sentinel/1.0",
                "X-Source":      "ufw-sentinel"
            },
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            status = resp.status

        audit("SIEM_WEBHOOK", f"sent to {webhook_url}", "OK")
        return jsonify({"success": True, "message": f"Sent {len(rows)} events to SIEM webhook", "status": status})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500

# ============================================================
#  STARTUP
# ============================================================
if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        print("[UFW Sentinel] Creating database...")
        init_db()
        print("[UFW Sentinel] Database ready.")
    else:
        with app.app_context():
            init_db()
    # Start auto backup scheduler on launch
    start_backup_scheduler()   
    # Start auto block service
    start_auto_block()
    start_email_report_scheduler()

    print("[UFW Sentinel] Starting on http://127.0.0.1:5000")
    print("[UFW Sentinel] Login: admin / admin123")
    socketio.run(app, host="0.0.0.0", port=5000, debug=False)
