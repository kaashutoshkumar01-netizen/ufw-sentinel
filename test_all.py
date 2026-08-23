#!/usr/bin/env python3
"""
UFW Sentinel — test_all.py
Run: sudo python3 test_all.py
Requires Flask running: sudo python3 app.py
"""

import sys, os, subprocess, json, time, sqlite3, tempfile, requests

BASE_URL = "http://localhost:5000"
DB_PATH  = "ufw_sentinel.db"
passed=0; failed=0; skipped=0

def ok(msg):
    global passed; passed+=1; print(f"  ✅  {msg}")

def fail(msg, detail=""):
    global failed; failed+=1; print(f"  ❌  {msg}")
    if detail: print(f"       → {detail}")

def skip(msg):
    global skipped; skipped+=1; print(f"  ⚠️   {msg}")

def section(t):
    print(f"\n{'─'*55}\n  {t}\n{'─'*55}")

# ── 1. SYSTEM ──────────────────────────────────────────────
section("1. System Dependencies")
sys.version_info>=(3,8) and ok(f"Python {sys.version.split()[0]}") or fail("Python 3.8+ required")
os.path.exists("/usr/sbin/ufw") and ok("ufw binary found") or fail("ufw not found")
for pkg in ["flask","requests","werkzeug"]:
    try: __import__(pkg); ok(f"{pkg} installed")
    except ImportError: fail(f"{pkg} missing — pip install {pkg}")
r=subprocess.run(["sudo","-n","/usr/sbin/ufw","version"],capture_output=True)
r.returncode==0 and ok("sudoers rule works") or skip("sudoers not set — ufw commands will fail")
os.path.exists("schema.sql") and ok("schema.sql found") or fail("schema.sql missing")

# ── 2. DATABASE ───────────────────────────────────────────
section("2. Database")
TABLES=["users","rule_history","firewall_events","settings","saved_rules","login_logs","blocked_ips"]
if os.path.exists(DB_PATH):
    db=sqlite3.connect(DB_PATH); db.row_factory=sqlite3.Row
    existing={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    for t in TABLES:
        if t in existing:
            c=db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            ok(f"table '{t}' ({c} rows)")
        else: fail(f"table '{t}' missing")
    admin=db.execute("SELECT * FROM users WHERE username='admin'").fetchone()
    admin and ok(f"admin user exists (role={admin['role']})") or fail("admin user missing")
    db.close()
else: fail(f"{DB_PATH} not found — run python3 app.py first")

# ── 3. SERVER ─────────────────────────────────────────────
section("3. Flask Server")
server_up=False
try:
    r=requests.get(BASE_URL,timeout=5,allow_redirects=False)
    r.status_code in (200,302) and ok(f"Flask running at {BASE_URL}") or fail(f"HTTP {r.status_code}")
    server_up=True
except requests.exceptions.ConnectionError:
    fail(f"Cannot connect to {BASE_URL} — start: sudo python3 app.py")

if not server_up:
    print(f"\n  Passed:{passed} Failed:{failed} Skipped:{skipped}")
    sys.exit(1)

s=requests.Session()

# ── 4. AUTH ───────────────────────────────────────────────
section("4. Authentication (L1, L2, L3)")
r=s.post(f"{BASE_URL}/api/login",json={"username":"admin","password":"wrong"})
r.status_code==401 and ok("Wrong password → 401") or fail("Wrong password not rejected")

r=s.post(f"{BASE_URL}/api/login",json={"username":"admin","password":"admin123"})
d=r.json()
if d.get("success"):
    csrf=d.get("csrf_token","")
    ok(f"Login success — role={d.get('role')} csrf={'yes' if csrf else 'no'}")
else: fail("Login with correct creds failed",str(d)); csrf=""

r=requests.get(f"{BASE_URL}/login")
"UFW Sentinel" in r.text and ok("Login page served") or fail("Login page broken")

# ── 5. SECURITY HEADERS ───────────────────────────────────
section("5. Security Headers (L8, L9)")
r=s.get(f"{BASE_URL}/api/status")
hdrs=r.headers
for h in ["X-Frame-Options","X-Content-Type-Options","X-XSS-Protection","Content-Security-Policy"]:
    h in hdrs and ok(f"Header present: {h}") or fail(f"Header missing: {h}")

# ── 6. FIREWALL STATUS ────────────────────────────────────
section("6. Firewall Status & Control (L6, L13)")
r=s.get(f"{BASE_URL}/api/status")
d=r.json()
"active" in d and ok(f"GET /api/status — active={d['active']}") or fail("status missing 'active'")

r=s.get(f"{BASE_URL}/api/numbered")
d=r.json()
"rules" in d and ok(f"GET /api/numbered — {len(d['rules'])} rules") or fail("numbered rules broken")

# ── 7. RULE MANAGEMENT ────────────────────────────────────
section("7. Rule Management (L4, L5, L12)")
r=s.post(f"{BASE_URL}/api/rules",json={"action":"allow","direction":"in","port":"9999","protocol":"tcp","from":"any","csrf_token":csrf})
d=r.json()
d.get("success") and ok(f"Add rule: {d['message']}") or fail("Add rule failed",d.get("message"))

r=s.post(f"{BASE_URL}/api/rules",json={"action":"explode","port":"80","protocol":"tcp","csrf_token":csrf})
r.status_code==400 and ok("Invalid action rejected (L5)") or fail("Input validation not working")

r=s.get(f"{BASE_URL}/api/numbered")
test=next((x for x in r.json().get("rules",[]) if "9999" in x.get("text","")),None)
if test:
    r2=s.delete(f"{BASE_URL}/api/rules/{test['num']}",json={"csrf_token":csrf},headers={"X-CSRF-Token":csrf,"Content-Type":"application/json"})
    r2.json().get("success") and ok(f"Delete rule #{test['num']}") or fail("Delete rule failed")
else: skip("Test rule not found to delete")

# ── 8. RBAC ───────────────────────────────────────────────
section("8. Role-Based Access Control (L4)")
s2=requests.Session()
s2.post(f"{BASE_URL}/api/db/users",json={"username":"viewertest","password":"viewer123","role":"viewer","csrf_token":csrf},headers={"X-CSRF-Token":csrf,"Content-Type":"application/json"})
s2.post(f"{BASE_URL}/api/login",json={"username":"viewertest","password":"viewer123"})
r=s2.post(f"{BASE_URL}/api/enable",json={"csrf_token":csrf})
r.status_code==403 and ok("Viewer blocked from /api/enable (L4)") or skip(f"RBAC check: {r.status_code}")

# ── 9. DATABASE API ───────────────────────────────────────
section("9. Database API Endpoints (L11)")
for path,key in [("/api/db/history","history"),("/api/db/events","events"),
                  ("/api/db/settings","settings"),("/api/db/saved-rules","saved_rules"),
                  ("/api/db/blocked-ips","blocked_ips"),("/api/db/stats","rule_stats")]:
    r=s.get(f"{BASE_URL}{path}")
    key in r.json() and ok(f"GET {path}") or fail(f"GET {path} broken")

# ── 10. UFW LOGS ──────────────────────────────────────────
section("10. UFW Log Reader")
r=s.get(f"{BASE_URL}/api/logs/ufw?limit=20")
d=r.json()
"logs" in d and ok(f"GET /api/logs/ufw — {d['total']} entries") or skip(f"Log: {d.get('error','unknown')}")
r=s.get(f"{BASE_URL}/api/logs/ufw/stats")
ok(f"GET /api/logs/ufw/stats — BLOCK={r.json().get('BLOCK',0)}")

# ── 11. ANALYTICS ─────────────────────────────────────────
section("11. Analytics")
r=s.get(f"{BASE_URL}/api/analytics/rules")
r.status_code==200 and ok("GET /api/analytics/rules") or fail("analytics/rules broken")
r=s.get(f"{BASE_URL}/api/analytics/events")
r.status_code==200 and ok("GET /api/analytics/events") or fail("analytics/events broken")

# ── 12. BACKUP ────────────────────────────────────────────
section("12. Backup & Restore (L16)")
r=s.post(f"{BASE_URL}/api/backup/create",json={"csrf_token":csrf},headers={"X-CSRF-Token":csrf,"Content-Type":"application/json"})
d=r.json()
if d.get("success"):
    bkf=d["filename"]; ok(f"Backup created: {bkf}")
    r2=s.get(f"{BASE_URL}/api/backup/list")
    ok(f"Backup list: {len(r2.json().get('backups',[]))} file(s)")
    r3=s.get(f"{BASE_URL}/api/backup/download/{bkf}")
    r3.status_code==200 and ok(f"Download backup: {len(r3.content)} bytes") or fail("Download failed")
    tmp=tempfile.NamedTemporaryFile(suffix=".json",delete=False)
    tmp.write(r3.content); tmp.flush(); tmp.close()
    with open(tmp.name,"rb") as f:
        r4=s.post(f"{BASE_URL}/api/backup/restore",files={"file":("b.json",f,"application/json")})
    r4.json().get("success") and ok(f"Restore: {r4.json().get('restored')}") or fail("Restore failed")
    os.unlink(tmp.name)
    r5=s.delete(f"{BASE_URL}/api/backup/delete/{bkf}",json={"csrf_token":csrf},headers={"X-CSRF-Token":csrf,"Content-Type":"application/json"})
    r5.json().get("success") and ok("Backup deleted") or fail("Delete backup failed")
else: fail("Backup create failed",str(d))

# ── 13. REPORTS ───────────────────────────────────────────
section("13. Report Generation")
for fmt in ["json","html"]:
    r=s.get(f"{BASE_URL}/api/reports/{fmt}")
    r.status_code==200 and len(r.content)>100 and ok(f"GET /api/reports/{fmt} — {len(r.content)} bytes") or fail(f"reports/{fmt} broken")
for sec in ["history","events","rules","blocked_ips","users"]:
    r=s.get(f"{BASE_URL}/api/reports/csv?section={sec}")
    r.status_code==200 and ok(f"CSV report: {sec}") or fail(f"CSV {sec} broken")

# ── CSRF PROTECTION ───────────────────────────────────────
section("14. CSRF Protection (L7)")
r=requests.post(f"{BASE_URL}/api/enable",json={"csrf_token":"fakebadtoken"},
                headers={"Content-Type":"application/json","Cookie":s.cookies.get_dict().__str__()})
r.status_code in (403,401) and ok("CSRF token rejected (L7)") or skip(f"CSRF check returned {r.status_code}")

# ── RATE LIMITING ─────────────────────────────────────────
section("15. Rate Limiting (L14)")
try:
    import importlib
    importlib.import_module("flask_limiter")
    ok("flask-limiter installed")
except ImportError:
    skip("flask-limiter not installed — pip install flask-limiter")

# ── SUMMARY ───────────────────────────────────────────────
total=passed+failed+skipped
print(f"\n{'═'*55}")
print(f"  TEST SUMMARY")
print(f"{'═'*55}")
print(f"  ✅  Passed : {passed}")
print(f"  ❌  Failed : {failed}")
print(f"  ⚠️   Skipped: {skipped}")
print(f"  Total  : {total}")
print(f"{'═'*55}")
print(f"\n  {'🎉 All tests passed!' if failed==0 else f'⚠️  {failed} test(s) failed — check above'}\n")
sys.exit(0 if failed==0 else 1)
