/* ============================================================
   UFW Sentinel — app.js
   Core JS: status, rules, toggle, tab switching
   ============================================================ */

let rules     = [];
let fwActive  = false;
let csrfToken = localStorage.getItem('csrf_token') || '';

/* ---------- HELPERS ---------- */
function pad(n) { return String(n).padStart(2,'0'); }

function showToast(msg, type='ok') {
  const el = document.getElementById('toastEl');
  el.textContent = msg;
  el.className = `toast show ${type}`;
  clearTimeout(el._t);
  el._t = setTimeout(() => el.className='toast', 2800);
}

function fetchCSRF() {
  return fetch('/api/csrf-token')
    .then(r => r.json())
    .then(d => { csrfToken = d.csrf_token; localStorage.setItem('csrf_token', csrfToken); });
}

function authHeaders() {
  return { 'Content-Type':'application/json', 'X-CSRF-Token': csrfToken };
}

/* ---------- TAB SWITCHING ---------- */
function showTab(name, btn) {
  document.querySelectorAll('.tab-page').forEach(p => p.classList.remove('active'));
  document.getElementById('tab-'+name).classList.add('active');
  document.querySelectorAll('.sb-item').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  if (name === 'logs')      loadUFWLogs();
  if (name === 'analytics') loadAnalytics();
  if (name === 'backup')    loadBackupList();
  if (name === 'reports')   loadReportList();
}

/* ---------- FIREWALL STATUS ---------- */
async function refreshStatus() {
  
  try {
    const res  = await fetch('/api/status');
    if (res.status === 401) { window.location.href='/login'; return; }
    const data = await res.json();
    if (data.error) { showToast('Error: '+data.error,'err'); return; }

    fwActive = data.active;

    const badge    = document.getElementById('fwBadge');
    const badgeTxt = document.getElementById('fwBadgeText');
    const pulse    = document.getElementById('pulseDot');
    badge.className      = 'fw-badge'+(fwActive?'':' off');
    badgeTxt.textContent = fwActive?'ACTIVE':'INACTIVE';
    pulse.style.background = fwActive?'var(--green)':'var(--red)';
    pulse.style.animation  = fwActive?'pulse 2s infinite':'none';

    const sw  = document.getElementById('fwSwitch');
    const lbl = document.getElementById('switchLabel');
    if (sw)  sw.checked      = fwActive;
    if (lbl) { lbl.textContent=fwActive?'ON':'OFF'; lbl.style.color=fwActive?'var(--green)':'var(--red)'; }

    const cardState = document.getElementById('cardState');
    if (cardState) { cardState.textContent=fwActive?'ACTIVE':'INACTIVE'; cardState.className='stat-value '+(fwActive?'green':'red'); }

    const cp = document.getElementById('cardPolicy');
    const cl = document.getElementById('cardLogging');
    if (cp) cp.textContent = data.default  || 'DENY';
    if (cl) cl.textContent = data.logging  || 'LOW';

  } catch (e) { showToast('Cannot reach backend','err'); }
}

/* ---------- TOGGLE FIREWALL ---------- */
async function toggleFirewall(el) {
  const url = el.checked ? '/api/enable' : '/api/disable';
  try {
    const res  = await fetch(url, { method:'POST', headers: authHeaders(), body: JSON.stringify({csrf_token:csrfToken}) });
    if (res.status===401) { window.location.href='/login'; return; }
    const data = await res.json();
    showToast(data.message, data.success?'ok':'err');
    await refreshStatus();
  } catch(e) {
    showToast('Failed to toggle firewall','err');
    el.checked = !el.checked;
  }
}

/* ---------- LOAD RULES ---------- */
async function loadRules() {
  try {
    const res  = await fetch('/api/numbered');
    if (res.status===401) { window.location.href='/login'; return; }
    const data = await res.json();
    if (data.error) return;

    rules = (data.rules||[]).map(r => {
      const text   = r.text||'';
      const proto  = text.includes('tcp')?'tcp':text.includes('udp')?'udp':'any';
      const action = text.toLowerCase().includes('allow')?'allow':
                     text.toLowerCase().includes('deny')?'deny':
                     text.toLowerCase().includes('limit')?'limit':'allow';
      const dir    = text.toLowerCase().includes('out')?'out':'in';
      const pm     = text.match(/(\d+(?::\d+)?)/);
      const port   = pm ? pm[1] : '—';
      const fm     = text.match(/from\s+([\d./]+)/i);
      const from   = fm ? fm[1] : 'any';
      return { id:r.num, port, proto, action, from, dir };
    });
    renderRules();
  } catch(e) { showToast('Cannot load rules','err'); }
}

/* ---------- RENDER RULES ---------- */
function renderRules() {
  const count = rules.length;
  const sc    = document.getElementById('sbRuleCount');
  const cr    = document.getElementById('cardRules');
  const drt   = document.getElementById('dashRuleTag');
  const rt    = document.getElementById('rulesTag');
  if (sc)  sc.textContent  = count;
  if (cr)  cr.textContent  = count;
  if (drt) drt.textContent = count+' rule'+(count!==1?'s':'');
  if (rt)  rt.textContent  = count+' rule'+(count!==1?'s':'');

  const emptyFull   = `<tr class="empty-row"><td colspan="7">No rules yet.</td></tr>`;
  const emptyShort  = `<tr class="empty-row"><td colspan="6">No rules configured.</td></tr>`;

  const db = document.getElementById('dashRulesBody');
  const nb = document.getElementById('numberedRulesBody');

  if (count===0) {
    if (db) db.innerHTML = emptyFull;
    if (nb) nb.innerHTML = emptyShort;
    return;
  }

  if (db) db.innerHTML = rules.map(r=>`
    <tr>
      <td style="color:var(--dim)">${r.id}</td>
      <td style="color:var(--text);font-weight:600">${r.port}</td>
      <td><span class="tag tag-${r.proto}">${r.proto}</span></td>
      <td><span class="tag tag-${r.action}">${r.action}</span></td>
      <td style="color:var(--muted)">${r.from}</td>
      <td style="color:var(--dim)">${r.dir}</td>
      <td><button class="del-btn" onclick="deleteRule(${r.id})">rm</button></td>
    </tr>`).join('');

  if (nb) nb.innerHTML = rules.map(r=>`
    <tr>
      <td style="color:var(--dim)">${r.id}</td>
      <td style="color:var(--text);font-weight:600">${r.port}</td>
      <td><span class="tag tag-${r.proto}">${r.proto}</span></td>
      <td><span class="tag tag-${r.action}">${r.action}</span></td>
      <td style="color:var(--muted)">${r.from}</td>
      <td><button class="del-btn" onclick="deleteRule(${r.id})">rm</button></td>
    </tr>`).join('');
}

/* ---------- ADD RULE ---------- */
async function addRule() {
  const port = document.getElementById('f_port').value.trim();
  if (!port) { showToast('Port is required','err'); return; }

  const payload = {
    action:    document.getElementById('f_action').value,
    direction: document.getElementById('f_dir').value,
    port,
    protocol:  document.getElementById('f_proto').value,
    from:      document.getElementById('f_from').value.trim()||'any',
    csrf_token: csrfToken
  };

  try {
    const res  = await fetch('/api/rules', { method:'POST', headers:authHeaders(), body:JSON.stringify(payload) });
    if (res.status===401) { window.location.href='/login'; return; }
    const data = await res.json();
    showToast(data.message, data.success?'ok':'err');
    if (data.success) {
      document.getElementById('f_port').value='';
      document.getElementById('f_from').value='';
      await loadRules();
    }
  } catch(e) { showToast('Failed to add rule','err'); }
}

/* ---------- DELETE RULE ---------- */
async function deleteRule(num) {
  if (!confirm(`Delete rule #${num}?`)) return;
  try {
    const res  = await fetch(`/api/rules/${num}`, { method:'DELETE', headers:authHeaders(), body:JSON.stringify({csrf_token:csrfToken}) });
    if (res.status===401) { window.location.href='/login'; return; }
    const data = await res.json();
    showToast(data.message, data.success?'ok':'err');
    if (data.success) await loadRules();
  } catch(e) { showToast('Failed to delete rule','err'); }
}

/* ---------- APP PROFILES ---------- */
async function loadProfile(name, profileRules) {
  if (!confirm(`Apply ${name} profile? This will add ${profileRules.length} rule(s) to UFW.`)) return;

  let success = 0;
  let failed  = 0;

  for (const r of profileRules) {
    try {
      const res  = await fetch('/api/rules', {
        method:  'POST',
        headers: authHeaders(),
        body:    JSON.stringify({
          action:    r.action,
          direction: r.dir,
          port:      r.port,
          protocol:  r.proto,
          from:      r.from,
          csrf_token: csrfToken
        })
      });
      const data = await res.json();
      if (data.success) success++;
      else failed++;
    } catch(e) {
      failed++;
    }
  }

  if (success > 0) {
    showToast(`${name} profile applied — ${success} rule(s) added`, 'ok');
    await loadRules();
    await refreshStatus();
  }
  if (failed > 0) {
    showToast(`${failed} rule(s) failed — check if logged in as admin`, 'err');
  }
}

/* ---------- LOGOUT ---------- */
async function logout() {
  await fetch('/api/logout', { method:'POST', headers:authHeaders(), body:JSON.stringify({csrf_token:csrfToken}) });
  localStorage.removeItem('csrf_token');
  window.location.href='/login';
}

/* ---------- BOOT ---------- */
(async function init() {
  await fetchCSRF();
  const user = document.getElementById('currentUser');
  if (user) {
    const s = await fetch('/api/db/stats').then(r=>r.json()).catch(()=>({}));
  }
  await refreshStatus();
  await loadRules();
  setInterval(() => { refreshStatus(); loadRules(); }, 15000);
})();

/* ============================================================
   ACCOUNT SETTINGS
   ============================================================ */

/* Change Password */
async function changePassword() {
  const current = document.getElementById('cp_current').value;
  const newpw   = document.getElementById('cp_new').value;
  const confirm = document.getElementById('cp_confirm').value;
  const msg     = document.getElementById('cp_msg');

  msg.textContent = '';
  msg.style.color = '';

  if (!current || !newpw || !confirm) {
    msg.textContent = '❌ All fields are required.';
    msg.style.color = 'var(--red)';
    return;
  }
  if (newpw.length < 8) {
    msg.textContent = '❌ New password must be at least 8 characters.';
    msg.style.color = 'var(--red)';
    return;
  }
  if (newpw !== confirm) {
    msg.textContent = '❌ New passwords do not match.';
    msg.style.color = 'var(--red)';
    return;
  }

  try {
    const res  = await fetch('/api/change-password', {
      method:  'POST',
      headers: authHeaders(),
      body:    JSON.stringify({
        current_password: current,
        new_password:     newpw,
        csrf_token:       csrfToken
      })
    });
    const data = await res.json();
    msg.textContent = data.success ? '✅ Password updated successfully.' : '❌ ' + data.message;
    msg.style.color = data.success ? 'var(--green)' : 'var(--red)';
    if (data.success) {
      document.getElementById('cp_current').value = '';
      document.getElementById('cp_new').value     = '';
      document.getElementById('cp_confirm').value = '';
    }
  } catch(e) {
    msg.textContent = '❌ Cannot reach server.';
    msg.style.color = 'var(--red)';
  }
}

/* Change Username */
async function changeUsername() {
  const current = document.getElementById('cu_current').value.trim();
  const newname = document.getElementById('cu_new').value.trim();
  const pass    = document.getElementById('cu_pass').value;
  const msg     = document.getElementById('cu_msg');

  msg.textContent = '';
  if (!current || !newname || !pass) {
    msg.textContent = '❌ All fields are required.';
    msg.style.color = 'var(--red)';
    return;
  }
  if (!/^[\w]{3,30}$/.test(newname)) {
    msg.textContent = '❌ Username: 3-30 chars, letters/numbers/underscore only.';
    msg.style.color = 'var(--red)';
    return;
  }

  try {
    const res  = await fetch('/api/change-username', {
      method:  'POST',
      headers: authHeaders(),
      body:    JSON.stringify({
        current_username: current,
        new_username:     newname,
        password:         pass,
        csrf_token:       csrfToken
      })
    });
    const data = await res.json();
    msg.textContent = data.success ? '✅ Username updated. Please log in again.' : '❌ ' + data.message;
    msg.style.color = data.success ? 'var(--green)' : 'var(--red)';
    if (data.success) {
      setTimeout(() => { window.location.href = '/login'; }, 2000);
    }
  } catch(e) {
    msg.textContent = '❌ Cannot reach server.';
    msg.style.color = 'var(--red)';
  }
}

/* Create New User */
async function createUser() {
  const username = document.getElementById('nu_username').value.trim();
  const password = document.getElementById('nu_password').value;
  const role     = document.getElementById('nu_role').value;
  const email    = document.getElementById('nu_email').value.trim();
  const msg      = document.getElementById('nu_msg');

  msg.textContent = '';
  if (!username || !password) {
    msg.textContent = '❌ Username and password are required.';
    msg.style.color = 'var(--red)';
    return;
  }
  if (password.length < 8) {
    msg.textContent = '❌ Password must be at least 8 characters.';
    msg.style.color = 'var(--red)';
    return;
  }

  try {
    const res  = await fetch('/api/db/users', {
      method:  'POST',
      headers: authHeaders(),
      body:    JSON.stringify({ username, password, role, email, csrf_token: csrfToken })
    });
    const data = await res.json();
    msg.textContent = data.success ? '✅ ' + data.message : '❌ ' + data.message;
    msg.style.color = data.success ? 'var(--green)' : 'var(--red)';
    if (data.success) {
      document.getElementById('nu_username').value = '';
      document.getElementById('nu_password').value = '';
      document.getElementById('nu_email').value    = '';
      loadUserList();
    }
  } catch(e) {
    msg.textContent = '❌ Cannot reach server.';
    msg.style.color = 'var(--red)';
  }
}

/* Load User List */
async function loadUserList() {
  const body = document.getElementById('userListBody');
  if (!body) return;
  try {
    const res  = await fetch('/api/db/users');
    if (res.status === 403) {
      body.innerHTML = '<tr class="empty-row"><td colspan="6" style="color:var(--amber)">Admin access required.</td></tr>';
      return;
    }
    const data = await res.json();
    const users = data.users || [];
    document.getElementById('sbUserCount').textContent = users.length;
    if (!users.length) {
      body.innerHTML = '<tr class="empty-row"><td colspan="6">No users found.</td></tr>';
      return;
    }
    body.innerHTML = users.map(u => `
      <tr>
        <td style="color:var(--dim)">${u.id}</td>
        <td style="color:var(--text);font-weight:600">${u.username}</td>
        <td>
          <select onchange="changeRole(${u.id}, this.value)"
                  style="background:var(--panel2);border:1px solid var(--border);
                         color:var(--text);border-radius:4px;padding:3px 6px;
                         font-size:11px;font-family:var(--mono)">
            <option value="admin"  ${u.role==='admin'  ? 'selected':''}>admin</option>
            <option value="viewer" ${u.role==='viewer' ? 'selected':''}>viewer</option>
          </select>
        </td>
        <td style="color:var(--muted)">${u.email || '—'}</td>
        <td style="color:var(--dim);font-size:11px">${u.last_login ? u.last_login.slice(0,16) : 'Never'}</td>
        <td>
          <button class="del-btn" onclick="deleteUser(${u.id},'${u.username}')"
                  style="color:var(--red)">Delete</button>
        </td>
      </tr>`).join('');
  } catch(e) {
    body.innerHTML = '<tr class="empty-row"><td colspan="6">Error loading users.</td></tr>';
  }
}

/* Change Role */
async function changeRole(userId, newRole) {
  try {
    const res  = await fetch('/api/change-role', {
      method:  'POST',
      headers: authHeaders(),
      body:    JSON.stringify({ user_id: userId, role: newRole, csrf_token: csrfToken })
    });
    const data = await res.json();
    showToast(data.message, data.success ? 'ok' : 'err');
  } catch(e) {
    showToast('Failed to change role', 'err');
  }
}

/* Delete User */
async function deleteUser(userId, username) {
  if (!confirm(`Delete user "${username}"? This cannot be undone.`)) return;
  try {
    const res  = await fetch(`/api/delete-user/${userId}`, {
      method:  'DELETE',
      headers: authHeaders(),
      body:    JSON.stringify({ csrf_token: csrfToken })
    });
    const data = await res.json();
    showToast(data.message, data.success ? 'ok' : 'err');
    if (data.success) loadUserList();
  } catch(e) {
    showToast('Failed to delete user', 'err');
  }
}

/* Hide admin panels for viewers */
function applyRoleUI() {
  fetch('/api/db/stats').then(r=>r.json()).then(data=>{
    // stats endpoint works for all logged-in users
    // admin panels visibility handled by server 403
  });
}

/* ============================================================
   DESKTOP NOTIFICATIONS
   ============================================================ */

let notifPermission = false;
let lastKnownBlockCount = 0;

async function requestNotificationPermission() {
  if (!("Notification" in window)) {
    showToast("Browser does not support notifications", "err");
    return;
  }
  const perm = await Notification.requestPermission();
  notifPermission = perm === "granted";
  if (notifPermission) {
    showToast("Desktop notifications enabled", "ok");
    new Notification("UFW Sentinel", {
      body: "Notifications are now active. You will be alerted on new blocks.",
      icon: "data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>🛡️</text></svg>"
    });
  } else {
    showToast("Notification permission denied", "err");
  }
}

function sendBlockNotification(ip, port, proto) {
  if (!notifPermission) return;
  const n = new Notification("🚫 UFW Block Detected", {
    body: `Blocked: ${ip} → Port ${port} (${proto})`,
    icon: "data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>🛡️</text></svg>",
    badge:"data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>🚫</text></svg>",
    requireInteraction: false,
    silent: false
  });
  n.onclick = () => {
    window.focus();
    showTab("logs", document.querySelectorAll(".sb-item")[3]);
    n.close();
  };
  setTimeout(() => n.close(), 6000);
}

async function checkForNewBlocks() {
  try {
    const res  = await fetch("/api/logs/ufw/stats");
    const data = await res.json();
    const currentBlocks = data.BLOCK || 0;
    if (lastKnownBlockCount > 0 && currentBlocks > lastKnownBlockCount) {
      const diff = currentBlocks - lastKnownBlockCount;
      sendBlockNotification(
        Object.keys(data.top_blocked_ips || {})[0] || "Unknown IP",
        Object.keys(data.top_ports || {})[0] || "?",
        "TCP/UDP"
      );
      showToast(`🚫 ${diff} new block(s) detected`, "err");
    }
    lastKnownBlockCount = currentBlocks;
  } catch(e) {}
}

// Start checking every 30 seconds for new blocks
setInterval(checkForNewBlocks, 30000);

/* ============================================================
   DARK / LIGHT THEME TOGGLE
   ============================================================ */

function toggleTheme() {
  const body = document.body;
  const btn  = document.getElementById('themeToggleBtn');
  const isLight = body.classList.toggle('light-theme');
  if (btn) btn.textContent = isLight ? '🌙' : '☀️';
  localStorage.setItem('ufw_theme', isLight ? 'light' : 'dark');
  showToast(isLight ? 'Light theme active' : 'Dark theme active', 'ok');
}

function applyStoredTheme() {
  const stored = localStorage.getItem('ufw_theme');
  const btn    = document.getElementById('themeToggleBtn');
  if (stored === 'light') {
    document.body.classList.add('light-theme');
    if (btn) btn.textContent = '🌙';
  }
}

// Update doLogin() to handle 2FA response:
async function doLogin() {
  // ... existing code ...
  if (data.success && data.requires_2fa) {
    // Show OTP input
    document.getElementById('otpCard').style.display = 'block';
    document.getElementById('otpCode').focus();
    return;
  }
  // ... rest of existing login code ...
}

async function verify2FA() {
  const otp    = document.getElementById('otpCode').value.trim();
  const errMsg = document.getElementById('otpMsg');
  if (otp.length !== 6) return;

  try {
    const res  = await fetch('/api/2fa/validate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ otp })
    });
    const data = await res.json();
    if (data.success) {
      localStorage.setItem('csrf_token', data.csrf_token || '');
      window.location.href = '/';
    } else {
      errMsg.textContent = '❌ ' + (data.message || 'Invalid OTP');
      errMsg.style.color = 'var(--red)';
      document.getElementById('otpCode').value = '';
      document.getElementById('otpCode').focus();
    }
  } catch(e) {
    errMsg.textContent = '❌ Cannot reach server';
    errMsg.style.color = 'var(--red)';
  }
}
/* ============================================================
   PWA SERVICE WORKER + PUSH NOTIFICATIONS
   ============================================================ */

// Register service worker
if ('serviceWorker' in navigator) {
  window.addEventListener('load', async () => {
    try {
      const reg = await navigator.serviceWorker.register('/static/sw.js');
      console.log('[SW] Registered:', reg.scope);
      window._swReg = reg;
    } catch(e) {
      console.warn('[SW] Registration failed:', e);
    }
  });
}

// Request push notification permission
async function enablePushNotifications() {
  if (!('Notification' in window)) {
    showToast('Browser does not support notifications', 'err');
    return;
  }
  if (!('serviceWorker' in navigator)) {
    showToast('Service Worker not supported', 'err');
    return;
  }

  const perm = await Notification.requestPermission();
  if (perm === 'granted') {
    showToast('🔔 Push notifications enabled', 'ok');
    // Send test notification
    new Notification('🛡️ UFW Sentinel', {
      body: 'Push notifications are now active! You will be alerted on new firewall events.',
    });
    // Monitor blocks and notify
    startBlockMonitor();
  } else {
    showToast('Notification permission denied', 'err');
  }
}

// Monitor for new blocks and send push notification
let lastBlockCount = 0;
function startBlockMonitor() {
  setInterval(async () => {
    try {
      const res  = await fetch('/api/logs/ufw/stats');
      const data = await res.json();
      const curr = data.BLOCK || 0;

      if (lastBlockCount > 0 && curr > lastBlockCount) {
        const diff = curr - lastBlockCount;
        const topIP = Object.keys(data.top_blocked_ips||{})[0] || 'Unknown';

        // Send push notification
        if (Notification.permission === 'granted') {
          new Notification('🚫 UFW Sentinel — New Blocks Detected', {
            body: `${diff} new connection(s) blocked. Top attacker: ${topIP}`,
            tag:  'ufw-block',
            requireInteraction: diff > 10
          });
        }
      }
      lastBlockCount = curr;
    } catch(e) {}
  }, 30000); // Check every 30 seconds
}

// Apply on page load
document.addEventListener('DOMContentLoaded', applyStoredTheme);
