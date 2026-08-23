/* ============================================================
   UFW Sentinel — features.js
   UFW Logs, Analytics, Backup, Reports
   ============================================================ */

/* ============================================================
   UFW LOG READER — Full Enhanced Version
   ============================================================ */

let logCurrentPage  = 1;
const LOG_PAGE_SIZE = 50;
let logAllEntries   = [];
let logAutoTimer    = null;
let logChartIPs     = null;
let logChartPorts   = null;
let logChartTimeline = null;

/* ── Load UFW Logs ───────────────────────────────────────── */
async function loadUFWLogs() {
  const body   = document.getElementById('ufwLogBody');
  const search = document.getElementById('logSearch')?.value.trim()   || '';
  const action = document.getElementById('actionFilter')?.value       || '';
  const proto  = document.getElementById('protoFilter')?.value        || '';
  const ipver  = document.getElementById('ipVersionFilter')?.value    || '';
  const start  = document.getElementById('dateStart')?.value          || '';
  const end    = document.getElementById('dateEnd')?.value            || '';

  if (!body) return;

  const dot = document.getElementById('logRefreshDot');
  if (dot) { dot.style.animation='pulse 2s infinite'; dot.style.background='var(--green)'; }

  try {
    let url = `/api/logs/ufw/enhanced?limit=2000`;
    if (search) url += `&search=${encodeURIComponent(search)}`;
    if (action) url += `&action=${action}`;
    if (proto)  url += `&proto=${proto}`;
    if (ipver)  url += `&ipver=${ipver}`;
    if (start)  url += `&start=${start}`;
    if (end)    url += `&end=${end}`;

    const res  = await fetch(url);
    if (res.status === 401) { window.location.href='/login'; return; }
    const data = await res.json();

    if (data.error) {
      body.innerHTML = `<tr class="empty-row"><td colspan="8" style="color:var(--red)">${data.error}</td></tr>`;
      return;
    }

    logAllEntries  = data.logs || [];
    logCurrentPage = 1;
    renderLogPage();
    updateLogStats(logAllEntries);
    renderLogCharts(data.stats || {});

  } catch(e) {
    body.innerHTML = '<tr class="empty-row"><td colspan="8" style="color:var(--red)">Cannot reach backend.</td></tr>';
  } finally {
    if (dot) { dot.style.animation='none'; dot.style.background='var(--dim)'; }
  }
}

/* ── Render current page ─────────────────────────────────── */
function renderLogPage() {
  const body  = document.getElementById('ufwLogBody');
  const start = (logCurrentPage - 1) * LOG_PAGE_SIZE;
  const page  = logAllEntries.slice(start, start + LOG_PAGE_SIZE);
  const count = document.getElementById('logCount');
  if (count) count.textContent = `${logAllEntries.length} entries`;

  if (!page.length) {
    body.innerHTML = '<tr class="empty-row"><td colspan="8">No log entries match filters.</td></tr>';
    renderPagination(0);
    return;
  }

  const PORT_NAMES = {
    '22':'SSH','80':'HTTP','443':'HTTPS','53':'DNS','21':'FTP',
    '25':'SMTP','3306':'MySQL','5432':'PgSQL','8080':'HTTP-Alt',
    '3389':'RDP','23':'Telnet','110':'POP3','143':'IMAP'
  };

  body.innerHTML = page.map((l, i) => {
    const aClass = l.action==='BLOCK'?'tag-deny':l.action==='ALLOW'?'tag-allow':'tag-limit';
    const portName = PORT_NAMES[l.dpt] ? `<span style="color:var(--dim);font-size:9px"> ${PORT_NAMES[l.dpt]}</span>` : '';
    const isIPv6   = (l.src||'').includes(':');
    const ipBadge  = isIPv6 ? '<span style="font-size:9px;color:#b39ddb;margin-left:4px">IPv6</span>' : '';
    const idx      = start + i;
    return `<tr style="cursor:pointer" onclick="showLogDetail(${idx})">
      <td style="color:var(--dim);font-size:11px;white-space:nowrap">${l.time||'—'}</td>
      <td><span class="tag ${aClass}">${l.action}</span></td>
      <td style="color:var(--text);font-family:var(--mono);font-size:12px">${l.src||'—'}${ipBadge}</td>
      <td style="color:var(--muted);font-family:var(--mono);font-size:12px">${l.dst||'—'}</td>
      <td><span class="tag tag-${(l.proto||'any').toLowerCase()}">${l.proto||'—'}</span></td>
      <td style="color:var(--text);font-weight:600;white-space:nowrap">
        ${getPortLabel(l.dpt)}
      </td>
      <td style="color:var(--dim);font-size:11px">${l.spt||'—'}</td>
      <td>
        <button class="del-btn" style="color:var(--muted)" onclick="event.stopPropagation();copyLog('${escLog(l.raw)}')">📋 👁 View</button>    
 </td>
     // In renderLogPage(), change Source IP cell to:
     <td style="color:var(--text);font-family:var(--mono);font-size:12px;cursor:pointer"
         onclick="event.stopPropagation();lookupGeoIP('${l.src}')"
         title="Click for GeoIP info">
         ${l.src||'—'}${ipBadge}
     </td>
     <td style="display:flex;gap:6px">
    <button class="del-btn"
        onclick="event.stopPropagation();lookupGeoIP('${l.src}')">
        🌍
    </button>

    <button class="del-btn"
        onclick="event.stopPropagation();lookupWHOIS('${l.src}')">
        📋
    </button>

    <button class="del-btn"
        style="color:var(--amber)"
        onclick="event.stopPropagation();checkThreatIntel('${l.src}')">
        🔴 Threat 
    </button>
</td>
    </tr>`;
  }).join('');

  renderPagination(logAllEntries.length);
}

function escLog(s) { return (s||'').replace(/'/g,"\\'").replace(/"/g,'\\"').slice(0,500); }

/* ── Pagination ──────────────────────────────────────────── */
function renderPagination(total) {
  const container = document.getElementById('logPagination');
  if (!container) return;
  const pages = Math.ceil(total / LOG_PAGE_SIZE);
  if (pages <= 1) { container.innerHTML=''; return; }

  let html = '';
  html += `<button class="btn" style="padding:4px 10px;font-size:11px"
             onclick="goLogPage(${logCurrentPage-1})" ${logCurrentPage===1?'disabled':''}>← Prev</button>`;

  const show = [];
  for (let p=1;p<=pages;p++) {
    if (p===1||p===pages||Math.abs(p-logCurrentPage)<=2) show.push(p);
    else if (show[show.length-1]!=='...') show.push('...');
  }
  show.forEach(p => {
    if (p==='...') {
      html += `<span style="color:var(--dim);padding:0 4px">…</span>`;
    } else {
      const active = p===logCurrentPage;
      html += `<button class="btn" style="padding:4px 10px;font-size:11px;
                 ${active?'background:rgba(0,230,118,0.2);border-color:var(--green);color:var(--green)':''}"
               onclick="goLogPage(${p})">${p}</button>`;
    }
  });

  html += `<button class="btn" style="padding:4px 10px;font-size:11px"
             onclick="goLogPage(${logCurrentPage+1})" ${logCurrentPage===pages?'disabled':''}>Next →</button>`;
  html += `<span style="font-size:11px;color:var(--dim);font-family:var(--mono)">Page ${logCurrentPage}/${pages}</span>`;
  container.innerHTML = html;
}

function goLogPage(p) {
  const pages = Math.ceil(logAllEntries.length / LOG_PAGE_SIZE);
  if (p < 1 || p > pages) return;
  logCurrentPage = p;
  renderLogPage();
  document.getElementById('tab-logs').scrollTop = 0;
}

/* ── Stats cards ─────────────────────────────────────────── */
function updateLogStats(entries) {
  let block=0, allow=0, limit=0;
  entries.forEach(e => {
    if (e.action==='BLOCK') block++;
    else if (e.action==='ALLOW') allow++;
    else if (e.action==='LIMIT') limit++;
  });
  setEl('ls_total', entries.length);
  setEl('ls_block', block);
  setEl('ls_allow', allow);
  setEl('ls_limit', limit);
}

/* ── Charts ──────────────────────────────────────────────── */
function renderLogCharts(stats) {
  // Top blocked IPs
  const ips    = stats.top_blocked_ips || {};
  const ipLbls = Object.keys(ips).slice(0,10);
  const ipVals = Object.values(ips).slice(0,10);
  const c1 = document.getElementById('chartTopIPs');
  if (c1) {
    if (logChartIPs) logChartIPs.destroy();
    logChartIPs = new Chart(c1.getContext('2d'), {
      type: 'bar',
      data: {
        labels: ipLbls,
        datasets: [{ label:'Blocked', data:ipVals,
          backgroundColor:'rgba(255,82,82,0.7)', borderRadius:4 }]
      },
      options: {
        indexAxis:'y', responsive:true,
        plugins:{ legend:{ display:false } },
        scales:{
          x:{ ticks:{color:'#8b949e'}, grid:{color:'#30363d'} },
          y:{ ticks:{color:'#8b949e',font:{family:'Courier New',size:10}}, grid:{color:'#30363d'} }
        }
      }
    });
  }

  // Top blocked ports
  const ports   = stats.top_ports || {};
  const portLbls = Object.keys(ports).slice(0,10);
  const portVals = Object.values(ports).slice(0,10);
  const c2 = document.getElementById('chartTopPorts');
  if (c2) {
    if (logChartPorts) logChartPorts.destroy();
    logChartPorts = new Chart(c2.getContext('2d'), {
      type: 'bar',
      data: {
        labels: portLbls,
        datasets: [{ label:'Hits', data:portVals,
          backgroundColor:'rgba(255,214,0,0.7)', borderRadius:4 }]
      },
      options: {
        indexAxis:'y', responsive:true,
        plugins:{ legend:{ display:false } },
        scales:{
          x:{ ticks:{color:'#8b949e'}, grid:{color:'#30363d'} },
          y:{ ticks:{color:'#8b949e',font:{family:'Courier New',size:10}}, grid:{color:'#30363d'} }
        }
      }
    });
  }

  // Timeline per hour
  const timeline = stats.timeline || {};
  const hours    = Array.from({length:24},(_,i)=>String(i).padStart(2,'0')+':00');
  const tVals    = hours.map(h=>timeline[h.slice(0,2)]||0);
  const c3 = document.getElementById('chartTimeline');
  if (c3) {
    if (logChartTimeline) logChartTimeline.destroy();
    logChartTimeline = new Chart(c3.getContext('2d'), {
      type:'bar',
      data:{
        labels:hours,
        datasets:[{ label:'Blocks per hour', data:tVals,
          backgroundColor:'rgba(64,196,255,0.6)', borderRadius:3 }]
      },
      options:{
        responsive:true,
        plugins:{ legend:{ labels:{color:'#8b949e'} } },
        scales:{
          x:{ ticks:{color:'#8b949e',maxRotation:45}, grid:{color:'#30363d'} },
          y:{ ticks:{color:'#8b949e'}, grid:{color:'#30363d'} }
        }
      }
    });
  }
}

/* ── Auto Refresh ─────────────────────────────────────────── */
function setAutoRefresh() {
  const val = parseInt(document.getElementById('autoRefreshSelect').value);
  const dot = document.getElementById('logRefreshDot');
  clearInterval(logAutoTimer);
  if (val > 0) {
    logAutoTimer = setInterval(loadUFWLogs, val);
    if (dot) { dot.style.animation='pulse 2s infinite'; dot.style.background='var(--green)'; }
    showToast(`Auto-refresh: every ${val/1000}s`, 'ok');
  } else {
    if (dot) { dot.style.animation='none'; dot.style.background='var(--dim)'; }
    showToast('Auto-refresh off', 'ok');
  }
}

/* ── Export CSV ──────────────────────────────────────────── */
async function exportLogCSV() {
  showToast('Generating CSV...', 'ok');
  try {
    const res  = await fetch('/api/logs/export/csv');
    if (!res.ok) { showToast('Export failed', 'err'); return; }
    const blob = await res.blob();
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement('a');
    a.href     = url;
    a.download = `ufw_logs_${new Date().toISOString().slice(0,10)}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast('CSV downloaded', 'ok');
  } catch(e) { showToast('CSV export failed', 'err'); }
}

/* ── Export PDF ──────────────────────────────────────────── */
async function exportLogPDF() {
  showToast('Generating PDF...', 'ok');
  try {
    const res  = await fetch('/api/logs/export/pdf');
    if (!res.ok) {
      const d = await res.json().catch(()=>({}));
      showToast(d.error||'PDF export failed', 'err');
      return;
    }
    const blob = await res.blob();
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement('a');
    a.href     = url;
    a.download = `ufw_logs_${new Date().toISOString().slice(0,10)}.pdf`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast('PDF downloaded', 'ok');
  } catch(e) { showToast('PDF export failed', 'err'); }
}

/* ── Log Detail Modal ─────────────────────────────────────── */
function showLogDetail(idx) {
  const l = logAllEntries[idx];
  if (!l) return;

  const PORT_NAMES = {
    '22':'SSH','80':'HTTP','443':'HTTPS','53':'DNS','21':'FTP',
    '25':'SMTP','3306':'MySQL','5432':'PostgreSQL','8080':'HTTP-Alt',
    '3389':'RDP','23':'Telnet','110':'POP3','143':'IMAP','67':'DHCP'
  };

  const aColor = l.action==='BLOCK'?'var(--red)':l.action==='ALLOW'?'var(--green)':'var(--amber)';
  const portLabel = PORT_NAMES[l.dpt] ? ` (${PORT_NAMES[l.dpt]})` : '';

  const fields = [
    ['Time',       l.time   || '—'],
    ['Action',     l.action || '—'],
    ['Source IP',  l.src    || '—'],
    ['Dest IP',    l.dst    || '—'],
    ['Protocol',   l.proto  || '—'],
    ['Dest Port',  (l.dpt||'—') + portLabel],
    ['Src Port',   l.spt    || '—'],
    ['MAC',        l.mac    || '—'],
    ['TTL',        l.ttl    || '—'],
    ['Length',     l.len    || '—'],
    ['Window',     l.window || '—'],
    ['Flags',      l.flags  || '—'],
  ];

  document.getElementById('logModalContent').innerHTML = `
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:16px">
      ${fields.map(([k,v])=>`
        <div style="background:var(--panel2);border-radius:6px;padding:10px">
          <div style="font-size:10px;font-family:var(--mono);color:var(--dim);
                      text-transform:uppercase;letter-spacing:0.08em;margin-bottom:4px">${k}</div>
          <div style="font-size:13px;color:${k==='Action'?aColor:'var(--text)'};
                      font-family:var(--mono);font-weight:600;word-break:break-all">${v}</div>
        </div>`).join('')}
    </div>
    <div style="background:var(--panel2);border-radius:6px;padding:12px">
      <div style="font-size:10px;font-family:var(--mono);color:var(--dim);
                  text-transform:uppercase;margin-bottom:8px">Raw Log Line</div>
      <div style="font-size:10px;color:var(--muted);font-family:'Courier New',monospace;
                  word-break:break-all;line-height:1.6">${l.raw||'—'}</div>
    </div>
    <div style="display:flex;gap:8px;margin-top:14px">
      <button class="btn green" onclick="copyLog('${escLog(l.raw)}')">📋 Copy Raw</button>
      <button class="btn" onclick="lookupGeoIP('${l.src}')">🌍 GeoIP</button>
      <button class="btn" onclick="closeModal()">Close</button>
    </div>`;

  const modal = document.getElementById('logModal');
  modal.style.display = 'flex';
}

function closeModal() {
  document.getElementById('logModal').style.display = 'none';
}

/* ── Copy log line ───────────────────────────────────────── */
function copyLog(raw) {
  navigator.clipboard.writeText(raw)
    .then(()=>showToast('Copied to clipboard', 'ok'))
    .catch(()=>showToast('Copy failed', 'err'));
}

/* ── Quick Filters ───────────────────────────────────────── */
function quickFilter(label, port, action, proto) {
  if (document.getElementById('logSearch'))
    document.getElementById('logSearch').value = port;
  if (document.getElementById('actionFilter'))
    document.getElementById('actionFilter').value = action;
  if (document.getElementById('protoFilter'))
    document.getElementById('protoFilter').value = proto;

  // Today's date for "Today Blocks"
  if (label === 'Today Blocks') {
    const today = new Date().toISOString().slice(0,10);
    document.getElementById('dateStart').value = today;
    document.getElementById('dateEnd').value   = today;
    document.getElementById('logSearch').value = '';
  }
  loadUFWLogs();
  showToast(`Filter: ${label}`, 'ok');
}

function setIPVersion(ver) {
  document.getElementById('ipVersionFilter').value = ver;
  loadUFWLogs();
}

function clearLogFilters() {
  ['logSearch','dateStart','dateEnd'].forEach(id=>{
    const el=document.getElementById(id);
    if(el) el.value='';
  });
  ['actionFilter','protoFilter','ipVersionFilter'].forEach(id=>{
    const el=document.getElementById(id);
    if(el) el.value='';
  });
  loadUFWLogs();
}

/* ============================================================
   ANALYTICS
   ============================================================ */
let chartDaily=null, chartBreakdown=null, chartProto=null;

async function loadAnalytics() {
  await loadRuleAnalytics();
  await loadLogStats();
}

async function loadRuleAnalytics() {
  try {
    const res  = await fetch('/api/analytics/rules');
    const data = await res.json();
    const daily  = (data.daily||[]).reverse();
    renderBarChart('chartDaily', daily.map(d=>d.day), daily.map(d=>d.total),
                   'Rule Actions Per Day','rgba(0,230,118,0.7)');
    const bk = data.breakdown||[];
    renderDonut('chartBreakdown', bk.map(b=>b.ufw_action||'?'), bk.map(b=>b.count), 'By Type');
    const ub = document.getElementById('topUsersBody');
    if (ub && data.top_users) {
      ub.innerHTML = data.top_users.map(u=>`
        <tr><td style="color:var(--text)">${u.username||'?'}</td>
        <td style="color:var(--green);font-family:var(--mono)">${u.actions}</td></tr>`
      ).join('')||'<tr class="empty-row"><td colspan="2">No data</td></tr>';
    }
  } catch(e) {}
}

async function loadLogStats() {
  try {
    const res  = await fetch('/api/logs/ufw/stats');
    const data = await res.json();
    setEl('logStatBlock', data.BLOCK||0);
    setEl('logStatAllow', data.ALLOW||0);
    setEl('logStatLimit', data.LIMIT||0);
    setEl('logStatTotal', data.total||0);
    const proto = data.proto_counts||{};
    renderDonut('chartProto', Object.keys(proto), Object.values(proto), 'Protocol');
    const ib = document.getElementById('topBlockedBody');
    if (ib) {
      const ips = data.top_blocked_ips||{};
      ib.innerHTML = Object.entries(ips).map(([ip,count])=>`
        <tr>
          <td style="color:var(--red);font-family:var(--mono)">${ip}</td>
          <td style="color:var(--text);font-family:var(--mono)">${count}</td>
          <td><button class="del-btn" onclick="quickBlockIP('${ip}')">Block</button></td>
        </tr>`).join('')||'<tr class="empty-row"><td colspan="3">No data</td></tr>';
    }
  } catch(e) {}
}

function setEl(id,val) { const el=document.getElementById(id); if(el) el.textContent=val; }

function renderBarChart(canvasId, labels, values, title, color) {
  const canvas = document.getElementById(canvasId);
  if (!canvas) return;
  if (chartDaily) { chartDaily.destroy(); chartDaily=null; }
  chartDaily = new Chart(canvas.getContext('2d'), {
    type:'bar',
    data:{ labels, datasets:[{label:title, data:values, backgroundColor:color, borderRadius:4}] },
    options:{ responsive:true,
      plugins:{ legend:{ labels:{ color:'#8b949e' } } },
      scales:{
        x:{ ticks:{color:'#8b949e'}, grid:{color:'#30363d'} },
        y:{ ticks:{color:'#8b949e'}, grid:{color:'#30363d'} }
      }
    }
  });
}

function renderDonut(canvasId, labels, values, title) {
  const canvas = document.getElementById(canvasId);
  if (!canvas) return;
  const colors = ['rgba(0,230,118,0.8)','rgba(255,82,82,0.8)',
                  'rgba(255,214,0,0.8)','rgba(64,196,255,0.8)',
                  'rgba(179,157,219,0.8)','rgba(100,181,246,0.8)'];
  new Chart(canvas.getContext('2d'), {
    type:'doughnut',
    data:{ labels, datasets:[{label:title, data:values, backgroundColor:colors, borderWidth:1, borderColor:'#161b22'}] },
    options:{ responsive:true, plugins:{ legend:{ position:'bottom', labels:{color:'#8b949e',padding:12} } } }
  });
}

/* ============================================================
   BACKUP & RESTORE
   ============================================================ */
async function createBackup() {
  const btn = document.getElementById('backupBtn');
  if (btn) { btn.textContent='⏳ Creating...'; btn.disabled=true; }
  try {
    const res  = await fetch('/api/backup/create',{method:'POST',headers:authHeaders(),body:JSON.stringify({csrf_token:csrfToken})});
    const data = await res.json();
    showToast(data.message, data.success?'ok':'err');
    if (data.success) loadBackupList();
  } catch(e) { showToast('Backup failed','err'); }
  finally { if(btn){btn.textContent='💾 Create Backup';btn.disabled=false;} }
}

async function loadBackupList() {
  const body = document.getElementById('backupListBody');
  if (!body) return;
  try {
    const res  = await fetch('/api/backup/list');
    const data = await res.json();
    const list = data.backups||[];
    if (!list.length) { body.innerHTML='<tr class="empty-row"><td colspan="4">No backups yet.</td></tr>'; return; }
    body.innerHTML = list.map(b=>`
      <tr>
        <td style="color:var(--text);font-family:var(--mono);font-size:11px">${b.filename}</td>
        <td style="color:var(--muted)">${b.size_kb} KB</td>
        <td style="color:var(--dim);font-size:11px">${b.created.replace('T',' ').slice(0,19)}</td>
        <td style="display:flex;gap:6px">
          <a class="btn" style="font-size:11px;padding:4px 10px;text-decoration:none"
             href="/api/backup/download/${b.filename}">⬇</a>
          <button class="del-btn" onclick="deleteBackup('${b.filename}')">rm</button>
        </td>
      </tr>`).join('');
  } catch(e) { if(body) body.innerHTML='<tr class="empty-row"><td colspan="4">Cannot load.</td></tr>'; }
}

async function deleteBackup(filename) {
  if (!confirm(`Delete ${filename}?`)) return;
  try {
    const res  = await fetch(`/api/backup/delete/${filename}`,{method:'DELETE',headers:authHeaders(),body:JSON.stringify({csrf_token:csrfToken})});
    const data = await res.json();
    showToast(data.message, data.success?'ok':'err');
    loadBackupList();
  } catch(e) { showToast('Delete failed','err'); }
}

function triggerRestoreUpload() { document.getElementById('restoreFileInput').click(); }

async function handleRestoreFile(input) {
  const file = input.files[0];
  if (!file) return;
  if (!confirm(`Restore from ${file.name}? This overwrites settings and saved rules.`)) { input.value=''; return; }
  const form = new FormData();
  form.append('file', file);
  try {
    const res  = await fetch('/api/backup/restore',{method:'POST',body:form});
    const data = await res.json();
    showToast(data.message, data.success?'ok':'err');
  } catch(e) { showToast('Restore failed','err'); }
  input.value='';
}

async function quickBlockIP(ip) {
  try {
    const res  = await fetch('/api/db/blocked-ips',{method:'POST',headers:authHeaders(),
      body:JSON.stringify({ip_address:ip,reason:'Blocked from analytics',csrf_token:csrfToken})});
    const data = await res.json();
    showToast(data.message, data.success?'ok':'err');
  } catch(e) { showToast('Block failed','err'); }
}

/* ============================================================
   REPORTS
   ============================================================ */
async function downloadReport(format, section='') {
  let url = `/api/reports/${format}`;
  if (section) url+=`?section=${section}`;
  showToast(`Generating ${format.toUpperCase()} report...`,'ok');
  try {
    const res  = await fetch(url);
    if (!res.ok) { showToast('Report failed','err'); return; }
    const blob    = await res.blob();
    const blobUrl = URL.createObjectURL(blob);
    const a       = document.createElement('a');
    const ts      = new Date().toISOString().slice(0,19).replace(/[T:]/g,'-');
    a.href        = blobUrl;
    a.download    = `ufw_report_${ts}.${format}`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(blobUrl);
    showToast(`${format.toUpperCase()} report downloaded`,'ok');
  } catch(e) { showToast('Download failed','err'); }
}

async function loadReportList() {
  const body = document.getElementById('reportListBody');
  if (!body) return;
  try {
    const res  = await fetch('/api/reports/list');
    const data = await res.json();
    const list = data.reports||[];
    if (!list.length) { body.innerHTML='<tr class="empty-row"><td colspan="3">No reports saved.</td></tr>'; return; }
    body.innerHTML = list.map(r=>`
      <tr>
        <td style="font-family:var(--mono);font-size:11px;color:var(--text)">${r.filename}</td>
        <td style="color:var(--muted)">${r.size_kb} KB</td>
        <td style="color:var(--dim);font-size:11px">${r.created.replace('T',' ').slice(0,19)}</td>
      </tr>`).join('');
  } catch(e) { if(body) body.innerHTML='<tr class="empty-row"><td colspan="3">Cannot load.</td></tr>'; }
}
/* ============================================================
   EMAIL ALERTS
   ============================================================ */

async function loadEmailSettings() {
  try {
    const res  = await fetch('/api/alerts/settings');
    const data = await res.json();
    const s    = data.settings || {};
    setInputVal('es_host',      s.smtp_host        || '');
    setInputVal('es_port',      s.smtp_port        || '587');
    setInputVal('es_user',      s.smtp_user        || '');
    setInputVal('es_to',        s.alert_email      || '');
    setInputVal('es_threshold', s.alert_threshold  || '100');
  } catch(e) {}
}

function setInputVal(id, val) {
  const el = document.getElementById(id);
  if (el) el.value = val;
}

async function saveEmailSettings() {
  const msg = document.getElementById('es_msg');
  const settings = {
    smtp_host:       document.getElementById('es_host')?.value.trim()      || '',
    smtp_port:       document.getElementById('es_port')?.value.trim()      || '587',
    smtp_user:       document.getElementById('es_user')?.value.trim()      || '',
    smtp_pass:       document.getElementById('es_pass')?.value             || '',
    alert_email:     document.getElementById('es_to')?.value.trim()        || '',
    alert_threshold: document.getElementById('es_threshold')?.value.trim() || '100',
    csrf_token:      csrfToken
  };
  try {
    const res  = await fetch('/api/db/settings', {
      method:  'PUT',
      headers: authHeaders(),
      body:    JSON.stringify(settings)
    });
    const data = await res.json();
    msg.textContent = data.success ? '✅ Email settings saved.' : '❌ ' + data.message;
    msg.style.color = data.success ? 'var(--green)' : 'var(--red)';
  } catch(e) {
    msg.textContent = '❌ Failed to save settings.';
    msg.style.color = 'var(--red)';
  }
}

async function testEmailAlert() {
  const to  = document.getElementById('es_to')?.value.trim();
  const msg = document.getElementById('es_msg');
  if (!to) { msg.textContent='❌ Enter recipient email first.'; msg.style.color='var(--red)'; return; }
  msg.textContent = '⏳ Sending test email...'; msg.style.color='var(--muted)';
  try {
    const res  = await fetch('/api/alerts/email/test', {
      method:  'POST',
      headers: authHeaders(),
      body:    JSON.stringify({ to, csrf_token: csrfToken })
    });
    const data = await res.json();
    msg.textContent = data.success ? '✅ Test email sent! Check inbox.' : '❌ ' + data.message;
    msg.style.color = data.success ? 'var(--green)' : 'var(--red)';
  } catch(e) {
    msg.textContent = '❌ Cannot reach server.';
    msg.style.color = 'var(--red)';
  }
}

// Check alert threshold every 5 minutes automatically
setInterval(async () => {
  try {
    await fetch('/api/alerts/email/check', {
      method:'POST', headers:authHeaders(),
      body:JSON.stringify({csrf_token:csrfToken})
    });
  } catch(e){}
}, 300000);

/* ============================================================
   PORT CATEGORIES
   ============================================================ */

const PORT_CATEGORIES = {
  '22':   { name:'SSH',        icon:'🔑', color:'var(--blue)'  },
  '80':   { name:'HTTP',       icon:'🌐', color:'var(--green)' },
  '443':  { name:'HTTPS',      icon:'🔒', color:'var(--green)' },
  '53':   { name:'DNS',        icon:'📡', color:'var(--amber)' },
  '21':   { name:'FTP',        icon:'📁', color:'var(--muted)' },
  '25':   { name:'SMTP',       icon:'📧', color:'var(--blue)'  },
  '3306': { name:'MySQL',      icon:'🗄️', color:'var(--amber)' },
  '5432': { name:'PostgreSQL', icon:'🐘', color:'var(--blue)'  },
  '3389': { name:'RDP',        icon:'🖥️', color:'var(--red)'   },
  '23':   { name:'Telnet',     icon:'📺', color:'var(--red)'   },
  '8080': { name:'HTTP-Alt',   icon:'🌐', color:'var(--muted)' },
  '110':  { name:'POP3',       icon:'📨', color:'var(--muted)' },
  '143':  { name:'IMAP',       icon:'📩', color:'var(--muted)' },
  '67':   { name:'DHCP',       icon:'📶', color:'var(--muted)' },
  '161':  { name:'SNMP',       icon:'📊', color:'var(--muted)' },
  '123':  { name:'NTP',        icon:'🕐', color:'var(--muted)' },
  '5900': { name:'VNC',        icon:'🖱️', color:'var(--red)'   },
  '6379': { name:'Redis',      icon:'🔴', color:'var(--red)'   },
  '27017':{ name:'MongoDB',    icon:'🍃', color:'var(--green)' },
};

function getPortLabel(port) {
  const cat = PORT_CATEGORIES[port];
  if (!cat) return port || '—';
  return `${port} <span style="color:${cat.color};font-size:10px">${cat.icon}${cat.name}</span>`;
}

function applyPortCategory() {
  const val = document.getElementById('portCategoryFilter')?.value || '';
  const searchEl = document.getElementById('logSearch');
  if (searchEl) searchEl.value = val;
  loadUFWLogs();
}
/* ============================================================
   LOG RETENTION
   ============================================================ */

async function loadRetentionStatus() {
  try {
    const res  = await fetch('/api/logs/retention');
    const data = await res.json();
    setEl('ret_lines',  data.total_lines  || 0);
    setEl('ret_size',   data.size_mb      || 0);
    setEl('ret_oldest', data.oldest_entry || '—');
    setEl('ret_newest', data.newest_entry || '—');
    const daysEl = document.getElementById('ret_days');
    if (daysEl) daysEl.value = data.retention_days || 30;
  } catch(e) {}
}

async function saveRetentionDays() {
  const days = document.getElementById('ret_days')?.value || '30';
  const msg  = document.getElementById('ret_msg');
  try {
    const res  = await fetch('/api/db/settings', {
      method:'PUT', headers:authHeaders(),
      body: JSON.stringify({ log_retention_days: days, csrf_token: csrfToken })
    });
    const data = await res.json();
    msg.textContent = data.success ? `✅ Retention set to ${days} days.` : '❌ Failed.';
    msg.style.color = data.success ? 'var(--green)' : 'var(--red)';
  } catch(e) {
    msg.textContent = '❌ Cannot reach server.';
    msg.style.color = 'var(--red)';
  }
}

async function cleanOldLogs() {
  const days = document.getElementById('ret_days')?.value || '30';
  const msg  = document.getElementById('ret_msg');
  if (!confirm(`Delete all UFW log entries older than ${days} days? This cannot be undone.`)) return;
  msg.textContent = '⏳ Cleaning...'; msg.style.color='var(--muted)';
  try {
    const res  = await fetch('/api/logs/retention/clean', {
      method:'POST', headers:authHeaders(),
      body:JSON.stringify({ csrf_token: csrfToken })
    });
    const data = await res.json();
    msg.textContent = data.success
      ? `✅ Removed ${data.removed} entries. Kept ${data.kept}.`
      : '❌ ' + data.message;
    msg.style.color = data.success ? 'var(--green)' : 'var(--red)';
    if (data.success) loadRetentionStatus();
  } catch(e) {
    msg.textContent = '❌ Cannot reach server.';
    msg.style.color = 'var(--red)';
  }
}

/* ============================================================
   GEOIP LOOKUP
   ============================================================ */

const geoCache = {};

async function lookupGeoIP(ip) {
  if (!ip || ip === '—') return;

  // Use cache to avoid repeated requests
  if (geoCache[ip]) {
    showGeoIPPopup(ip, geoCache[ip]);
    return;
  }

  showToast(`Looking up ${ip}...`, 'ok');
  try {
    const res  = await fetch(`/api/geoip/${encodeURIComponent(ip)}`);
    const data = await res.json();
    if (data.error) { showToast(data.error, 'err'); return; }
    geoCache[ip] = data;
    showGeoIPPopup(ip, data);
  } catch(e) {
    showToast('GeoIP lookup failed', 'err');
  }
}

function showGeoIPPopup(ip, d) {
  const flagUrl = d.country
    ? `https://flagcdn.com/32x24/${d.country.toLowerCase()}.png`
    : '';

  const content = `
    <div style="background:var(--panel);border:1px solid var(--border);
                border-radius:10px;padding:20px;position:fixed;
                top:50%;left:50%;transform:translate(-50%,-50%);
                z-index:600;min-width:320px;max-width:400px;box-shadow:0 8px 32px rgba(0,0,0,0.5)">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px">
        <div style="font-size:14px;font-weight:600;color:var(--text)">
          🌍 GeoIP — ${ip}
        </div>
        <button onclick="document.getElementById('geoPopup').remove()"
          style="background:none;border:none;color:var(--muted);font-size:18px;cursor:pointer">✕</button>
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px">
        ${[
          ['🏳️ Country',   d.country ? `<img src="${flagUrl}" style="vertical-align:middle;margin-right:4px">${d.country}` : 'Unknown'],
          ['🏙️ City',      d.city    || 'Unknown'],
          ['🗺️ Region',    d.region  || 'Unknown'],
          ['🏢 ISP/Org',   d.org     || 'Unknown'],
          ['🕐 Timezone',  d.timezone|| 'Unknown'],
          ['📍 Location',  d.loc     || 'Unknown'],
        ].map(([k,v])=>`
          <div style="background:var(--panel2);border-radius:6px;padding:10px">
            <div style="font-size:10px;color:var(--dim);font-family:var(--mono);
                        text-transform:uppercase;margin-bottom:4px">${k}</div>
            <div style="font-size:12px;color:var(--text);font-family:var(--mono)">${v}</div>
          </div>`).join('')}
      </div>
      <div style="display:flex;gap:8px;margin-top:14px">
        <button class="btn" style="font-size:11px"
          onclick="window.open('https://ipinfo.io/${ip}','_blank')">
          🔗 Full Report
        </button>
        <button class="btn" style="font-size:11px"
          onclick="window.open('https://www.abuseipdb.com/check/${ip}','_blank')">
          🔴 AbuseIPDB
        </button>
        <button class="btn red" style="font-size:11px"
          onclick="quickBlockIP('${ip}');document.getElementById('geoPopup').remove()">
          🚫 Block IP
        </button>
      </div>
    </div>
    <div onclick="document.getElementById('geoPopup').remove()"
         style="position:fixed;inset:0;background:rgba(0,0,0,0.5);z-index:599"></div>`;

  const popup = document.createElement('div');
  popup.id    = 'geoPopup';
  popup.innerHTML = content;
  document.body.appendChild(popup);
}

/* ============================================================
   WEEKLY / MONTHLY REPORTS
   ============================================================ */

async function downloadPeriodReport(period) {
  showToast(`Generating ${period} report...`, 'ok');
  try {
    const res  = await fetch(`/api/reports/html/${period}`);
    if (!res.ok) { showToast('Report failed', 'err'); return; }
    const blob = await res.blob();
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement('a');
    const ts   = new Date().toISOString().slice(0,10);
    a.href     = url;
    a.download = `ufw_${period}_${ts}.html`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast(`${period} report downloaded`, 'ok');
  } catch(e) { showToast('Download failed', 'err'); }
}

async function viewWeeklyStats() {
  await showPeriodStats('weekly');
}

async function viewMonthlyStats() {
  await showPeriodStats('monthly');
}

async function showPeriodStats(period) {
  const area = document.getElementById('periodReportArea');
  if (!area) return;
  area.innerHTML = '<div style="color:var(--muted);font-family:var(--mono);font-size:12px;padding:10px">Loading...</div>';

  try {
    const res  = await fetch(`/api/reports/${period}`);
    const data = await res.json();
    const ufw  = data.ufw_stats || {};
    const label= period === 'weekly' ? 'Weekly (last 7 days)' : 'Monthly (last 30 days)';

    const rows = period === 'weekly'
      ? (data.daily||[]).map(r=>`<tr>
          <td style="color:var(--text)">${r.day}</td>
          <td style="color:var(--blue);font-family:var(--mono)">${r.total}</td>
          <td style="color:var(--green);font-family:var(--mono)">${r.success}</td>
          <td style="color:var(--amber);font-family:var(--mono)">${r.added}</td>
          <td style="color:var(--red);font-family:var(--mono)">${r.deleted}</td>
         </tr>`).join('')
      : (data.weekly||[]).map(r=>`<tr>
          <td style="color:var(--text)">${r.week}</td>
          <td style="color:var(--blue);font-family:var(--mono)">${r.total}</td>
          <td style="color:var(--green);font-family:var(--mono)">${r.success}</td>
         </tr>`).join('');

    const headers = period === 'weekly'
      ? '<th>Day</th><th>Total</th><th>Success</th><th>Added</th><th>Deleted</th>'
      : '<th>Week</th><th>Total Actions</th><th>Successful</th>';

    const topIPs = Object.entries(ufw.top_ips||{}).slice(0,5).map(([ip,cnt])=>`
      <div style="display:flex;justify-content:space-between;padding:6px 0;
                  border-bottom:1px solid var(--border);font-size:12px;font-family:var(--mono)">
        <span style="color:var(--red)">${ip}</span>
        <span style="color:var(--text)">${cnt} blocks</span>
      </div>`).join('');

    area.innerHTML = `
      <div class="panel" style="margin-bottom:0">
        <div class="panel-head">
          <div class="panel-head-title">📊 ${label} — Period: ${data.period}</div>
        </div>
        <div style="padding:16px">
          <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-bottom:16px">
            <div class="stat-card red">
              <div class="stat-emoji">🚫</div>
              <div class="stat-value red">${ufw.BLOCK||0}</div>
              <div class="stat-label">UFW Blocks</div>
            </div>
            <div class="stat-card green">
              <div class="stat-emoji">✅</div>
              <div class="stat-value green">${ufw.ALLOW||0}</div>
              <div class="stat-label">UFW Allowed</div>
            </div>
            <div class="stat-card amber">
              <div class="stat-emoji">⚠️</div>
              <div class="stat-value amber">${ufw.LIMIT||0}</div>
              <div class="stat-label">UFW Limited</div>
            </div>
          </div>

          <div style="display:grid;grid-template-columns:1fr 1fr;gap:14px">
            <div>
              <div style="font-size:11px;color:var(--dim);font-family:var(--mono);
                          text-transform:uppercase;margin-bottom:8px">Rule Activity</div>
              <table class="rules-table">
                <thead><tr>${headers}</tr></thead>
                <tbody>${rows||'<tr class="empty-row"><td colspan="5">No data</td></tr>'}</tbody>
              </table>
            </div>
            <div>
              <div style="font-size:11px;color:var(--dim);font-family:var(--mono);
                          text-transform:uppercase;margin-bottom:8px">Top Blocked IPs</div>
              ${topIPs||'<div style="color:var(--dim);font-size:12px">No blocked IPs</div>'}
            </div>
          </div>
        </div>
      </div>`;
  } catch(e) {
    area.innerHTML = '<div style="color:var(--red);font-size:12px;padding:10px">Failed to load report data.</div>';
  }
}

async function loadAISummary() {
  const area = document.getElementById('aiSummaryArea');
  if (!area) return;
  area.innerHTML = '<div style="color:var(--muted);font-size:12px;padding:16px">Analyzing logs...</div>';

  try {
    const res  = await fetch('/api/ai/attack-summary');
    const data = await res.json();

    const levelColor = {
      LOW:"var(--green)", MEDIUM:"var(--amber)",
      HIGH:"var(--red)", CRITICAL:"#ff0000"
    };
    const color = levelColor[data.threat_level] || "var(--muted)";

    area.innerHTML = `
      <div style="padding:16px">
        <div style="display:flex;align-items:center;gap:12px;margin-bottom:16px">
          <div style="font-size:28px;font-weight:700;color:${color};font-family:var(--mono)">
            ${data.threat_level}
          </div>
          <div>
            <div style="font-size:11px;color:var(--dim);font-family:var(--mono)">THREAT LEVEL</div>
            <div style="font-size:12px;color:var(--muted)">${data.total_blocks} total blocks analyzed</div>
          </div>
        </div>

        <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:16px">
          <div style="background:var(--panel2);border-radius:8px;padding:12px">
            <div style="font-size:10px;color:var(--dim);font-family:var(--mono);text-transform:uppercase;margin-bottom:8px">🔴 Top Attacking IPs</div>
            ${data.top_attacking_ips.map(i=>`
              <div style="display:flex;justify-content:space-between;padding:4px 0;font-family:var(--mono);font-size:11px;border-bottom:1px solid var(--border)">
                <span style="color:var(--red);cursor:pointer" onclick="lookupGeoIP('${i.ip}')">${i.ip}</span>
                <span style="color:var(--text)">${i.count} hits</span>
              </div>`).join('')}
          </div>
          <div style="background:var(--panel2);border-radius:8px;padding:12px">
            <div style="font-size:10px;color:var(--dim);font-family:var(--mono);text-transform:uppercase;margin-bottom:8px">🔌 Top Targeted Ports</div>
            ${data.top_targeted_ports.map(p=>`
              <div style="display:flex;justify-content:space-between;padding:4px 0;font-family:var(--mono);font-size:11px;border-bottom:1px solid var(--border)">
                <span style="color:var(--amber)">${p.name} (${p.port})</span>
                <span style="color:var(--text)">${p.count} hits</span>
              </div>`).join('')}
          </div>
        </div>

        <div style="background:var(--panel2);border-radius:8px;padding:12px;margin-bottom:12px">
          <div style="font-size:10px;color:var(--dim);font-family:var(--mono);text-transform:uppercase;margin-bottom:8px">📊 Analysis</div>
          <div style="font-size:11px;color:var(--muted);margin-bottom:4px">⏰ Peak attack hour: ${data.peak_hour}</div>
          <div style="font-size:11px;color:${data.port_scan_detected?'var(--red)':'var(--green)'}">
            ${data.port_scan_detected ? '⚠️ Port scan detected — IP probed 50+ ports' : '✅ No port scanning detected'}
          </div>
        </div>

        <div style="background:rgba(0,230,118,0.05);border:1px solid rgba(0,230,118,0.2);border-radius:8px;padding:12px">
          <div style="font-size:10px;color:var(--dim);font-family:var(--mono);text-transform:uppercase;margin-bottom:8px">💡 Recommendations</div>
          ${data.recommendations.map(r=>`
            <div style="font-size:11px;color:var(--text);padding:3px 0">• ${r}</div>`).join('')}
        </div>
      </div>`;
  } catch(e) {
    area.innerHTML = '<div style="color:var(--red);padding:16px;font-size:12px">Failed to load analysis.</div>';
  }
}

let liveMonitorInterval = null;

function startLiveMonitor() {
  const area = document.getElementById('liveMonitorArea');
  if (!area) return;
  if (liveMonitorInterval) {
    clearInterval(liveMonitorInterval);
    liveMonitorInterval = null;
    document.getElementById('liveMonitorBtn').textContent = '▶ Start Live Monitor';
    return;
  }
  document.getElementById('liveMonitorBtn').textContent = '⏹ Stop';

  async function fetchLive() {
    try {
      const res  = await fetch('/api/logs/live');
      const data = await res.json();
      if (data.error) return;

      const rows = data.entries.map(e => {
        const color = e.action==='BLOCK'?'var(--red)':
                      e.action==='ALLOW'?'var(--green)':'var(--amber)';
        return `<div style="display:flex;gap:16px;padding:5px 0;
                            border-bottom:1px solid var(--border);
                            font-family:var(--mono);font-size:12px;
                            animation:fadeIn 0.3s ease">
          <span style="color:var(--dim);min-width:70px">${e.time||'--:--:--'}</span>
          <span style="color:${color};min-width:50px;font-weight:600">${e.action}</span>
          <span style="color:var(--text);min-width:160px;cursor:pointer"
                onclick="lookupGeoIP('${e.src}')">${e.src||'—'}</span>
          <span style="color:var(--muted)">→</span>
          <span style="color:var(--muted)">${e.dst||'—'}:${e.dpt||'?'}</span>
          <span style="color:var(--blue)">${e.proto||'—'}</span>
        </div>`;
      }).join('');

      area.innerHTML = rows ||
        '<div style="color:var(--dim);padding:16px;font-family:var(--mono)">No recent log entries</div>';
    } catch(e) {}
  }

  fetchLive();
  liveMonitorInterval = setInterval(fetchLive, 2000);
}

async function checkThreatIntel(ip) {
  if (!ip || ip === '—') return;
  showToast(`Checking threat intel for ${ip}...`, 'ok');
  try {
    const res  = await fetch(`/api/threat/${encodeURIComponent(ip)}`);
    const data = await res.json();

    if (data.error) {
      showToast(data.error, 'err');
      return;
    }

    const riskColor = {
      CRITICAL:'var(--red)', HIGH:'#ff8a50',
      MEDIUM:'var(--amber)', LOW:'var(--green)'
    };
    const color = riskColor[data.risk_level] || 'var(--muted)';

    const popup = document.createElement('div');
    popup.id = 'threatPopup';
    popup.innerHTML = `
      <div style="position:fixed;inset:0;background:rgba(0,0,0,0.7);z-index:599"
           onclick="document.getElementById('threatPopup').remove()"></div>
      <div style="position:fixed;top:50%;left:50%;transform:translate(-50%,-50%);
                  background:var(--panel);border:1px solid var(--border);
                  border-radius:12px;padding:24px;min-width:360px;max-width:440px;
                  z-index:600;box-shadow:0 8px 32px rgba(0,0,0,0.5)">
        <div style="display:flex;justify-content:space-between;margin-bottom:16px">
          <div style="font-size:14px;font-weight:600;color:var(--text)">
            🔴 Threat Intelligence — ${ip}
          </div>
          <button onclick="document.getElementById('threatPopup').remove()"
            style="background:none;border:none;color:var(--muted);font-size:18px;cursor:pointer">✕</button>
        </div>

        <div style="background:var(--panel2);border-radius:8px;padding:16px;
                    text-align:center;margin-bottom:16px">
          <div style="font-size:36px;font-weight:700;color:${color};
                      font-family:var(--mono)">${data.abuse_score}%</div>
          <div style="font-size:12px;color:var(--muted)">Abuse Confidence Score</div>
          <div style="font-size:14px;font-weight:600;color:${color};
                      margin-top:4px">${data.risk_level} RISK</div>
        </div>

        <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:16px">
          ${[
            ['Country',data.country],['ISP',data.isp],
            ['Domain',data.domain],['Usage Type',data.usage_type],
            ['Total Reports',data.total_reports],['Last Reported',data.last_reported?.slice(0,10)||'Never'],
            ['Tor Exit Node',data.is_tor?'⚠️ YES':'✅ No'],['Public IP',data.is_public?'Yes':'No'],
          ].map(([k,v])=>`
            <div style="background:var(--panel2);border-radius:6px;padding:8px">
              <div style="font-size:9px;color:var(--dim);font-family:var(--mono);
                          text-transform:uppercase;margin-bottom:3px">${k}</div>
              <div style="font-size:12px;color:var(--text);font-family:var(--mono)">${v}</div>
            </div>`).join('')}
        </div>

        <div style="display:flex;gap:8px">
          <button class="btn red" onclick="quickBlockIP('${ip}');
            document.getElementById('threatPopup').remove()">🚫 Block IP</button>
          <button class="btn" onclick="lookupGeoIP('${ip}')">🌍 GeoIP</button>
          <button class="btn" onclick="window.open('https://www.abuseipdb.com/check/${ip}','_blank')">
            🔗 Full Report
          </button>
        </div>
      </div>`;
    document.body.appendChild(popup);
  } catch(e) {
    showToast('Threat check failed', 'err');
  }
}
/* ============================================================
   WHOIS LOOKUP
   ============================================================ */
const whoisCache = {};

async function lookupWHOIS(ip) {
  if (!ip || ip === '—') return;

  if (whoisCache[ip]) {
    showWHOISPopup(ip, whoisCache[ip]);
    return;
  }

  showToast(`WHOIS lookup for ${ip}...`, 'ok');
  try {
    const res  = await fetch(`/api/whois/${encodeURIComponent(ip)}`);
    const data = await res.json();
    if (data.error) { showToast(data.error, 'err'); return; }
    whoisCache[ip] = data;
    showWHOISPopup(ip, data);
  } catch(e) {
    showToast('WHOIS lookup failed', 'err');
  }
}

function showWHOISPopup(ip, d) {
  const existing = document.getElementById('whoisPopup');
  if (existing) existing.remove();

  const fields = [
    ['IP Address',   d.ip],
    ['Reverse DNS',  d.rdns],
    ['Network Name', d.net_name],
    ['Network Range',d.net_range],
    ['Organization', d.org_name],
    ['Org Handle',   d.org_handle],
    ['Registered',   d.registered?.slice(0,10)||'Unknown'],
    ['Last Updated', d.updated?.slice(0,10)||'Unknown'],
  ];

  const popup = document.createElement('div');
  popup.id = 'whoisPopup';
  popup.innerHTML = `
    <div style="position:fixed;inset:0;background:rgba(0,0,0,0.7);z-index:599"
         onclick="document.getElementById('whoisPopup').remove()"></div>
    <div style="position:fixed;top:50%;left:50%;transform:translate(-50%,-50%);
                background:var(--panel);border:1px solid var(--border);
                border-radius:12px;padding:24px;min-width:380px;max-width:460px;
                z-index:600;box-shadow:0 8px 32px rgba(0,0,0,0.5)">
      <div style="display:flex;justify-content:space-between;margin-bottom:16px">
        <div style="font-size:14px;font-weight:600;color:var(--text)">
          📋 WHOIS — ${ip}
        </div>
        <button onclick="document.getElementById('whoisPopup').remove()"
          style="background:none;border:none;color:var(--muted);font-size:18px;cursor:pointer">✕</button>
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:16px">
        ${fields.map(([k,v])=>`
          <div style="background:var(--panel2);border-radius:6px;padding:10px">
            <div style="font-size:9px;color:var(--dim);font-family:var(--mono);
                        text-transform:uppercase;letter-spacing:0.08em;margin-bottom:4px">${k}</div>
            <div style="font-size:11px;color:var(--text);font-family:var(--mono);
                        word-break:break-all">${v||'—'}</div>
          </div>`).join('')}
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button class="btn red" onclick="quickBlockIP('${ip}');
          document.getElementById('whoisPopup').remove()">🚫 Block IP</button>
        <button class="btn" onclick="lookupGeoIP('${ip}')">🌍 GeoIP</button>
        <button class="btn" onclick="checkThreatIntel('${ip}')">🔴 Threat Intel</button>
        ${d.ref ? `<button class="btn" onclick="window.open('${d.ref}','_blank')">🔗 ARIN Full</button>` : ''}
      </div>
    </div>`;
  document.body.appendChild(popup);
}

/* ============================================================
   MULTI-SERVER MANAGEMENT
   ============================================================ */

function showAddServerForm() {
  const f = document.getElementById('addServerForm');
  if (f) f.style.display = f.style.display === 'none' ? 'block' : 'none';
}

async function addServer() {
  const payload = {
    name:         document.getElementById('sv_name')?.value.trim(),
    host:         document.getElementById('sv_host')?.value.trim(),
    port:         document.getElementById('sv_port')?.value || '22',
    username:     document.getElementById('sv_user')?.value.trim(),
    ssh_key_path: document.getElementById('sv_key')?.value.trim(),
    description:  document.getElementById('sv_desc')?.value.trim(),
    csrf_token:   csrfToken
  };

  if (!payload.name || !payload.host || !payload.username) {
    showToast('Name, host, and username are required', 'err');
    return;
  }

  try {
    const res  = await fetch('/api/servers', {
      method: 'POST', headers: authHeaders(),
      body:   JSON.stringify(payload)
    });
    const data = await res.json();
    showToast(data.message, data.success ? 'ok' : 'err');
    if (data.success) {
      showAddServerForm();
      loadServers();
    }
  } catch(e) { showToast('Failed to add server', 'err'); }
}

async function loadServers() {
  const area = document.getElementById('serverListArea');
  if (!area) return;

  try {
    const res  = await fetch('/api/servers');
    const data = await res.json();
    const servers = data.servers || [];

    if (!servers.length) {
      area.innerHTML = '<div style="text-align:center;padding:40px;color:var(--dim)">No servers configured.</div>';
      return;
    }

    area.innerHTML = `
      <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:14px;padding:16px">
        ${servers.map(s => `
          <div style="background:var(--panel2);border:1px solid var(--border);
                      border-radius:10px;padding:16px">
            <div style="display:flex;justify-content:space-between;margin-bottom:12px">
              <div style="font-size:14px;font-weight:600;color:var(--text)">
                🖥️ ${s.name}
              </div>
              <div class="pulse-dot" style="width:8px;height:8px;margin-top:4px"></div>
            </div>
            <div style="font-size:11px;font-family:var(--mono);color:var(--muted);line-height:1.8">
              <div>Host: <span style="color:var(--text)">${s.host}:${s.port}</span></div>
              <div>User: <span style="color:var(--text)">${s.username}</span></div>
              <div>Last seen: <span style="color:var(--text)">${s.last_seen?.slice(0,16)||'Never'}</span></div>
              ${s.description ? `<div>Info: <span style="color:var(--text)">${s.description}</span></div>` : ''}
            </div>
            <div style="display:flex;gap:6px;margin-top:12px;flex-wrap:wrap">
              <button class="btn green" style="font-size:11px;padding:5px 10px"
                onclick="checkServerStatus(${s.id},'${s.name}')">📊 Status</button>
              <button class="btn" style="font-size:11px;padding:5px 10px"
                onclick="manageServer(${s.id},'${s.name}')">⚙️ Manage</button>
              <button class="del-btn" onclick="deleteServer(${s.id},'${s.name}')">Remove</button>
            </div>
          </div>`).join('')}
      </div>`;
  } catch(e) {
    area.innerHTML = '<div style="color:var(--red);padding:16px">Failed to load servers.</div>';
  }
}

async function checkServerStatus(serverId, serverName) {
  showToast(`Checking ${serverName}...`, 'ok');
  try {
    const res  = await fetch(`/api/servers/${serverId}/status`);
    const data = await res.json();
    if (data.error) { showToast(data.error, 'err'); return; }

    const statusColor = data.active ? 'var(--green)' : 'var(--red)';
    showToast(
      `${serverName}: ${data.active ? 'ACTIVE' : 'INACTIVE'} | Default: ${data.default}`,
      data.active ? 'ok' : 'err'
    );
  } catch(e) { showToast('Cannot reach server', 'err'); }
}

async function deleteServer(serverId, serverName) {
  if (!confirm(`Remove server "${serverName}"?`)) return;
  try {
    const res  = await fetch(`/api/servers/${serverId}`, {
      method: 'DELETE', headers: authHeaders(),
      body:   JSON.stringify({ csrf_token: csrfToken })
    });
    const data = await res.json();
    showToast(data.message, data.success ? 'ok' : 'err');
    if (data.success) loadServers();
  } catch(e) { showToast('Failed to remove server', 'err'); }
}
/* ============================================================
   SCHEDULED AUTO BACKUP
   ============================================================ */

async function loadScheduleSettings() {
  try {
    const res  = await fetch('/api/backup/schedule');
    const data = await res.json();
    const en   = data.enabled === '1';
    setEl('sched_status',   en ? 'ON' : 'OFF');
    setEl('sched_interval', data.interval || 'daily');
    setEl('sched_last',     (data.last||'Never').slice(0,16).replace('T',' '));
    const el = document.getElementById('sched_status');
    if (el) el.style.color = en ? 'var(--green)' : 'var(--red)';
    const sel = document.getElementById('sched_interval_sel');
    if (sel) sel.value = data.interval || 'daily';
  } catch(e) {}
}

async function enableSchedule() {
  const interval = document.getElementById('sched_interval_sel')?.value || 'daily';
  const msg      = document.getElementById('sched_msg');
  try {
    const res  = await fetch('/api/backup/schedule', {
      method: 'POST', headers: authHeaders(),
      body:   JSON.stringify({ enabled:true, interval, csrf_token:csrfToken })
    });
    const data = await res.json();
    msg.textContent = data.success ? `✅ ${data.message}` : `❌ ${data.message}`;
    msg.style.color = data.success ? 'var(--green)' : 'var(--red)';
    if (data.success) loadScheduleSettings();
  } catch(e) {
    msg.textContent = '❌ Cannot reach server.';
    msg.style.color = 'var(--red)';
  }
}

async function disableSchedule() {
  const msg = document.getElementById('sched_msg');
  try {
    const res  = await fetch('/api/backup/schedule', {
      method: 'POST', headers: authHeaders(),
      body:   JSON.stringify({ enabled:false, interval:'daily', csrf_token:csrfToken })
    });
    const data = await res.json();
    msg.textContent = data.success ? '✅ Auto backup disabled.' : `❌ ${data.message}`;
    msg.style.color = data.success ? 'var(--green)' : 'var(--red)';
    if (data.success) loadScheduleSettings();
  } catch(e) {
    msg.textContent = '❌ Cannot reach server.';
    msg.style.color = 'var(--red)';
  }
}
/* ============================================================
   GEOIP WORLD MAP
   ============================================================ */

async function loadWorldMap() {
  const statsEl = document.getElementById('mapStats');
  const tbody   = document.getElementById('countryTableBody');
  const dots    = document.getElementById('attackDots');

  if (statsEl) statsEl.textContent = 'Loading...';
  if (tbody)   tbody.innerHTML = '<tr class="empty-row"><td colspan="4">Loading...</td></tr>';

  try {
    const res  = await fetch('/api/geoip/map-data');
    const data = await res.json();

    if (data.error) {
      showToast(data.error, 'err');
      return;
    }

    const countries = data.countries || [];
    if (statsEl) statsEl.textContent =
      `${data.total_blocked_ips} unique IPs · ${data.total_blocks} total blocks`;

    // Find max count for scaling
    const maxCount = Math.max(...countries.map(c => c.count), 1);

    // Render dots on SVG map
    // Convert lat/lng to SVG coordinates
    // SVG: x = (lng + 180) / 360 * 1000
    //      y = (90 - lat) / 180 * 500
    if (dots) {
      dots.innerHTML = countries.map(c => {
        const x    = ((c.lng + 180) / 360) * 1000;
        const y    = ((90 - c.lat) / 180) * 500;
        const r    = Math.max(4, Math.min(30, (c.count / maxCount) * 30));
        const pct  = c.count / maxCount;
        const fill = pct > 0.66 ? '#ef4444' :
                     pct > 0.33 ? '#f59e0b' : '#00c471';
        const ips  = (c.ips || []).slice(0,3).join(', ');

        return `
          <g onclick="lookupGeoIP('${(c.ips||[])[0]||''}')" style="cursor:pointer">
            <circle cx="${x}" cy="${y}" r="${r+4}"
                    fill="${fill}" opacity="0.15"/>
            <circle cx="${x}" cy="${y}" r="${r}"
                    fill="${fill}" opacity="0.8"
                    stroke="rgba(255,255,255,0.3)" stroke-width="1">
              <title>${c.country}: ${c.count} blocks\nTop IPs: ${ips}</title>
            </circle>
            <text x="${x}" y="${y-r-4}"
                  fill="${fill}" font-size="9"
                  font-family="monospace" text-anchor="middle"
                  style="pointer-events:none">
              ${c.country} (${c.count})
            </text>
          </g>`;
      }).join('');
    }

    // Country table
    if (tbody) {
      const sorted = [...countries].sort((a,b) => b.count - a.count);
      tbody.innerHTML = sorted.map(c => `
        <tr>
          <td style="color:var(--text);font-weight:600">${c.country}</td>
          <td style="color:var(--red);font-family:var(--mono)">${c.count}</td>
          <td style="color:var(--muted);font-family:var(--mono)">${(c.ips||[]).length}</td>
          <td style="color:var(--muted);font-family:var(--mono);cursor:pointer"
              onclick="lookupGeoIP('${(c.ips||[])[0]||''}')">
            ${(c.ips||[])[0]||'—'}
          </td>
        </tr>`).join('') ||
        '<tr class="empty-row"><td colspan="4">No attack data available</td></tr>';
    }

  } catch(e) {
    showToast('Failed to load map data', 'err');
  }
}
async function loadAttackBarMap() {
  const area = document.getElementById('attackBarMapArea');
  if (!area) return;
  area.innerHTML = '<div style="color:var(--muted);padding:16px;font-family:var(--mono);text-align:center">Loading map data...</div>';

  try {
    const res  = await fetch('/api/geoip/map-data');
    const data = await res.json();
    if (data.error) { area.innerHTML=`<div style="color:var(--red);padding:16px">${data.error}</div>`; return; }

    const countries = [...(data.countries||[])].sort((a,b)=>b.count-a.count).slice(0,15);
    const maxCount  = Math.max(...countries.map(c=>c.count), 1);

    const FLAG_EMOJIS = {
      CN:"🇨🇳",RU:"🇷🇺",US:"🇺🇸",IN:"🇮🇳",BR:"🇧🇷",DE:"🇩🇪",
      FR:"🇫🇷",GB:"🇬🇧",KR:"🇰🇷",JP:"🇯🇵",VN:"🇻🇳",TW:"🇹🇼",
      NG:"🇳🇬",UA:"🇺🇦",TR:"🇹🇷",NL:"🇳🇱",ID:"🇮🇩",PK:"🇵🇰"
    };

    area.innerHTML = `
      <div style="padding:16px">
        <div style="font-size:11px;color:var(--dim);font-family:var(--mono);
                    text-transform:uppercase;margin-bottom:14px">
          Top ${countries.length} Attack Origins — ${data.total_blocks} total blocks
        </div>
        ${countries.map((c,i) => {
          const pct  = Math.round((c.count / maxCount) * 100);
          const flag = FLAG_EMOJIS[c.country] || '🌐';
          const barColor = pct>75?'#ef4444':pct>50?'#f59e0b':pct>25?'#3b82f6':'#00c471';
          return `
            <div style="margin-bottom:10px">
              <div style="display:flex;justify-content:space-between;
                          margin-bottom:4px;font-size:12px">
                <div style="display:flex;align-items:center;gap:8px">
                  <span style="font-size:18px">${flag}</span>
                  <span style="color:var(--text);font-family:var(--mono);font-weight:600">
                    ${c.country}
                  </span>
                  <span style="font-size:10px;color:var(--dim)">${c.ips?.length||0} IPs</span>
                </div>
                <span style="color:${barColor};font-family:var(--mono);font-weight:700">
                  ${c.count.toLocaleString()}
                </span>
              </div>
              <div style="background:var(--panel2);border-radius:4px;height:12px;overflow:hidden">
                <div style="width:${pct}%;height:100%;background:${barColor};
                            border-radius:4px;transition:width 0.8s ease;
                            position:relative">
                  <div style="position:absolute;right:4px;top:0;line-height:12px;
                              font-size:8px;color:white;font-family:monospace">
                    ${pct}%
                  </div>
                </div>
              </div>
            </div>`;
        }).join('')}
      </div>`;
  } catch(e) {
    area.innerHTML='<div style="color:var(--red);padding:16px">Failed to load map data.</div>';
  }
}

/* ============================================================
   TWO-FACTOR AUTHENTICATION
   ============================================================ */

async function setup2FA() {
  const area = document.getElementById('tfaSetupArea');
  const msg  = document.getElementById('tfa_msg');
  msg.textContent = '⏳ Generating QR code...';

  try {
    const res  = await fetch('/api/2fa/setup');
    const data = await res.json();
    if (data.error) { showToast(data.error,'err'); return; }

    const qr = document.getElementById('tfaQRCode');
    if (qr) qr.src = data.qr_code;
    if (area) area.style.display = 'block';

    msg.textContent = `Secret: ${data.secret} — or scan QR code`;
    msg.style.color = 'var(--muted)';
    showToast('QR code generated — scan with authenticator app', 'ok');
  } catch(e) {
    msg.textContent = '❌ Setup failed.';
    msg.style.color = 'var(--red)';
  }
}

async function enable2FA() {
  const otp = document.getElementById('tfa_otp')?.value.trim();
  const msg = document.getElementById('tfa_msg');
  if (!otp || otp.length !== 6) {
    msg.textContent = '❌ Enter 6-digit OTP first.';
    msg.style.color = 'var(--red)';
    return;
  }
  try {
    const res  = await fetch('/api/2fa/verify', {
      method:'POST', headers:authHeaders(),
      body: JSON.stringify({ otp, csrf_token:csrfToken })
    });
    const data = await res.json();
    msg.textContent = data.success ? '✅ 2FA enabled! Next login will require OTP.' : '❌ '+data.message;
    msg.style.color = data.success ? 'var(--green)' : 'var(--red)';
    if (data.success) {
      document.getElementById('tfaSetupArea').style.display = 'none';
      document.getElementById('tfaStatus').textContent = '🔐 2FA: ENABLED';
      document.getElementById('tfaStatus').style.color = 'var(--green)';
    }
  } catch(e) {
    msg.textContent = '❌ Cannot reach server.';
    msg.style.color = 'var(--red)';
  }
}

async function disable2FA() {
  if (!confirm('Disable 2FA? Your account will be protected by password only.')) return;
  const msg = document.getElementById('tfa_msg');
  try {
    const res  = await fetch('/api/2fa/disable', {
      method:'POST', headers:authHeaders(),
      body: JSON.stringify({ csrf_token:csrfToken })
    });
    const data = await res.json();
    msg.textContent = data.success ? '✅ 2FA disabled.' : '❌ '+data.message;
    msg.style.color = data.success ? 'var(--green)' : 'var(--red)';
    if (data.success) {
      document.getElementById('tfaStatus').textContent = '2FA: DISABLED';
      document.getElementById('tfaStatus').style.color = 'var(--red)';
    }
  } catch(e) {
    msg.textContent = '❌ Cannot reach server.';
    msg.style.color = 'var(--red)';
  }
}
/* ============================================================
   AI THREAT DETECTION
   ============================================================ */
async function loadThreatDetection() {
  const area = document.getElementById('threatDetectArea');
  if (!area) return;
  area.innerHTML = '<div style="color:var(--muted);padding:20px;font-family:var(--mono);text-align:center">🔍 Analyzing logs...</div>';

  try {
    const res  = await fetch('/api/threat/detect');
    const data = await res.json();
    if (data.error) { area.innerHTML = `<div style="color:var(--red);padding:16px">${data.error}</div>`; return; }

    const threats = data.threats || [];
    const lvlColor = { HIGH:"var(--red)", MEDIUM:"var(--amber)", LOW:"var(--green)" };
    const lvlIcon  = { HIGH:"🔴", MEDIUM:"🟠", LOW:"🟢" };
    const typeLabels = {
      SSH_BRUTE_FORCE: "SSH Brute Force",
      PORT_SCAN:       "Port Scan",
      DATABASE_PROBE:  "Database Probe",
      RDP_BRUTE_FORCE: "RDP Brute Force",
      WEB_PROBE:       "Web Probe",
      REPEAT_ATTACKER: "Repeat Attacker",
      UNKNOWN:         "Unknown"
    };

    area.innerHTML = `
      <!-- Summary cards -->
      <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:12px;padding:16px 16px 0">
        <div class="stat-card red">
          <div class="stat-emoji">🔴</div>
          <div class="stat-value red">${data.high_threats}</div>
          <div class="stat-label">High Threats</div>
        </div>
        <div class="stat-card amber">
          <div class="stat-emoji">🟠</div>
          <div class="stat-value amber">${data.medium_threats}</div>
          <div class="stat-label">Medium Threats</div>
        </div>
        <div class="stat-card blue">
          <div class="stat-emoji">📊</div>
          <div class="stat-value blue">${data.total_ips_analyzed}</div>
          <div class="stat-label">IPs Analyzed</div>
        </div>
      </div>

      <!-- Threat list -->
      <div style="padding:16px">
        ${threats.length === 0
          ? '<div style="text-align:center;padding:40px;color:var(--dim);font-family:var(--mono)">✅ No threats detected</div>'
          : threats.map(t => `
            <div style="background:var(--panel2);border:1px solid var(--border);
                        border-left:4px solid ${lvlColor[t.threat_level]};
                        border-radius:8px;padding:14px;margin-bottom:10px">
              <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
                <div style="display:flex;align-items:center;gap:10px">
                  <span style="font-size:18px">${lvlIcon[t.threat_level]}</span>
                  <div>
                    <div style="font-size:13px;font-weight:600;color:var(--text);
                                font-family:var(--mono)">${t.ip}</div>
                    <div style="font-size:11px;color:${lvlColor[t.threat_level]};font-weight:600">
                      ${typeLabels[t.attack_type]||t.attack_type}
                    </div>
                  </div>
                </div>
                <div style="text-align:right">
                  <div style="font-size:20px;font-weight:700;color:var(--red);
                              font-family:var(--mono)">${t.count}</div>
                  <div style="font-size:10px;color:var(--dim)">attempts</div>
                </div>
              </div>
              <div style="font-size:11px;color:var(--muted);margin-bottom:8px;font-family:var(--mono)">
                ${t.evidence.map(e => `• ${e}`).join('<br>')}
              </div>
              <div style="font-size:11px;color:var(--blue);margin-bottom:10px">
                💡 ${t.recommendation}
              </div>
              <div style="display:flex;gap:6px;flex-wrap:wrap">
                <button class="btn red" style="font-size:10px;padding:4px 10px"
                  onclick="autoBlockIP('${t.ip}','${typeLabels[t.attack_type]||t.attack_type}')">
                  🚫 Block Now
                </button>
                <button class="btn" style="font-size:10px;padding:4px 10px"
                  onclick="lookupGeoIP('${t.ip}')">🌍 GeoIP</button>
                <button class="btn" style="font-size:10px;padding:4px 10px"
                  onclick="checkThreatIntel('${t.ip}')">🔴 Intel</button>
              </div>
            </div>`).join('')}
      </div>`;
  } catch(e) {
    area.innerHTML = '<div style="color:var(--red);padding:16px">Failed to load threat analysis.</div>';
  }
}
/* ============================================================
   AUTOMATIC IP BLOCKING
   ============================================================ */
async function loadAutoBlockSettings() {
  try {
    const res  = await fetch('/api/autoblock/settings');
    const data = await res.json();
    setInputVal('ab_threshold', data.threshold || '20');
    setInputVal('ab_window',    data.window    || '60');
    const statusEl = document.getElementById('ab_status');
    if (statusEl) {
      statusEl.textContent = data.enabled === '1' ? 'ACTIVE' : 'OFF';
      statusEl.style.color = data.enabled === '1' ? 'var(--green)' : 'var(--red)';
    }
  } catch(e) {}
}

async function saveAutoBlockSettings(enable) {
  const msg       = document.getElementById('ab_msg');
  const threshold = document.getElementById('ab_threshold')?.value || '20';
  const window_m  = document.getElementById('ab_window')?.value    || '60';
  try {
    const res  = await fetch('/api/autoblock/settings', {
      method: 'POST', headers: authHeaders(),
      body:   JSON.stringify({
        enabled: enable, threshold, window: window_m, csrf_token: csrfToken
      })
    });
    const data = await res.json();
    if (msg) {
      msg.textContent = data.success ? `✅ ${data.message}` : `❌ ${data.message}`;
      msg.style.color = data.success ? 'var(--green)' : 'var(--red)';
    }
    if (data.success) loadAutoBlockSettings();
  } catch(e) {
    if (msg) { msg.textContent = '❌ Cannot reach server.'; msg.style.color='var(--red)'; }
  }
}

async function loadAutoBlockHistory() {
  const tbody = document.getElementById('autoBlockHistory');
  if (!tbody) return;
  try {
    const res  = await fetch('/api/autoblock/history');
    const data = await res.json();
    const rows = data.auto_blocked || [];
    tbody.innerHTML = rows.length
      ? rows.map(r=>`<tr>
          <td style="color:var(--red);font-family:var(--mono)">${r.ip_address}</td>
          <td style="color:var(--muted);font-size:11px">${r.reason}</td>
          <td style="color:var(--dim);font-size:11px">${r.blocked_at?.slice(0,16)||'—'}</td>
        </tr>`).join('')
      : '<tr class="empty-row"><td colspan="3">No auto-blocks yet</td></tr>';
  } catch(e) {}
}

async function autoBlockIP(ip, reason) {
  try {
    const res  = await fetch('/api/db/blocked-ips', {
      method: 'POST', headers: authHeaders(),
      body:   JSON.stringify({ ip_address:ip, reason:`Manual block — ${reason}`, csrf_token:csrfToken })
    });
    const data = await res.json();
    showToast(data.message, data.success ? 'ok' : 'err');
  } catch(e) { showToast('Block failed', 'err'); }
}
/* ============================================================
   AI ASSISTANT CHATBOT
   ============================================================ */
const chatHistory = [];

async function sendChatMessage() {
  const input = document.getElementById('chatInput');
  const log   = document.getElementById('chatLog');
  if (!input || !log) return;

  const q = input.value.trim();
  if (!q) return;
  input.value = '';

  // Add user message
  chatHistory.push({ role:'user', text:q });
  renderChat();

  try {
    const res  = await fetch('/api/ai/chat', {
      method: 'POST', headers: authHeaders(),
      body:   JSON.stringify({ question:q, csrf_token:csrfToken })
    });
    const data = await res.json();
    chatHistory.push({ role:'ai', text: data.answer || 'No response.' });
    renderChat();
  } catch(e) {
    chatHistory.push({ role:'ai', text:'❌ Cannot reach server.' });
    renderChat();
  }
}

function renderChat() {
  const log = document.getElementById('chatLog');
  if (!log) return;
  log.innerHTML = chatHistory.map(m => `
    <div style="display:flex;gap:10px;margin-bottom:12px;
                flex-direction:${m.role==='user'?'row-reverse':'row'}">
      <div style="width:32px;height:32px;border-radius:50%;
                  background:${m.role==='user'?'var(--blue)':'#1e3a5f'};
                  display:flex;align-items:center;justify-content:center;
                  font-size:14px;flex-shrink:0">
        ${m.role==='user'?'👤':'🛡️'}
      </div>
      <div style="max-width:75%;background:${m.role==='user'?'rgba(26,86,219,0.2)':'var(--panel2)'};
                  border:1px solid var(--border);border-radius:10px;
                  padding:10px 14px;font-size:12px;color:var(--text);
                  font-family:var(--mono);line-height:1.6;white-space:pre-line">
        ${m.text}
      </div>
    </div>`).join('');
  log.scrollTop = log.scrollHeight;
}

function chatKeyPress(e) {
  if (e.key === 'Enter' && !e.shiftKey) {
    e.preventDefault();
    sendChatMessage();
  }
}

function askQuick(q) {
  const input = document.getElementById('chatInput');
  if (input) { input.value = q; sendChatMessage(); }
}
/* ============================================================
   FIREWALL HEALTH SCORE
   ============================================================ */
async function loadHealthScore() {
  const area = document.getElementById('healthScoreArea');
  if (!area) return;
  area.innerHTML = '<div style="color:var(--muted);padding:20px;text-align:center;font-family:var(--mono)">Calculating health score...</div>';

  try {
    const res  = await fetch('/api/health/score');
    const data = await res.json();
    const color = data.score>=90?'var(--green)':data.score>=70?'var(--amber)':'var(--red)';

    area.innerHTML = `
      <div style="padding:24px">
        <!-- Score display -->
        <div style="text-align:center;margin-bottom:24px">
          <div style="font-size:72px;font-weight:700;color:${color};
                      font-family:var(--mono);line-height:1">${data.score}</div>
          <div style="font-size:18px;color:${color};font-weight:600">/100</div>
          <div style="font-size:24px;font-weight:700;color:${color};margin-top:4px">
            Grade: ${data.grade}
          </div>
          <div style="font-size:14px;color:var(--muted);margin-top:4px">${data.status}</div>

          <!-- Progress bar -->
          <div style="background:var(--panel2);border-radius:20px;
                      height:12px;margin:16px auto;max-width:300px;overflow:hidden">
            <div style="height:100%;width:${data.score}%;background:${color};
                        border-radius:20px;transition:width 1s ease"></div>
          </div>
        </div>

        <!-- Checks -->
        <div style="display:grid;gap:8px">
          ${data.checks.map(c=>`
            <div style="display:flex;align-items:center;gap:12px;
                        background:var(--panel2);border-radius:8px;padding:10px 14px;
                        border-left:3px solid ${c.pass?'var(--green)':'var(--red)'}">
              <span style="font-size:16px">${c.pass?'✅':'❌'}</span>
              <span style="font-size:12px;color:${c.pass?'var(--text)':'var(--red)'};
                           font-family:var(--mono)">${c.msg}</span>
            </div>`).join('')}
        </div>
      </div>`;
  } catch(e) {
    area.innerHTML = '<div style="color:var(--red);padding:16px">Failed to load health score.</div>';
  }
}
/* ============================================================
   SCHEDULED EMAIL REPORTS
   ============================================================ */
async function loadEmailReportSettings() {
  try {
    const res  = await fetch('/api/reports/email-schedule');
    const data = await res.json();
    const el   = document.getElementById('er_status');
    if (el) {
      el.textContent = data.enabled==='1' ? 'ACTIVE' : 'OFF';
      el.style.color = data.enabled==='1' ? 'var(--green)' : 'var(--red)';
    }
    setInputVal('er_schedule', data.schedule || 'weekly');
    setEl('er_last', (data.last||'Never').slice(0,16).replace('T',' '));
    setEl('er_to',   data.to_email||'Not configured');
  } catch(e) {}
}

async function saveEmailReportSettings(enable) {
  const msg      = document.getElementById('er_msg');
  const schedule = document.getElementById('er_schedule')?.value || 'weekly';
  try {
    const res  = await fetch('/api/reports/email-schedule', {
      method:'POST', headers:authHeaders(),
      body: JSON.stringify({ enabled:enable, schedule, csrf_token:csrfToken })
    });
    const data = await res.json();
    if (msg) {
      msg.textContent = data.success ? `✅ ${data.message}` : `❌ ${data.message}`;
      msg.style.color = data.success ? 'var(--green)' : 'var(--red)';
    }
    if (data.success) loadEmailReportSettings();
  } catch(e) {
    if (msg) { msg.textContent='❌ Failed'; msg.style.color='var(--red)'; }
  }
}

async function sendReportNow() {
  const msg = document.getElementById('er_msg');
  if (msg) { msg.textContent='⏳ Sending...'; msg.style.color='var(--muted)'; }
  try {
    const res  = await fetch('/api/reports/email-now', {
      method:'POST', headers:authHeaders(),
      body: JSON.stringify({ csrf_token:csrfToken })
    });
    const data = await res.json();
    if (msg) {
      msg.textContent = data.success ? '✅ Report sent to email!' : '❌ '+data.message;
      msg.style.color = data.success ? 'var(--green)' : 'var(--red)';
    }
  } catch(e) {
    if (msg) { msg.textContent='❌ Failed'; msg.style.color='var(--red)'; }
  }
}
/* ============================================================
   NETWORK SCANNER
   ============================================================ */
async function runNetworkScan() {
  const area = document.getElementById('scanArea');
  if (!area) return;
  area.innerHTML = '<div style="text-align:center;padding:30px;color:var(--muted);font-family:var(--mono)">🔍 Scanning 18 common ports...</div>';

  try {
    const res  = await fetch('/api/network/scan');
    const data = await res.json();
    const riskColor = { HIGH:'var(--red)', MEDIUM:'var(--amber)', LOW:'var(--green)' };

    area.innerHTML = `
      <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:12px;padding:16px 16px 0">
        <div class="stat-card blue">
          <div class="stat-emoji">🔌</div>
          <div class="stat-value blue">${data.total_open}</div>
          <div class="stat-label">Open Ports</div>
        </div>
        <div class="stat-card red">
          <div class="stat-emoji">🔴</div>
          <div class="stat-value red">${data.high_risk}</div>
          <div class="stat-label">High Risk</div>
        </div>
        <div class="stat-card amber">
          <div class="stat-emoji">🟠</div>
          <div class="stat-value amber">${data.medium_risk}</div>
          <div class="stat-label">Medium Risk</div>
        </div>
      </div>

      <div style="padding:16px">
        <table class="rules-table">
          <thead><tr><th>Port</th><th>Service</th><th>State</th><th>Risk</th><th>UFW Rule</th><th>Note</th></tr></thead>
          <tbody>
            ${data.open_ports.length
              ? data.open_ports.map(f=>`<tr>
                  <td style="font-family:var(--mono);font-weight:600">${f.port}</td>
                  <td style="color:var(--text)">${f.service}</td>
                  <td><span class="tag tag-allow">OPEN</span></td>
                  <td><span style="color:${riskColor[f.risk]};font-weight:600;font-family:var(--mono)">${f.risk}</span></td>
                  <td>${f.has_ufw_rule?'<span class="tag tag-allow">YES</span>':'<span class="tag tag-deny">NONE</span>'}</td>
                  <td style="font-size:11px;color:var(--muted)">${f.note}</td>
                </tr>`).join('')
              : '<tr class="empty-row"><td colspan="6">No open ports found — system is well secured</td></tr>'}
          </tbody>
        </table>
      </div>`;
  } catch(e) {
    area.innerHTML = '<div style="color:var(--red);padding:16px">Scan failed — admin access required.</div>';
  }
}
/* ============================================================
   AI WEEKLY SUMMARY
   ============================================================ */
async function loadWeeklySummary() {
  const area = document.getElementById('weeklySummaryArea');
  if (!area) return;
  area.innerHTML = '<div style="color:var(--muted);padding:20px;text-align:center;font-family:var(--mono)">📝 Generating summary...</div>';

  try {
    const res  = await fetch('/api/ai/weekly-summary');
    const data = await res.json();
    const s    = data.stats || {};

    area.innerHTML = `
      <div style="padding:20px">
        <!-- AI Generated text -->
        <div style="background:var(--panel2);border-radius:10px;
                    border-left:4px solid var(--blue);padding:20px;margin-bottom:20px">
          <div style="font-size:11px;color:var(--dim);font-family:var(--mono);
                      text-transform:uppercase;letter-spacing:0.1em;margin-bottom:12px">
            🤖 AI Generated Summary — Last 7 Days
          </div>
          ${(data.paragraphs||[data.summary]).map(p=>`
            <p style="font-size:13px;color:var(--text);line-height:1.8;
                      margin:0 0 12px;font-family:Calibri,sans-serif">${p}</p>
          `).join('')}
        </div>

        <!-- Stats row -->
        <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:10px">
          <div style="background:var(--panel2);border-radius:8px;padding:14px;text-align:center">
            <div style="font-size:22px;font-weight:700;color:var(--red);font-family:var(--mono)">${s.block_count?.toLocaleString()||0}</div>
            <div style="font-size:10px;color:var(--dim)">Blocked</div>
          </div>
          <div style="background:var(--panel2);border-radius:8px;padding:14px;text-align:center">
            <div style="font-size:16px;font-weight:600;color:var(--amber);font-family:var(--mono)">${s.top_ip||'None'}</div>
            <div style="font-size:10px;color:var(--dim)">Top Attacker</div>
          </div>
          <div style="background:var(--panel2);border-radius:8px;padding:14px;text-align:center">
            <div style="font-size:16px;font-weight:600;color:var(--blue);font-family:var(--mono)">${s.top_port_name||s.top_port||'None'}</div>
            <div style="font-size:10px;color:var(--dim)">Top Target Port</div>
          </div>
          <div style="background:var(--panel2);border-radius:8px;padding:14px;text-align:center">
            <div style="font-size:22px;font-weight:700;color:var(--green);font-family:var(--mono)">${s.auto_blocked||0}</div>
            <div style="font-size:10px;color:var(--dim)">Auto-Blocked</div>
          </div>
        </div>
      </div>`;
  } catch(e) {
    area.innerHTML = '<div style="color:var(--red);padding:16px">Failed to generate summary.</div>';
  }
}
async function checkMultiThreat(ip) {
  if (!ip || ip==='—') return;
  showToast(`Checking ${ip} across 3 threat databases...`, 'ok');

  try {
    const res  = await fetch(`/api/threat/multi/${encodeURIComponent(ip)}`);
    const data = await res.json();
    if (data.error) { showToast(data.error,'err'); return; }

    const popup = document.createElement('div');
    popup.id = 'multiThreatPopup';
    popup.innerHTML = `
      <div style="position:fixed;inset:0;background:rgba(0,0,0,0.7);z-index:599"
           onclick="document.getElementById('multiThreatPopup').remove()"></div>
      <div style="position:fixed;top:50%;left:50%;transform:translate(-50%,-50%);
                  background:var(--panel);border:1px solid var(--border);
                  border-radius:12px;padding:24px;min-width:480px;max-width:560px;
                  z-index:600;box-shadow:0 8px 32px rgba(0,0,0,0.5)">
        <div style="display:flex;justify-content:space-between;margin-bottom:16px">
          <div>
            <div style="font-size:14px;font-weight:600;color:var(--text)">
              🔴 Multi-Source Threat Intelligence
            </div>
            <div style="font-size:12px;font-family:var(--mono);color:var(--muted)">${ip}</div>
          </div>
          <div style="text-align:right">
            <div style="font-size:14px;font-weight:700;color:${data.overall_color}">${data.overall_risk}</div>
            <button onclick="document.getElementById('multiThreatPopup').remove()"
              style="background:none;border:none;color:var(--muted);font-size:18px;cursor:pointer">✕</button>
          </div>
        </div>

        <div style="display:grid;gap:10px;margin-bottom:16px">
          ${data.sources.map(s=>`
            <div style="background:var(--panel2);border-radius:8px;padding:14px;
                        border-left:4px solid ${s.color||'#8b949e'}">
              <div style="display:flex;justify-content:space-between;margin-bottom:6px">
                <div style="font-size:12px;font-weight:600;color:var(--text)">${s.name}</div>
                <div style="font-size:12px;font-weight:700;color:${s.color||'#8b949e'}">${s.risk||'UNKNOWN'}</div>
              </div>
              ${s.error
                ? `<div style="font-size:10px;color:var(--amber)">${s.error}</div>`
                : `<div style="font-size:11px;color:var(--muted);font-family:var(--mono)">${s.confidence}</div>`
              }
              ${s.url && !s.error
                ? `<a href="${s.url}" target="_blank"
                     style="font-size:10px;color:var(--blue);text-decoration:none">View full report →</a>`
                : ''}
            </div>`).join('')}
        </div>

        <div style="display:flex;gap:8px">
          <button class="btn red" onclick="quickBlockIP('${ip}');
            document.getElementById('multiThreatPopup').remove()">🚫 Block IP</button>
          <button class="btn" onclick="lookupGeoIP('${ip}')">🌍 GeoIP</button>
          <button class="btn" onclick="lookupWHOIS('${ip}')">📋 WHOIS</button>
        </div>
      </div>`;
    document.body.appendChild(popup);
  } catch(e) { showToast('Threat check failed','err'); }
}
async function loadSecurityRecommendations() {
  const area = document.getElementById('secRecsArea');
  if (!area) return;
  area.innerHTML = '<div style="color:var(--muted);padding:20px;text-align:center;font-family:var(--mono)">Analyzing security configuration...</div>';

  try {
    const res  = await fetch('/api/security/recommendations');
    const data = await res.json();
    const recs = data.recommendations || [];

    area.innerHTML = `
      <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:12px;padding:16px 16px 0">
        <div class="stat-card red">
          <div class="stat-emoji">🔴</div>
          <div class="stat-value red">${data.high}</div>
          <div class="stat-label">High Priority</div>
        </div>
        <div class="stat-card amber">
          <div class="stat-emoji">🟠</div>
          <div class="stat-value amber">${data.medium}</div>
          <div class="stat-label">Medium Priority</div>
        </div>
        <div class="stat-card green">
          <div class="stat-emoji">✅</div>
          <div class="stat-value green">${data.ok}</div>
          <div class="stat-label">Passing Checks</div>
        </div>
      </div>
      <div style="padding:16px">
        ${recs.map(r=>`
          <div style="background:var(--panel2);border-radius:8px;padding:14px;
                      margin-bottom:10px;
                      border-left:4px solid ${r.severity==='HIGH'?'var(--red)':r.severity==='MEDIUM'?'var(--amber)':r.severity==='OK'?'var(--green)':'var(--blue)'}">
            <div style="display:flex;align-items:center;gap:10px;margin-bottom:6px">
              <span style="font-size:18px">${r.icon}</span>
              <span style="font-size:13px;font-weight:600;color:var(--text)">${r.title}</span>
            </div>
            <div style="font-size:11px;color:var(--muted);margin-bottom:8px">${r.detail}</div>
            ${r.action ? `
              <div style="background:var(--panel);border-radius:6px;padding:8px;
                          font-family:var(--mono);font-size:11px;color:var(--text)">
                💡 Fix: ${r.action}
              </div>` : ''}
          </div>`).join('')}
      </div>`;
  } catch(e) {
    area.innerHTML='<div style="color:var(--red);padding:16px">Failed to load recommendations.</div>';
  }
}
async function loadRuleSuggestions() {
  const area = document.getElementById('suggestionsArea');
  if (!area) return;
  area.innerHTML = '<div style="color:var(--muted);padding:16px;text-align:center;font-family:var(--mono)">Analyzing...</div>';

  try {
    const res  = await fetch('/api/suggestions?threshold=50');
    const data = await res.json();
    const sugg = data.suggestions || [];

    area.innerHTML = sugg.length === 0
      ? '<div style="text-align:center;padding:40px;color:var(--dim);font-family:var(--mono)">✅ No IPs currently meet the blocking threshold</div>'
      : `<div style="padding:16px">
          <div style="font-size:11px;color:var(--dim);font-family:var(--mono);
                      text-transform:uppercase;margin-bottom:12px">
            ${sugg.length} IPs recommended for permanent blocking
          </div>
          ${sugg.map(s=>`
            <div style="background:var(--panel2);border:1px solid var(--border);
                        border-left:4px solid ${s.urgency==='HIGH'?'var(--red)':'var(--amber)'};
                        border-radius:8px;padding:14px;margin-bottom:10px;
                        display:flex;justify-content:space-between;align-items:center">
              <div>
                <div style="font-size:13px;font-weight:600;color:var(--text);
                            font-family:var(--mono)">${s.ip}</div>
                <div style="font-size:11px;color:var(--muted);margin-top:4px">${s.reason}</div>
                <div style="font-size:11px;color:var(--dim);margin-top:2px">
                  ${s.count} attempts · ${s.unique_ports} unique ports
                </div>
              </div>
              <div style="display:flex;gap:6px">
                <button class="btn red" style="font-size:11px;padding:6px 14px;white-space:nowrap"
                  onclick="autoBlockIP('${s.ip}','Suggested block — ${s.count} attempts')
                           .then(()=>loadRuleSuggestions())">
                  🚫 Block Now
                </button>
                <button class="btn" style="font-size:11px;padding:6px 10px"
                  onclick="lookupGeoIP('${s.ip}')">🌍</button>
              </div>
            </div>`).join('')}
        </div>`;
  } catch(e) {
    area.innerHTML='<div style="color:var(--red);padding:16px">Failed to load suggestions.</div>';
  }
}
async function simulateRule() {
  const area = document.getElementById('simResultArea');
  if (!area) return;

  const payload = {
    action:   document.getElementById('sim_action')?.value  || 'allow',
    port:     document.getElementById('sim_port')?.value    || '',
    protocol: document.getElementById('sim_proto')?.value   || 'tcp',
    from:     document.getElementById('sim_from')?.value    || 'any',
    csrf_token: csrfToken
  };

  if (!payload.port) {
    area.innerHTML = '<div style="color:var(--red);padding:12px">Please enter a port number.</div>';
    return;
  }

  try {
    const res  = await fetch('/api/simulate', {
      method:'POST', headers:authHeaders(),
      body: JSON.stringify(payload)
    });
    const data = await res.json();

    if (!data.success) {
      area.innerHTML = `<div style="color:var(--red);padding:12px">❌ ${data.message}</div>`;
      return;
    }

    const safeColor = data.safe_to_apply ? 'var(--green)' : 'var(--amber)';
    const safeText  = data.safe_to_apply ? '✅ Safe to apply' : '⚠️ Review before applying';

    area.innerHTML = `
      <div style="border:2px solid ${safeColor};border-radius:10px;padding:16px;margin-top:14px">
        <div style="display:flex;justify-content:space-between;margin-bottom:14px">
          <div style="font-size:13px;font-weight:600;color:var(--text)">Simulation Result</div>
          <div style="font-size:12px;font-weight:700;color:${safeColor}">${safeText}</div>
        </div>

        <div style="background:var(--panel2);border-radius:6px;padding:10px;
                    font-family:var(--mono);font-size:12px;color:var(--text);margin-bottom:12px">
          $ ${data.ufw_command}
        </div>

        ${data.impact.length ? `
          <div style="margin-bottom:10px">
            <div style="font-size:10px;color:var(--dim);font-family:var(--mono);
                        text-transform:uppercase;margin-bottom:6px">Impact</div>
            ${data.impact.map(i=>`<div style="font-size:11px;color:var(--text);padding:2px 0">• ${i}</div>`).join('')}
          </div>` : ''}

        ${data.warnings.length ? `
          <div style="background:rgba(245,158,11,0.1);border-radius:6px;
                      padding:10px;margin-bottom:10px">
            <div style="font-size:10px;color:var(--amber);font-family:var(--mono);
                        text-transform:uppercase;margin-bottom:6px">⚠️ Warnings</div>
            ${data.warnings.map(w=>`<div style="font-size:11px;color:var(--amber);padding:2px 0">• ${w}</div>`).join('')}
          </div>` : ''}

        ${data.conflicts.length ? `
          <div style="background:rgba(239,68,68,0.1);border-radius:6px;
                      padding:10px;margin-bottom:10px">
            <div style="font-size:10px;color:var(--red);font-family:var(--mono);
                        text-transform:uppercase;margin-bottom:6px">❌ Conflicts</div>
            ${data.conflicts.map(c=>`<div style="font-size:11px;color:var(--red);padding:2px 0">• ${c}</div>`).join('')}
          </div>` : ''}

        <div style="display:flex;gap:8px;margin-top:12px">
          ${data.safe_to_apply
            ? `<button class="btn green" onclick="applySimulatedRule('${payload.action}','${payload.port}','${payload.protocol}','${payload.from}')">
                ✅ Apply Rule
               </button>`
            : `<button class="btn red" onclick="applySimulatedRule('${payload.action}','${payload.port}','${payload.protocol}','${payload.from}')">
                ⚠️ Apply Anyway
               </button>`
          }
          <button class="btn" onclick="document.getElementById('simResultArea').innerHTML=''">Cancel</button>
        </div>
      </div>`;
  } catch(e) {
    area.innerHTML = '<div style="color:var(--red);padding:12px">Simulation failed.</div>';
  }
}

async function applySimulatedRule(action, port, protocol, from) {
  try {
    const res  = await fetch('/api/rules', {
      method:'POST', headers:authHeaders(),
      body: JSON.stringify({ action, port, protocol, from, csrf_token:csrfToken })
    });
    const data = await res.json();
    showToast(data.message, data.success?'ok':'err');
    if (data.success) {
      document.getElementById('simResultArea').innerHTML =
        '<div style="color:var(--green);padding:12px">✅ Rule applied successfully!</div>';
      await loadRules();
    }
  } catch(e) { showToast('Failed to apply rule','err'); }
}
async function loadIntrusionDetection() {
  const area = document.getElementById('intrusionArea');
  if (!area) return;
  area.innerHTML='<div style="color:var(--muted);padding:20px;text-align:center;font-family:var(--mono)">🔍 Scanning for intrusion patterns...</div>';

  try {
    const res  = await fetch('/api/intrusion/detect');
    const data = await res.json();
    const det  = data.detections || [];
    const TYPE_DESC = {
      PORT_SCAN:      "Port Scan — Reconnaissance before targeted attack",
      SSH_BRUTE_FORCE:"SSH Brute Force — Trying to guess SSH password",
      SYN_FLOOD:      "SYN Flood — Denial of Service attempt",
      REPEATED_ATTACK:"Repeated Attack — Persistent attacker",
    };

    area.innerHTML = `
      <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:12px;padding:16px 16px 0">
        <div class="stat-card blue"><div class="stat-emoji">🔍</div>
          <div class="stat-value blue">${data.ips_analyzed}</div>
          <div class="stat-label">IPs Analyzed</div></div>
        <div class="stat-card red"><div class="stat-emoji">🚨</div>
          <div class="stat-value red">${data.total}</div>
          <div class="stat-label">Detections</div></div>
        <div class="stat-card red"><div class="stat-emoji">🔴</div>
          <div class="stat-value red">${data.high}</div>
          <div class="stat-label">High Severity</div></div>
        <div class="stat-card amber"><div class="stat-emoji">🟠</div>
          <div class="stat-value amber">${data.medium}</div>
          <div class="stat-label">Medium</div></div>
      </div>
      <div style="padding:16px">
        ${det.length===0
          ? '<div style="text-align:center;padding:40px;color:var(--dim);font-family:var(--mono)">✅ No intrusion patterns detected</div>'
          : det.map(d=>`
            <div style="background:var(--panel2);border-radius:8px;padding:14px;margin-bottom:10px;
                        border-left:4px solid ${d.severity==='HIGH'?'var(--red)':'var(--amber)'}">
              <div style="display:flex;justify-content:space-between;margin-bottom:8px">
                <div style="display:flex;align-items:center;gap:10px">
                  <span style="font-size:20px">${d.icon}</span>
                  <div>
                    <div style="font-size:13px;font-weight:600;color:var(--text)">${TYPE_DESC[d.type]||d.type}</div>
                    <div style="font-size:12px;color:var(--red);font-family:var(--mono)">${d.ip}</div>
                  </div>
                </div>
                <div style="text-align:right">
                  <div style="font-size:20px;font-weight:700;color:var(--red);font-family:var(--mono)">${d.count}</div>
                  <div style="font-size:10px;color:var(--dim)">blocks</div>
                </div>
              </div>
              <div style="font-size:11px;color:var(--muted);margin-bottom:4px">${d.detail}</div>
              <div style="font-size:11px;color:var(--dim);font-family:var(--mono);margin-bottom:10px">${d.evidence}</div>
              <div style="display:flex;gap:6px">
                <button class="btn red" style="font-size:10px;padding:4px 10px"
                  onclick="autoBlockIP('${d.ip}','${d.type}').then(()=>loadIntrusionDetection())">
                  🚫 Block IP
                </button>
                <button class="btn" style="font-size:10px;padding:4px 10px"
                  onclick="lookupGeoIP('${d.ip}')">🌍 GeoIP</button>
              </div>
            </div>`).join('')}
      </div>`;
  } catch(e) {
    area.innerHTML='<div style="color:var(--red);padding:16px">Intrusion detection failed.</div>';
  }
}
let liveStatsInterval = null;
const liveStatsHistory = { cpu:[], blocks:[], times:[] };

function startLiveStats() {
  const btn = document.getElementById('liveStatsBtn');
  if (liveStatsInterval) {
    clearInterval(liveStatsInterval);
    liveStatsInterval = null;
    if (btn) btn.textContent = '▶ Start Monitor';
    return;
  }
  if (btn) btn.textContent = '⏹ Stop';

  async function fetchStats() {
    try {
      const res  = await fetch('/api/live/stats');
      const data = await res.json();

      // Update CPU gauge
      setEl('live_cpu',    `${data.cpu}%`);
      setEl('live_mem',    `${data.memory_used_mb}MB / ${data.memory_total_mb}MB`);
      setEl('live_mem_pct',`${data.memory_pct}%`);
      setEl('live_blocks', data.blocks_today);
      setEl('live_allows', data.allows_today);
      setEl('live_time',   data.timestamp);

      const fwEl = document.getElementById('live_fw_status');
      if (fwEl) {
        fwEl.textContent  = data.firewall_active ? 'ACTIVE' : 'INACTIVE';
        fwEl.style.color  = data.firewall_active ? 'var(--green)' : 'var(--red)';
      }

      // Update CPU bar
      const cpuBar = document.getElementById('live_cpu_bar');
      if (cpuBar) {
        const pct = Math.min(100, data.cpu);
        const c   = pct>80?'var(--red)':pct>50?'var(--amber)':'var(--green)';
        cpuBar.style.width      = pct+'%';
        cpuBar.style.background = c;
      }
      const memBar = document.getElementById('live_mem_bar');
      if (memBar) {
        const pct = Math.min(100, data.memory_pct);
        const c   = pct>80?'var(--red)':pct>50?'var(--amber)':'var(--green)';
        memBar.style.width      = pct+'%';
        memBar.style.background = c;
      }
    } catch(e) {}
  }

  fetchStats();
  liveStatsInterval = setInterval(fetchStats, 3000);
}
async function loadMultiServerDashboard() {
  const area = document.getElementById('multiServerDashArea');
  if (!area) return;
  area.innerHTML = '<div style="color:var(--muted);padding:16px;text-align:center;font-family:var(--mono)">Checking all servers...</div>';

  try {
    const res     = await fetch('/api/servers');
    const data    = await res.json();
    const servers = data.servers || [];

    if (!servers.length) {
      area.innerHTML = '<div style="text-align:center;padding:40px;color:var(--dim)">No servers configured. Add servers in the Multi-Server tab.</div>';
      return;
    }

    // Check status of each server in parallel
    const statusResults = await Promise.allSettled(
      servers.map(async s => {
        try {
          const r = await fetch(`/api/servers/${s.id}/status`);
          const d = await r.json();
          return { ...s, status: d, online: !d.error };
        } catch(e) {
          return { ...s, status: null, online: false };
        }
      })
    );

    const results = statusResults.map(r => r.value || r.reason);
    const online  = results.filter(s => s.online).length;
    const offline = results.filter(s => !s.online).length;

    area.innerHTML = `
      <!-- Summary -->
      <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:12px;padding:16px 16px 0">
        <div class="stat-card blue">
          <div class="stat-emoji">🖥️</div>
          <div class="stat-value blue">${results.length}</div>
          <div class="stat-label">Total Servers</div>
        </div>
        <div class="stat-card green">
          <div class="stat-emoji">✅</div>
          <div class="stat-value green">${online}</div>
          <div class="stat-label">Online</div>
        </div>
        <div class="stat-card red">
          <div class="stat-emoji">❌</div>
          <div class="stat-value red">${offline}</div>
          <div class="stat-label">Offline</div>
        </div>
      </div>

      <!-- Server cards -->
      <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));
                  gap:14px;padding:16px">
        ${results.map(s => {
          const fw     = s.status || {};
          const active = fw.active;
          const rules  = (fw.rules||[]).length;
          return `
            <div style="background:var(--panel2);border:2px solid ${s.online?'var(--green)':'var(--red)'};
                        border-radius:10px;padding:16px">
              <div style="display:flex;justify-content:space-between;margin-bottom:12px">
                <div>
                  <div style="font-size:14px;font-weight:600;color:var(--text)">🖥️ ${s.name}</div>
                  <div style="font-size:11px;color:var(--muted);font-family:var(--mono)">${s.host}:${s.port}</div>
                </div>
                <div style="text-align:right">
                  <div style="font-size:12px;font-weight:700;color:${s.online?'var(--green)':'var(--red)'}">
                    ${s.online ? '● ONLINE' : '● OFFLINE'}
                  </div>
                </div>
              </div>

              ${s.online ? `
                <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:12px">
                  <div style="background:var(--panel);border-radius:6px;padding:8px;text-align:center">
                    <div style="font-size:16px;font-weight:700;color:${active?'var(--green)':'var(--red)'}">
                      ${active?'ACTIVE':'INACTIVE'}
                    </div>
                    <div style="font-size:10px;color:var(--dim)">Firewall</div>
                  </div>
                  <div style="background:var(--panel);border-radius:6px;padding:8px;text-align:center">
                    <div style="font-size:16px;font-weight:700;color:var(--blue)">${rules}</div>
                    <div style="font-size:10px;color:var(--dim)">Rules</div>
                  </div>
                </div>
                <div style="font-size:11px;color:var(--muted);font-family:var(--mono);margin-bottom:10px">
                  Policy: ${fw.default||'Unknown'}
                </div>` : `
                <div style="background:rgba(239,68,68,0.1);border-radius:6px;
                            padding:8px;margin-bottom:10px;font-size:11px;color:var(--red)">
                  Cannot connect — check SSH key or server availability
                </div>`}

              <div style="display:flex;gap:6px">
                <button class="btn" style="font-size:11px;padding:5px 10px"
                  onclick="checkServerStatus(${s.id},'${s.name}')">🔄 Recheck</button>
                <button class="btn" style="font-size:11px;padding:5px 10px"
                  onclick="showTab('servers',document.querySelector('.sb-item:nth-child(14)'))">
                  ⚙️ Manage
                </button>
              </div>
            </div>`;
        }).join('')}
      </div>`;
  } catch(e) {
    area.innerHTML = '<div style="color:var(--red);padding:16px">Failed to load server status.</div>';
  }
}
/* ============================================================
   ML ANOMALY DETECTION
   ============================================================ */
let mlChart = null;

async function loadMLAnomaly() {
  const area = document.getElementById('mlAnomalyArea');
  if (!area) return;
  area.innerHTML = '<div style="color:var(--muted);padding:20px;text-align:center;font-family:var(--mono)">🤖 Running Isolation Forest ML model...</div>';

  try {
    const res  = await fetch('/api/ml/anomaly');
    const data = await res.json();

    if (data.error) {
      area.innerHTML = `<div style="color:var(--red);padding:16px">❌ ${data.error}</div>`;
      return;
    }

    const s = data.stats || {};
    area.innerHTML = `
      <!-- Stats -->
      <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:12px;padding:16px 16px 0">
        <div class="stat-card blue">
          <div class="stat-emoji">📊</div>
          <div class="stat-value blue">${data.total_hours}</div>
          <div class="stat-label">Hours Analyzed</div>
        </div>
        <div class="stat-card red">
          <div class="stat-emoji">🚨</div>
          <div class="stat-value red">${data.total_anomalies}</div>
          <div class="stat-label">Anomalies Found</div>
        </div>
        <div class="stat-card amber">
          <div class="stat-emoji">📈</div>
          <div class="stat-value amber">${s.mean_blocks_per_hour}</div>
          <div class="stat-label">Avg Blocks/Hour</div>
        </div>
        <div class="stat-card green">
          <div class="stat-emoji">⚡</div>
          <div class="stat-value" style="color:var(--red)">${s.max_blocks}</div>
          <div class="stat-label">Peak Hour</div>
        </div>
      </div>

      <!-- Timeline Chart -->
      <div style="padding:16px">
        <div style="font-size:11px;color:var(--dim);font-family:var(--mono);
                    text-transform:uppercase;margin-bottom:8px">
          ML Timeline — Red bars = Anomalies detected by Isolation Forest
        </div>
        <canvas id="mlTimelineChart" height="80"></canvas>
      </div>

      <!-- Anomaly List -->
      <div style="padding:0 16px 16px">
        <div style="font-size:11px;color:var(--dim);font-family:var(--mono);
                    text-transform:uppercase;margin-bottom:8px">
          Detected Anomalies (hours with unusual spike)
        </div>
        ${data.anomalies.length === 0
          ? '<div style="color:var(--green);padding:12px;font-family:var(--mono);font-size:12px">✅ No anomalies detected — traffic pattern is normal</div>'
          : data.anomalies.slice(0,10).map(a=>`
              <div style="background:rgba(239,68,68,0.1);border:1px solid rgba(239,68,68,0.3);
                          border-radius:8px;padding:12px;margin-bottom:8px;
                          display:flex;justify-content:space-between;align-items:center">
                <div>
                  <div style="font-size:12px;font-weight:600;color:var(--red);
                              font-family:var(--mono)">${a.hour}:00</div>
                  <div style="font-size:11px;color:var(--muted)">
                    ${a.count} blocks — ${a.severity} anomaly
                    (${Math.round((a.count/s.mean_blocks_per_hour)*100)}% above average)
                  </div>
                </div>
                <div style="font-size:22px;font-weight:700;color:var(--red);
                            font-family:var(--mono)">${a.count}</div>
              </div>`).join('')}
      </div>`;

    // Render chart
    const timeline = data.timeline || [];
    const labels   = timeline.map(t => t.hour.slice(-5));
    const counts   = timeline.map(t => t.count);
    const colors   = timeline.map(t =>
      t.anomaly ? 'rgba(239,68,68,0.8)' : 'rgba(26,86,219,0.5)'
    );

    const ctx = document.getElementById('mlTimelineChart');
    if (ctx) {
      if (mlChart) mlChart.destroy();
      mlChart = new Chart(ctx.getContext('2d'), {
        type: 'bar',
        data: {
          labels,
          datasets: [{
            label:           'Blocks/hour',
            data:            counts,
            backgroundColor: colors,
            borderRadius:    2
          }]
        },
        options: {
          responsive: true,
          plugins: { legend:{ display:false } },
          scales: {
            x: { ticks:{ color:'#8b949e', maxRotation:45, font:{size:9} }, grid:{ color:'#30363d' } },
            y: { ticks:{ color:'#8b949e' }, grid:{ color:'#30363d' } }
          }
        }
      });
    }
  } catch(e) {
    area.innerHTML = '<div style="color:var(--red);padding:16px">ML analysis failed.</div>';
  }
}
