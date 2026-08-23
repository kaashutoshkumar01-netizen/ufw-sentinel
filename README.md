# 🛡️ UFW Sentinel — Linux Firewall Management Dashboard

A full-stack, web-based firewall management dashboard for Ubuntu Linux.
Built with **Python Flask**, **SQLite**, and **vanilla JavaScript**.
Controls the real Ubuntu **UFW (Uncomplicated Firewall)** through a
secure browser interface.

---

## 📋 Features

| Feature | Description |
|---|---|
| 🔐 Login Authentication | Username + password with PBKDF2 hashing |
| 👤 Role-Based Access | Admin (full control) / Viewer (read-only) |
| 🛡️ Firewall Control | Enable, disable, add, delete rules via browser |
| 📋 Rule Management | Add allow/deny/reject/limit rules with validation |
| 📄 UFW Log Reader | Parse and display /var/log/ufw.log in real-time |
| 📊 Analytics Charts | Bar + donut charts via Chart.js |
| 💾 Backup & Restore | JSON backup of rules and database |
| 📑 Report Generation | Download JSON, CSV, HTML reports |
| 🔒 17 Security Layers | CSRF, session timeout, rate limiting, secure cookies, audit logs |

---

## 📸 Screenshots

### Dashboard
![Dashboard](screenshots/dashboard.png)

### Rules Management
![Rules](screenshots/rules.png)

### UFW Logs
![Logs](screenshots/logs.png)

### Analytics
![Analytics](screenshots/analytics.png)

### Backup & Restore
![Backup](screenshots/backup.png)

### Reports
![Reports](screenshots/reports.png)

### Settings
![Settings](screenshots/settings.png)

### Attack Map
![Attack Map](screenshots/attackmap.png)

### AI Threat Detection
![AI Threat](screenshots/ai-threat.png)

## 🖥️ Prerequisites

| Requirement | Version | Check command |
|---|---|---|
| Ubuntu / Debian Linux | 20.04+ | `lsb_release -a` |
| Python | 3.8+ | `python3 --version` |
| pip | 21+ | `pip3 --version` |
| UFW | 0.36+ | `ufw version` |

Install UFW if not present:
```bash
sudo apt update && sudo apt install ufw
```

---

## 📁 Project Structure
