#!/bin/bash
# ============================================================
#  UFW Sentinel — run.sh
#  Startup script for UFW Sentinel on Ubuntu
#  Usage: chmod +x run.sh && sudo ./run.sh
# ============================================================

set -e

GREEN='\033[0;32m'
RED='\033[0;31m'
AMBER='\033[0;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo ""
echo -e "${BLUE}╔══════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║     🛡️  UFW Sentinel — Startup Script        ║${NC}"
echo -e "${BLUE}║     Linux Firewall Management Dashboard      ║${NC}"
echo -e "${BLUE}╚══════════════════════════════════════════════╝${NC}"
echo ""

# ── Check running as root or sudo ──────────────────────────
if [ "$EUID" -ne 0 ]; then
  echo -e "${RED}[ERROR]${NC} Please run with sudo: sudo ./run.sh"
  exit 1
fi

REAL_USER="${SUDO_USER:-$USER}"
echo -e "${GREEN}[OK]${NC} Running as root (real user: $REAL_USER)"

# ── Check Ubuntu / Linux ────────────────────────────────────
if [ ! -f /etc/os-release ]; then
  echo -e "${RED}[ERROR]${NC} Cannot detect OS. This script requires Ubuntu/Debian."
  exit 1
fi
source /etc/os-release
echo -e "${GREEN}[OK]${NC} OS: $PRETTY_NAME"

# ── Check Python3 ───────────────────────────────────────────
if ! command -v python3 &>/dev/null; then
  echo -e "${RED}[ERROR]${NC} Python3 not found."
  echo "        Install with: sudo apt install python3 python3-pip"
  exit 1
fi
PY_VERSION=$(python3 --version 2>&1)
echo -e "${GREEN}[OK]${NC} $PY_VERSION"

# ── Check UFW ───────────────────────────────────────────────
if [ ! -f /usr/sbin/ufw ]; then
  echo -e "${AMBER}[WARN]${NC} ufw not found. Installing..."
  apt-get install -y ufw
fi
UFW_VER=$(ufw version 2>&1 | head -1)
echo -e "${GREEN}[OK]${NC} $UFW_VER"

# ── Install Python dependencies ─────────────────────────────
echo ""
echo -e "${BLUE}[STEP]${NC} Installing Python dependencies..."
if [ -f requirements.txt ]; then
  pip3 install -r requirements.txt --quiet
  echo -e "${GREEN}[OK]${NC} Dependencies installed from requirements.txt"
else
  pip3 install flask werkzeug flask-limiter requests --quiet
  echo -e "${GREEN}[OK]${NC} Dependencies installed"
fi

# ── Set up sudoers rule ─────────────────────────────────────
echo ""
echo -e "${BLUE}[STEP]${NC} Configuring sudoers rule for ufw..."
SUDOERS_FILE="/etc/sudoers.d/ufw-sentinel"
SUDOERS_RULE="${REAL_USER} ALL=(root) NOPASSWD: /usr/sbin/ufw"

if [ -f "$SUDOERS_FILE" ]; then
  echo -e "${GREEN}[OK]${NC} Sudoers rule already exists"
else
  echo "$SUDOERS_RULE" > "$SUDOERS_FILE"
  chmod 440 "$SUDOERS_FILE"
  echo -e "${GREEN}[OK]${NC} Sudoers rule created for user: $REAL_USER"
fi

# ── Enable UFW logging ──────────────────────────────────────
echo ""
echo -e "${BLUE}[STEP]${NC} Enabling UFW logging (for log reader feature)..."
ufw logging on >/dev/null 2>&1 || true
echo -e "${GREEN}[OK]${NC} UFW logging enabled"

# ── Create database if not exists ──────────────────────────
echo ""
echo -e "${BLUE}[STEP]${NC} Checking database..."
if [ -f ufw_sentinel.db ]; then
  echo -e "${GREEN}[OK]${NC} Database already exists (ufw_sentinel.db)"
else
  echo -e "${BLUE}[INFO]${NC} Database will be created on first run"
fi

# ── Create required directories ─────────────────────────────
mkdir -p backups reports
echo -e "${GREEN}[OK]${NC} Directories ready: backups/ reports/"

# ── Check port 5000 availability ────────────────────────────
echo ""
echo -e "${BLUE}[STEP]${NC} Checking port 5000..."
if lsof -Pi :5000 -sTCP:LISTEN -t >/dev/null 2>&1; then
  echo -e "${AMBER}[WARN]${NC} Port 5000 is already in use."
  echo "        Kill existing process? (y/n)"
  read -r answer
  if [ "$answer" = "y" ]; then
    fuser -k 5000/tcp >/dev/null 2>&1 || true
    sleep 1
    echo -e "${GREEN}[OK]${NC} Port 5000 freed"
  else
    echo -e "${RED}[ERROR]${NC} Cannot start — port 5000 in use"
    exit 1
  fi
else
  echo -e "${GREEN}[OK]${NC} Port 5000 is available"
fi

# ── Start Flask app ─────────────────────────────────────────
echo ""
echo -e "${BLUE}╔══════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║          Starting UFW Sentinel               ║${NC}"
echo -e "${BLUE}╚══════════════════════════════════════════════╝${NC}"
echo ""
echo -e "  URL      : ${GREEN}http://localhost:5000/login${NC}"
echo -e "  Username : ${GREEN}admin${NC}"
echo -e "  Password : ${GREEN}admin123${NC}"
echo ""
echo -e "  Press ${RED}Ctrl+C${NC} to stop the server"
echo ""

sudo -u "$REAL_USER" python3 app.py
