# UFW Sentinel — Dockerfile
FROM python:3.11-slim

# Install system dependencies
RUN apt-get update && apt-get install -y \
    ufw \
    sudo \
    && rm -rf /var/lib/apt/lists/*

# Create app user
RUN useradd -m -s /bin/bash sentinel && \
    echo "sentinel ALL=(root) NOPASSWD: /usr/sbin/ufw" > /etc/sudoers.d/ufw-sentinel

# Set working directory
WORKDIR /app

# Copy requirements and install
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY . .

# Create necessary directories
RUN mkdir -p backups reports logs

# Switch to app user
USER sentinel

# Expose port
EXPOSE 5000

# Start command
CMD ["python3", "app.py"]
