#!/bin/bash
# UFW Sentinel — Docker deployment script

echo "[1] Building Docker image..."
docker-compose build

echo "[2] Getting SSL certificate from Let's Encrypt..."
docker run --rm \
  -v $(pwd)/nginx/certs:/etc/letsencrypt \
  -v $(pwd)/nginx/webroot:/var/www/certbot \
  -p 80:80 \
  certbot/certbot certonly \
  --standalone \
  --email admin@your-domain.com \
  --agree-tos \
  --no-eff-email \
  -d your-domain.com

echo "[3] Starting all services..."
docker-compose up -d

echo "[4] UFW Sentinel is running!"
echo "    URL: https://your-domain.com"
echo "    Logs: docker-compose logs -f ufw-sentinel"
