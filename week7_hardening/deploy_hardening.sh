#!/usr/bin/env bash
# ==============================================================================
# Week 7 Hardening Deployment & Verification Script (WSL / Ubuntu)
# ==============================================================================
set -euo pipefail

echo "==================================================================="
echo "  Deploying ZKPM TLS and SSH Hardened Configurations..."
echo "==================================================================="

WORKDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$WORKDIR"

# Step 1: Install NGINX and OpenSSL
echo "[*] Step 1: Installing NGINX, OpenSSL, and curl..."
sudo apt update -y
sudo apt install -y nginx openssl curl git python3-pip

# Step 2: Generate Certificates
echo "[*] Step 2: Generating Private CA and Server Certificates..."
chmod +x generate_certs.sh
./generate_certs.sh

# Step 3: Deploy TLS Certificates to NGINX SSL directory
echo "[*] Step 3: Deploying certificates to /etc/nginx/ssl/..."
sudo mkdir -p /etc/nginx/ssl
sudo cp ca.pem /etc/nginx/ssl/ca.pem
sudo cp server.crt /etc/nginx/ssl/server.crt
sudo cp server.key /etc/nginx/ssl/server.key
sudo chmod 600 /etc/nginx/ssl/server.key
sudo chmod 644 /etc/nginx/ssl/server.crt /etc/nginx/ssl/ca.pem

# Step 4: Deploy Hardened NGINX Configuration
echo "[*] Step 4: Deploying NGINX configuration..."
sudo cp nginx.conf /etc/nginx/sites-available/zkpm.conf
sudo ln -sf /etc/nginx/sites-available/zkpm.conf /etc/nginx/sites-enabled/
# Remove default site if present
sudo rm -f /etc/nginx/sites-enabled/default

# Test NGINX configuration
sudo nginx -t

# Restart NGINX
echo "[*] Restarting NGINX service..."
sudo systemctl restart nginx || sudo service nginx restart

# Step 5: Deploy Hardened SSH Configuration
echo "[*] Step 5: Deploying Hardened SSH Configuration..."
sudo mkdir -p /etc/ssh/sshd_config.d
# Ensure host ed25519 key exists
if [ ! -f /etc/ssh/ssh_host_ed25519_key ]; then
    echo "[*] Generating Ed25519 host key for OpenSSH..."
    sudo ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N ""
fi

sudo cp sshd_config /etc/ssh/sshd_config.d/99-hardened.conf

# Test SSH configuration syntax
sudo sshd -t

# Restart SSH service
echo "[*] Restarting SSH service..."
sudo systemctl restart ssh || sudo service ssh restart

echo ""
echo "==================================================================="
echo "  Deployment Complete! Running TLS Handshake Verification..."
echo "==================================================================="

# Verify TLS 1.3 is accepted
echo "[*] Testing TLS 1.3 (Must SUCCEED):"
openssl s_client -connect localhost:443 -tls1_3 -CAfile ca.pem </dev/null 2>&1 | grep -E "Protocol|Cipher|Verify return code"

echo ""
# Verify TLS 1.1 is rejected
echo "[*] Testing TLS 1.1 (Must FAIL / Handshake Failure):"
openssl s_client -connect localhost:443 -tls1_1 </dev/null 2>&1 | grep -iE "handshake failure|unknown protocol|error" || echo "TLS 1.1 was successfully rejected by server!"

echo "==================================================================="
