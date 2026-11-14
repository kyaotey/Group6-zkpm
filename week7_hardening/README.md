# Week 7: TLS and SSH Hardening - Execution & Audit Guide

This repository contains the hardened security configurations for the **Zero-Knowledge Password Manager (`zkpm`)** infrastructure:
1. **Private Certificate Authority & Server Certificate**: 2048-bit RSA Private Root CA (10-year validity) and Server Certificate (365 days, `CN=zkpm.local`, Subject Alternative Names for `zkpm.local`, `localhost`, and `127.0.0.1`).
2. **Hardened NGINX TLS Configuration (`nginx.conf`)**: Enforcing TLS 1.2 and TLS 1.3 only, strong AEAD ciphers (ChaCha20-Poly1305 and AES-256-GCM), 1-year HSTS, and defensive HTTP security headers.
3. **Hardened OpenSSH Configuration (`sshd_config`)**: Disabling password logins, disabling root logins, restricting key authentication to Ed25519 only, and limiting authentication tries to 3.

---

## 1. Quick-Start (Single Command in WSL / Ubuntu)

From within WSL or an Ubuntu terminal:
```bash
cd "/mnt/c/Users/Keith/Desktop/Group 6 BSE B/Group 6 BSE B/week7_hardening"
chmod +x generate_certs.sh deploy_hardening.sh
./deploy_hardening.sh
```

---

## 2. Step-by-Step Manual Commands

### Step 1: Install NGINX, OpenSSL, and Utilities
```bash
sudo apt update -y
sudo apt install -y nginx openssl curl git python3-pip
```

### Step 2: Generate the Private CA and Server Certificate
```bash
chmod +x generate_certs.sh
./generate_certs.sh
```
*Outputs: `ca.pem`, `ca.key`, `server.crt`, `server.key`.*

### Step 3: Deploy TLS Certificates & NGINX Hardened Configuration
```bash
# 1. Create SSL directory and copy certificates
sudo mkdir -p /etc/nginx/ssl
sudo cp ca.pem /etc/nginx/ssl/ca.pem
sudo cp server.crt /etc/nginx/ssl/server.crt
sudo cp server.key /etc/nginx/ssl/server.key
sudo chmod 600 /etc/nginx/ssl/server.key
sudo chmod 644 /etc/nginx/ssl/server.crt /etc/nginx/ssl/ca.pem

# 2. Deploy NGINX site configuration
sudo cp nginx.conf /etc/nginx/sites-available/zkpm.conf
sudo ln -sf /etc/nginx/sites-available/zkpm.conf /etc/nginx/sites-enabled/
sudo rm -f /etc/nginx/sites-enabled/default

# 3. Test configuration syntax and restart service
sudo nginx -t
sudo systemctl restart nginx
```

### Step 4: Deploy SSH Hardened Configuration
```bash
# 1. Ensure host Ed25519 key exists
sudo ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N "" -q || true

# 2. Deploy hardened snippet
sudo mkdir -p /etc/ssh/sshd_config.d
sudo cp sshd_config /etc/ssh/sshd_config.d/99-hardened.conf

# 3. Test SSH syntax and restart service
sudo sshd -t
sudo systemctl restart ssh
```

---

## 3. Security Audits & Verification

### A. TestSSL.sh Audit (TLS Security Scan)
Clone and run the industry-standard `testssl.sh` scanning suite:
```bash
git clone --depth 1 https://github.com/drwetter/testssl.sh.git
./testssl.sh/testssl.sh https://localhost
```
**Expected Audit Findings:**
- Protocols: TLS 1.0, 1.1, and SSLv2/v3 reported as **NOT offered (OK)**.
- Protocols: TLS 1.2 and TLS 1.3 reported as **offered (OK)**.
- Cipher suites: AEAD ciphers only (`AES256-GCM`, `CHACHA20-POLY1305`).
- Vulnerabilities: Heartbleed, POODLE, DROWN, BEAST, FREAK reported as **NOT vulnerable (OK)**.
- HSTS: Reported as **active (31536000 seconds)** with subdomains.

### B. SSH-Audit (OpenSSH Hardening Scan)
Install and run `ssh-audit` against the hardened SSH server:
```bash
pip install ssh-audit
# Alternatively: sudo apt install -y ssh-audit
ssh-audit localhost
```
**Expected Audit Findings:**
- Host key algorithms: `ssh-ed25519` (Curve25519).
- Key exchange: `curve25519-sha256`.
- Ciphers: `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`.
- MACs: `hmac-sha2-512-etm@openssh.com`.
- All legacy algorithms (Diffie-Hellman group1, 3DES, RC4, MD5, SHA-1) reported disabled.

### C. Protocol Verification with OpenSSL s_client

#### 1. Demonstrate that TLS 1.1 is REJECTED (Fails Handshake):
```bash
openssl s_client -connect localhost:443 -tls1_1
```
**Expected Output:**
```text
CONNECTED(00000003)
write:errno=104
---
no peer certificate available
---
No client certificate CA names sent
---
SSL handshake has read 0 bytes and written ... bytes
Verification: OK
---
New, (NONE), Cipher is (NONE)
Secure Renegotiation IS NOT supported
```
*(The handshake immediately terminates because NGINX refuses connections below TLS 1.2).*

#### 2. Demonstrate that TLS 1.3 is ACCEPTED (Successful Handshake):
```bash
openssl s_client -connect localhost:443 -tls1_3 -CAfile ca.pem
```
**Expected Output:**
```text
CONNECTED(00000003)
depth=1 C = GB, ST = Greater London, L = London, O = ZKPM Security, OU = Certification Authority, CN = ZKPM Root CA
verify return:1
depth=0 C = GB, ST = Greater London, L = London, O = ZKPM Security, OU = Production, CN = zkpm.local
verify return:1
---
Certificate chain
 0 s:C = GB, ST = Greater London, L = London, O = ZKPM Security, OU = Production, CN = zkpm.local
   i:C = GB, ST = Greater London, L = London, O = ZKPM Security, OU = Certification Authority, CN = ZKPM Root CA
   a:PKEY: rsaEncryption, 2048 (bit); sigalg: sha256WithRSAEncryption
---
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_256_GCM_SHA384
    Verify return code: 0 (ok)
```
