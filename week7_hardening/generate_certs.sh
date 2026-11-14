#!/usr/bin/env bash
# ==============================================================================
# Week 7: TLS and SSH Hardening - Certificate Authority & Server Cert Generator
# Zero-Knowledge Password Manager (zkpm)
# ==============================================================================
set -euo pipefail

echo "==================================================================="
echo "  ZKPM Private Certificate Authority (CA) & Server Cert Generation"
echo "==================================================================="

# Directory where certs will be generated
WORKDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$WORKDIR"

# 1. Create Private Root CA (RSA 2048, 10 Years Validity = 3650 days)
echo "[*] Step 1: Generating 2048-bit RSA Private Root CA key (ca.key)..."
openssl genrsa -out ca.key 2048

echo "[*] Step 2: Generating Self-Signed Root CA Certificate (ca.pem, valid 10 years)..."
openssl req -x509 -new -nodes \
    -key ca.key \
    -sha256 \
    -days 3650 \
    -out ca.pem \
    -subj "/C=GB/ST=Greater London/L=London/O=ZKPM Security/OU=Certification Authority/CN=ZKPM Root CA"

# 2. Generate Server Private Key and CSR
echo "[*] Step 3: Generating Server Private Key (server.key)..."
openssl genrsa -out server.key 2048

echo "[*] Step 4: Generating Server Certificate Signing Request (server.csr) for CN=zkpm.local..."
openssl req -new \
    -key server.key \
    -out server.csr \
    -subj "/C=GB/ST=Greater London/L=London/O=ZKPM Security/OU=Production/CN=zkpm.local"

# 3. Create OpenSSL Extension Configuration for Subject Alternative Names (SAN)
cat > server_ext.cnf << 'EOF'
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = zkpm.local
DNS.2 = localhost
IP.1 = 127.0.0.1
EOF

# 4. Sign Server CSR with Private Root CA (valid 365 days)
echo "[*] Step 5: Signing Server CSR with Root CA (valid 365 days)..."
openssl x509 -req \
    -in server.csr \
    -CA ca.pem \
    -CAkey ca.key \
    -CAcreateserial \
    -out server.crt \
    -days 365 \
    -sha256 \
    -extfile server_ext.cnf

# Cleanup temporary CSR and extension files
rm -f server.csr server_ext.cnf ca.srl

# Set proper file permissions
chmod 600 ca.key server.key
chmod 644 ca.pem server.crt

echo ""
echo "[+] SUCCESS: Certificates generated successfully in $WORKDIR"
echo "    - Root CA Certificate : ca.pem (10 years)"
echo "    - Root CA Key         : ca.key (securely stored)"
echo "    - Server Certificate  : server.crt (365 days, CN=zkpm.local, SAN included)"
echo "    - Server Key          : server.key"
echo "==================================================================="
