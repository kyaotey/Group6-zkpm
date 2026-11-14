#!/usr/bin/env python3
"""
Key Generation Script (generate_keys.py)
Generates:
1. X25519 Private Key (private_key.pem)
2. X25519 Public Key (public_key.pem)
3. 256-bit AES Symmetric Key (symmetric_key.hex)
"""

import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


def generate_all_keys(output_dir: str = ".") -> dict[str, str]:
    """Generates X25519 asymmetric key pair and 256-bit symmetric hex key."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    priv_path = out / "private_key.pem"
    pub_path = out / "public_key.pem"
    sym_path = out / "symmetric_key.hex"

    # 1. Generate X25519 Key Pair
    private_key = X25519PrivateKey.generate()
    public_key = private_key.public_key()

    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    with open(priv_path, "wb") as f:
        f.write(priv_pem)

    with open(pub_path, "wb") as f:
        f.write(pub_pem)

    # 2. Generate 256-bit (32 bytes) Symmetric Key for AES-256-GCM
    symmetric_hex = secrets.token_hex(32)

    with open(sym_path, "w", encoding="utf-8") as f:
        f.write(symmetric_hex.strip() + "\n")

    return {
        "private_key_path": str(priv_path),
        "public_key_path": str(pub_path),
        "symmetric_key_path": str(sym_path),
        "symmetric_hex": symmetric_hex,
    }


def main() -> None:
    print("[*] Generating cryptographic keys for zkpm file-encryption utility...")
    keys = generate_all_keys()

    print(f"[+] X25519 Private Key saved to : {keys['private_key_path']}")
    print(f"[+] X25519 Public Key saved to  : {keys['public_key_path']}")
    print(f"[+] AES-256 Hex Key saved to    : {keys['symmetric_key_path']}")
    print(f"\n[+] Generated 256-bit Symmetric Key:\n    {keys['symmetric_hex']}")
    print("\n[+] To set the environment variable in cmd:")
    print(f'    set ENCRYPTION_KEY={keys["symmetric_hex"]}')
    print("\n[+] To set in PowerShell:")
    print(f'    $env:ENCRYPTION_KEY="{keys["symmetric_hex"]}"')


if __name__ == "__main__":
    main()
