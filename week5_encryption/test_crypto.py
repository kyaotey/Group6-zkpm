"""
Test Suite for zkpm File-Encryption Utility (test_crypto.py)
Verifies:
1. Symmetric AES-256-GCM round-trip encryption & decryption.
2. Tamper Test (fail-closed verification throwing InvalidTag on modified bytes).
3. Hybrid X25519 + AES-256-GCM round-trip.
4. Hybrid Tamper Test (fail-closed verification on altered hybrid payload).
5. Fresh 96-bit nonce generation per encryption (CSPRNG uniqueness).
6. Environment variable key handling and validation.
"""

import os
import secrets
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from crypto_tool import (
    AES_KEY_SIZE_BYTES,
    NONCE_SIZE_BYTES,
    decrypt_data,
    decrypt_file,
    encrypt_data,
    encrypt_file,
    get_symmetric_key,
    hybrid_decrypt_data,
    hybrid_decrypt_file,
    hybrid_encrypt_data,
    hybrid_encrypt_file,
)


@pytest.fixture
def temp_workspace(tmp_path: Path):
    """Provides temporary directory and sample files for encryption testing."""
    sample_file = tmp_path / "secret_document.txt"
    original_text = (
        "Zero-Knowledge Password Manager (zkpm) - Confidential Vault Data.\n"
        "Master Key Derived via Argon2id. Integrity guaranteed by AES-256-GCM."
    )
    sample_file.write_text(original_text, encoding="utf-8")

    # Generate test keys
    sym_key_bytes = secrets.token_bytes(AES_KEY_SIZE_BYTES)
    sym_key_hex = sym_key_bytes.hex()

    x25519_priv = X25519PrivateKey.generate()
    x25519_pub = x25519_priv.public_key()

    priv_path = tmp_path / "test_private.pem"
    pub_path = tmp_path / "test_public.pem"

    priv_path.write_bytes(
        x25519_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )

    pub_path.write_bytes(
        x25519_pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    return {
        "dir": tmp_path,
        "sample_file": sample_file,
        "original_text": original_text,
        "sym_key_bytes": sym_key_bytes,
        "sym_key_hex": sym_key_hex,
        "x25519_priv": x25519_priv,
        "x25519_pub": x25519_pub,
        "priv_path": str(priv_path),
        "pub_path": str(pub_path),
    }


# =====================================================================
# 1. Symmetric AES-256-GCM Round-trip Tests
# =====================================================================


def test_symmetric_roundtrip(temp_workspace):
    """Proves encrypting then decrypting a file returns the exact original content."""
    sample_path = str(temp_workspace["sample_file"])
    key = temp_workspace["sym_key_bytes"]

    # Encrypt
    enc_path = encrypt_file(sample_path, key)
    assert os.path.exists(enc_path)
    assert enc_path.endswith(".enc")

    # Ensure ciphertext differs from plaintext
    with open(enc_path, "rb") as f:
        encrypted_bytes = f.read()
    assert encrypted_bytes != temp_workspace["original_text"].encode("utf-8")

    # Decrypt to a distinct output file
    dec_path = str(temp_workspace["dir"] / "restored.txt")
    decrypt_file(enc_path, key, dec_path)

    assert os.path.exists(dec_path)
    with open(dec_path, "r", encoding="utf-8") as f:
        restored_text = f.read()

    assert restored_text == temp_workspace["original_text"]


# =====================================================================
# 2. Tamper Test (Fails Closed with InvalidTag)
# =====================================================================


def test_symmetric_tamper_fails_closed(temp_workspace):
    """
    Proves that modifying even a single bit in the .enc file causes decryption
    to fail closed by throwing a cryptography.exceptions.InvalidTag exception.
    """
    sample_path = str(temp_workspace["sample_file"])
    key = temp_workspace["sym_key_bytes"]

    enc_path = encrypt_file(sample_path, key)

    with open(enc_path, "rb") as f:
        ciphertext_blob = bytearray(f.read())

    # Flip a bit in the ciphertext / tag region
    tamper_index = len(ciphertext_blob) - 5
    ciphertext_blob[tamper_index] ^= 0x01

    tampered_bytes = bytes(ciphertext_blob)

    # Unit verification: decrypt_data must explicitly raise InvalidTag
    with pytest.raises(InvalidTag):
        decrypt_data(tampered_bytes, key)

    # File verification: writing tampered file and decrypting must fail
    tampered_path = str(temp_workspace["dir"] / "tampered.enc")
    with open(tampered_path, "wb") as f:
        f.write(tampered_bytes)

    with pytest.raises(InvalidTag):
        decrypt_file(tampered_path, key)


def test_cli_tamper_exit_code_1(temp_workspace):
    """Proves CLI decrypt command returns exit code 1 upon encountering tampered file."""
    sample_path = str(temp_workspace["sample_file"])
    key_hex = temp_workspace["sym_key_hex"]

    enc_path = encrypt_file(sample_path, temp_workspace["sym_key_bytes"])

    with open(enc_path, "rb") as f:
        tampered_bytes = bytearray(f.read())
    tampered_bytes[-1] ^= 0xFF  # Corrupt authentication tag byte

    tampered_file = temp_workspace["dir"] / "corrupted.enc"
    tampered_file.write_bytes(tampered_bytes)

    cli_script = Path(__file__).parent / "crypto_tool.py"

    proc = subprocess.run(
        [
            sys.executable,
            str(cli_script),
            "decrypt",
            "--file",
            str(tampered_file),
            "--key",
            key_hex,
        ],
        capture_output=True,
        text=True,
    )

    assert proc.returncode == 1
    assert "InvalidTag" in proc.stderr or "FAILED" in proc.stderr


# =====================================================================
# 3. Hybrid Round-trip Tests (X25519 + HKDF + AES-256-GCM)
# =====================================================================


def test_hybrid_roundtrip(temp_workspace):
    """Proves hybrid encrypting with public key and decrypting with private key works."""
    sample_path = str(temp_workspace["sample_file"])
    pub_path = temp_workspace["pub_path"]
    priv_path = temp_workspace["priv_path"]

    # Hybrid Encrypt
    enc_path = hybrid_encrypt_file(sample_path, pub_path)
    assert os.path.exists(enc_path)

    # Hybrid Decrypt
    dec_path = str(temp_workspace["dir"] / "hybrid_restored.txt")
    hybrid_decrypt_file(enc_path, priv_path, dec_path)

    assert os.path.exists(dec_path)
    with open(dec_path, "r", encoding="utf-8") as f:
        restored_text = f.read()

    assert restored_text == temp_workspace["original_text"]


def test_hybrid_tamper_fails_closed(temp_workspace):
    """Proves tampering with any byte of a hybrid-encrypted payload throws InvalidTag."""
    sample_bytes = temp_workspace["original_text"].encode("utf-8")
    pubkey = temp_workspace["x25519_pub"]
    privkey = temp_workspace["x25519_priv"]

    encrypted_blob = bytearray(hybrid_encrypt_data(sample_bytes, pubkey))

    # Tamper with ephemeral public key (header)
    tampered_header = bytearray(encrypted_blob)
    tampered_header[5] ^= 0x42
    with pytest.raises(InvalidTag):
        hybrid_decrypt_data(bytes(tampered_header), privkey)

    # Tamper with ciphertext payload
    tampered_body = bytearray(encrypted_blob)
    tampered_body[-8] ^= 0xAA
    with pytest.raises(InvalidTag):
        hybrid_decrypt_data(bytes(tampered_body), privkey)


# =====================================================================
# 4. Nonce Uniqueness & Security Verification
# =====================================================================


def test_nonce_uniqueness_per_encryption(temp_workspace):
    """Proves encrypting the same plaintext twice produces distinct nonces and ciphertexts."""
    plaintext = b"Sensitive Master Password Vault Record"
    key = temp_workspace["sym_key_bytes"]

    blob1 = encrypt_data(plaintext, key)
    blob2 = encrypt_data(plaintext, key)

    nonce1 = blob1[:NONCE_SIZE_BYTES]
    nonce2 = blob2[:NONCE_SIZE_BYTES]

    assert nonce1 != nonce2, "CRITICAL: Nonce reuse detected! Nonce must be fresh every time."
    assert blob1 != blob2, "Ciphertexts must be completely unique due to fresh random nonces."


# =====================================================================
# 5. Environment Variable Key Retrieval
# =====================================================================


def test_environment_variable_key_handling(monkeypatch, temp_workspace):
    """Proves symmetric key can be supplied via ENCRYPTION_KEY environment variable."""
    key_hex = temp_workspace["sym_key_hex"]
    monkeypatch.setenv("ENCRYPTION_KEY", key_hex)

    # None passed to CLI argument -> fallback to env var
    retrieved_key = get_symmetric_key(None)
    assert retrieved_key == temp_workspace["sym_key_bytes"]


def test_missing_key_exits(monkeypatch):
    """Proves missing key terminates execution safely with non-zero exit code."""
    monkeypatch.delenv("ENCRYPTION_KEY", raising=False)

    with pytest.raises(SystemExit) as exc_info:
        get_symmetric_key(None)

    assert exc_info.value.code == 1
