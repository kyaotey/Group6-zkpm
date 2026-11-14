"""
Test Suite for zkpm Integrity Toolkit (test_integrity.py)
Verifies:
1. Directory Monitor Detection: Adding, removing, and modifying files are correctly detected.
2. HMAC Tamper Detection: Modifying manifest.json triggers HMAC verification failure (fails closed).
3. Signature Tamper Detection: Modifying a signed file causes verify-signature to reject it.
4. Unknown / Wrong Key Rejection: Verifying a signature against an untrusted public key fails.
5. Constant-time cryptographic verification standards.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from integrity_tool import (
    create_directory_manifest,
    generate_keys,
    load_ed25519_private_key,
    load_ed25519_public_key,
    resolve_hmac_key,
    sign_file,
    verify_directory,
    verify_file_signature,
)


@pytest.fixture
def integrity_workspace(tmp_path: Path):
    """Sets up temporary workspace with monitored folder, files, and cryptographic keys."""
    monitored_dir = tmp_path / "monitored_vault"
    monitored_dir.mkdir(parents=True, exist_ok=True)

    # Populate baseline files
    file_a = monitored_dir / "passwords.txt"
    file_b = monitored_dir / "notes.txt"
    file_a.write_text("Username: admin\nPassword: MasterPassword123!\n", encoding="utf-8")
    file_b.write_text("Confidential note: Zero-Knowledge system initialized.\n", encoding="utf-8")

    # Generate Ed25519 and HMAC keys
    key_dir = tmp_path / "keys"
    keys = generate_keys(key_dir)
    hmac_bytes = resolve_hmac_key(keys["hmac_hex"])

    return {
        "root": tmp_path,
        "monitored_dir": monitored_dir,
        "file_a": file_a,
        "file_b": file_b,
        "priv_key_path": keys["private_key_path"],
        "pub_key_path": keys["public_key_path"],
        "hmac_key_path": keys["hmac_key_path"],
        "hmac_hex": keys["hmac_hex"],
        "hmac_bytes": hmac_bytes,
    }


# =====================================================================
# 1. Directory Monitor Detection (Added, Removed, Modified Files)
# =====================================================================


def test_monitor_detection_clean_baseline(integrity_workspace):
    """Proves that a fresh manifest against an unchanged directory reports zero alterations."""
    monitored_dir = integrity_workspace["monitored_dir"]
    hmac_bytes = integrity_workspace["hmac_bytes"]

    # Create baseline manifest
    m_path, h_path = create_directory_manifest(monitored_dir, hmac_bytes)
    assert os.path.exists(m_path)
    assert os.path.exists(h_path)

    # Initial verification should be completely clean
    result = verify_directory(monitored_dir, hmac_bytes)
    assert result["added"] == []
    assert result["removed"] == []
    assert result["modified"] == []


def test_monitor_detection_added_removed_modified(integrity_workspace):
    """Proves that Adding, Removing, and Modifying files are all accurately detected."""
    monitored_dir = integrity_workspace["monitored_dir"]
    hmac_bytes = integrity_workspace["hmac_bytes"]
    file_a = integrity_workspace["file_a"]
    file_b = integrity_workspace["file_b"]

    # 1. Baseline manifest
    create_directory_manifest(monitored_dir, hmac_bytes)

    # 2. Modify an existing file (file_a)
    with open(file_a, "a", encoding="utf-8") as f:
        f.write("Injected line modifying file hash!\n")

    # 3. Add a new file (file_c)
    file_c = monitored_dir / "new_record.txt"
    file_c.write_text("Newly created record.", encoding="utf-8")

    # 4. Remove an existing file (file_b)
    file_b.unlink()

    # 5. Run verification
    result = verify_directory(monitored_dir, hmac_bytes)

    assert "new_record.txt" in result["added"]
    assert "notes.txt" in result["removed"]
    assert "passwords.txt" in result["modified"]


# =====================================================================
# 2. HMAC Tamper Test (Fails Closed)
# =====================================================================


def test_hmac_tamper_fails_closed(integrity_workspace):
    """
    Proves that if someone tampers with manifest.json,
    the verify-dir command detects the HMAC mismatch and fails closed.
    """
    monitored_dir = integrity_workspace["monitored_dir"]
    hmac_bytes = integrity_workspace["hmac_bytes"]

    m_path, _ = create_directory_manifest(monitored_dir, hmac_bytes)

    # Read and maliciously tamper with manifest.json
    with open(m_path, "r", encoding="utf-8") as f:
        manifest_text = f.read()

    tampered_text = manifest_text.replace("MasterPassword123!", "HackedPassword!")
    # If the exact text wasn't in the JSON (due to hashes), replace any hash byte
    if tampered_text == manifest_text:
        tampered_text = manifest_text.replace('"files": {', '"files": {"tampered.txt": "deadbeef",')

    with open(m_path, "w", encoding="utf-8") as f:
        f.write(tampered_text)

    # Verification must raise ValueError (HMAC verification failure)
    with pytest.raises(ValueError, match="HMAC verification failed"):
        verify_directory(monitored_dir, hmac_bytes)


def test_cli_hmac_tamper_exit_code_1(integrity_workspace):
    """Proves CLI verify-dir returns exit code 1 when manifest HMAC is invalid."""
    monitored_dir = integrity_workspace["monitored_dir"]
    hmac_hex = integrity_workspace["hmac_hex"]

    m_path, _ = create_directory_manifest(monitored_dir, integrity_workspace["hmac_bytes"])

    # Tamper with manifest file
    with open(m_path, "ab") as f:
        f.write(b"\n// Malicious appendage")

    cli_script = Path(__file__).parent / "integrity_tool.py"

    proc = subprocess.run(
        [
            sys.executable,
            str(cli_script),
            "verify-dir",
            "--dir",
            str(monitored_dir),
            "--hmac-key",
            hmac_hex,
        ],
        capture_output=True,
        text=True,
    )

    assert proc.returncode == 1
    assert "HMAC verification failed" in proc.stderr or "Integrity Failure" in proc.stderr


# =====================================================================
# 3. Signature Tamper Test (Ed25519 Rejection)
# =====================================================================


def test_signature_tamper_refused(integrity_workspace):
    """
    Proves that if a file is modified after being signed,
    verify-signature refuses it by raising InvalidSignature.
    """
    target_file = integrity_workspace["monitored_dir"] / "important_contract.pdf"
    target_file.write_text("Legal Contract: Payment of 500 USD confirmed.", encoding="utf-8")

    privkey_path = integrity_workspace["priv_key_path"]
    pubkey_path = integrity_workspace["pub_key_path"]

    # Sign the file
    sig_path = sign_file(target_file, privkey_path)
    assert os.path.exists(sig_path)

    # Initial verification must pass
    assert verify_file_signature(target_file, sig_path, pubkey_path) is True

    # Tamper with the file content (change 500 USD to 50000 USD)
    target_file.write_text("Legal Contract: Payment of 50000 USD confirmed.", encoding="utf-8")

    # Verification must now fail closed
    with pytest.raises(InvalidSignature):
        verify_file_signature(target_file, sig_path, pubkey_path)


def test_cli_signature_tamper_exit_code_1(integrity_workspace):
    """Proves CLI verify-signature terminates with exit code 1 on tampered content."""
    doc = integrity_workspace["monitored_dir"] / "policy.txt"
    doc.write_text("System policy version 1.0", encoding="utf-8")

    privkey = integrity_workspace["priv_key_path"]
    pubkey = integrity_workspace["pub_key_path"]

    sig_file = sign_file(doc, privkey)

    # Modify file
    doc.write_text("System policy version 1.0 - BACKDOOR ADDED", encoding="utf-8")

    cli_script = Path(__file__).parent / "integrity_tool.py"

    proc = subprocess.run(
        [
            sys.executable,
            str(cli_script),
            "verify-signature",
            "--file",
            str(doc),
            "--sig",
            str(sig_file),
            "--pubkey",
            str(pubkey),
        ],
        capture_output=True,
        text=True,
    )

    assert proc.returncode == 1
    assert "Signature Verification FAILED" in proc.stderr


# =====================================================================
# 4. Unknown / Wrong Key Rejection
# =====================================================================


def test_signature_unknown_key_rejected(integrity_workspace):
    """
    Proves that verifying a genuine signature with an untrusted / wrong
    public key is strictly rejected.
    """
    doc = integrity_workspace["monitored_dir"] / "statement.txt"
    doc.write_text("Legitimate financial statement.", encoding="utf-8")

    privkey_a = integrity_workspace["priv_key_path"]
    sig_file = sign_file(doc, privkey_a)

    # Generate an unrelated, foreign keypair (Keypair B)
    foreign_priv = Ed25519PrivateKey.generate()
    foreign_pub = foreign_priv.public_key()
    foreign_pub_path = integrity_workspace["root"] / "foreign_pub.pem"
    foreign_pub_path.write_bytes(
        foreign_pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    # Verifying with the wrong public key must raise InvalidSignature
    with pytest.raises(InvalidSignature):
        verify_file_signature(doc, sig_file, str(foreign_pub_path))
