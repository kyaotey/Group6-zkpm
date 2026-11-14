#!/usr/bin/env python3
"""
Week 6 Integrity Toolkit (integrity_tool.py)
Zero-Knowledge Password Manager (zkpm)

Features:
1. Ed25519 Digital Signatures (file signing & verification).
2. HMAC-SHA-256 Directory Monitoring (integrity manifest creation & change detection).
3. Constant-time comparisons (hmac.compare_digest and cryptographic verify).
"""

import argparse
import hashlib
import hmac
import json
import os
import secrets
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# Files ignored during directory integrity monitoring
IGNORED_FILENAMES = {"manifest.json", "manifest.hmac", ".git", ".pytest_cache", "__pycache__"}


def compute_file_sha256_hex(file_path: Path | str) -> str:
    """Computes the SHA-256 hexadecimal digest of a file in streaming chunks."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")

    hasher = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def compute_file_sha256_bytes(file_path: Path | str) -> bytes:
    """Computes the raw 32-byte SHA-256 digest of a file."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")

    hasher = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.digest()


def resolve_hmac_key(key_input: str) -> bytes:
    """
    Resolves an HMAC key from either a 64-char hex string
    or a path to a file containing the hex key.
    """
    key_str = key_input.strip()
    candidate_path = Path(key_str)
    if candidate_path.is_file():
        with open(candidate_path, "r", encoding="utf-8") as f:
            key_str = f.read().strip()

    try:
        key_bytes = bytes.fromhex(key_str)
    except ValueError:
        raise ValueError("HMAC key must be a valid 64-character hexadecimal string or path to a hex key file.")

    if len(key_bytes) != 32:
        raise ValueError(f"HMAC key must be exactly 32 bytes (64 hex characters), got {len(key_bytes)} bytes.")

    return key_bytes


# =====================================================================
# Command 1: generate-keys
# =====================================================================


def generate_keys(out_dir: Path | str = ".") -> dict[str, str]:
    """
    Generates:
    1. Ed25519 private key (private_key.pem)
    2. Ed25519 public key (public_key.pem)
    3. Random 32-byte HMAC key (hmac_key.hex)
    """
    dest = Path(out_dir)
    dest.mkdir(parents=True, exist_ok=True)

    priv_path = dest / "private_key.pem"
    pub_path = dest / "public_key.pem"
    hmac_path = dest / "hmac_key.hex"

    # 1. Ed25519 Keypair
    privkey = Ed25519PrivateKey.generate()
    pubkey = privkey.public_key()

    priv_bytes = privkey.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = pubkey.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    with open(priv_path, "wb") as f:
        f.write(priv_bytes)

    with open(pub_path, "wb") as f:
        f.write(pub_bytes)

    # 2. Random 32-byte HMAC Key (256 bits)
    hmac_hex = secrets.token_hex(32)
    with open(hmac_path, "w", encoding="utf-8") as f:
        f.write(hmac_hex.strip() + "\n")

    return {
        "private_key_path": str(priv_path),
        "public_key_path": str(pub_path),
        "hmac_key_path": str(hmac_path),
        "hmac_hex": hmac_hex,
    }


# =====================================================================
# Command 2: monitor (Directory Hashing & HMAC-Protected Manifest)
# =====================================================================


def scan_directory_files(target_dir: Path | str) -> dict[str, str]:
    """Scans target directory recursively and returns relative_path -> sha256_hex."""
    root = Path(target_dir).resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Target directory not found: {target_dir}")

    file_hashes: dict[str, str] = {}

    for path in sorted(root.rglob("*")):
        if path.is_file():
            # Skip manifest artifacts and caches
            if path.name in IGNORED_FILENAMES or any(part in IGNORED_FILENAMES for part in path.parts):
                continue

            rel_path = path.relative_to(root).as_posix()
            file_hashes[rel_path] = compute_file_sha256_hex(path)

    return file_hashes


def create_directory_manifest(
    dir_path: Path | str,
    hmac_key_bytes: bytes,
    out_manifest: Path | str | None = None,
    out_hmac: Path | str | None = None,
) -> tuple[str, str]:
    """
    Scans directory, builds canonical manifest.json, calculates HMAC-SHA-256,
    and writes manifest.json and manifest.hmac.
    """
    root = Path(dir_path).resolve()
    manifest_path = Path(out_manifest) if out_manifest else root / "manifest.json"
    hmac_path = Path(out_hmac) if out_hmac else root / "manifest.hmac"

    files_dict = scan_directory_files(root)

    manifest_data = {
        "format": "zkpm-integrity-manifest-v1",
        "directory": root.as_posix(),
        "total_files": len(files_dict),
        "files": files_dict,
    }

    # Canonical sorted JSON representation
    manifest_bytes = json.dumps(manifest_data, indent=2, sort_keys=True).encode("utf-8")

    # Compute HMAC-SHA-256
    computed_hmac = hmac.new(hmac_key_bytes, manifest_bytes, hashlib.sha256).hexdigest()

    with open(manifest_path, "wb") as f:
        f.write(manifest_bytes)

    with open(hmac_path, "w", encoding="utf-8") as f:
        f.write(computed_hmac.strip() + "\n")

    return str(manifest_path), str(hmac_path)


# =====================================================================
# Command 3: verify-dir (HMAC Validation & Change Detection)
# =====================================================================


def verify_directory(
    dir_path: Path | str,
    hmac_key_bytes: bytes,
    manifest_path: Path | str | None = None,
    hmac_path: Path | str | None = None,
) -> dict[str, list[str]]:
    """
    1. Reads manifest.json and manifest.hmac.
    2. Recalculates HMAC and verifies using hmac.compare_digest (constant-time).
    3. If valid, compares current files with recorded manifest.
    Returns: dict(added=[...], removed=[...], modified=[...], hmac_valid=True)
    Raises: ValueError on HMAC verification failure (fail closed).
    """
    root = Path(dir_path).resolve()
    m_path = Path(manifest_path) if manifest_path else root / "manifest.json"
    h_path = Path(hmac_path) if hmac_path else root / "manifest.hmac"

    if not m_path.is_file():
        raise FileNotFoundError(f"Manifest file not found: {m_path}")
    if not h_path.is_file():
        raise FileNotFoundError(f"HMAC file not found: {h_path}")

    with open(m_path, "rb") as f:
        manifest_bytes = f.read()

    with open(h_path, "r", encoding="utf-8") as f:
        expected_hmac = f.read().strip()

    # Constant-time HMAC comparison
    actual_hmac = hmac.new(hmac_key_bytes, manifest_bytes, hashlib.sha256).hexdigest()

    if not hmac.compare_digest(actual_hmac.lower(), expected_hmac.lower()):
        raise ValueError("HMAC verification failed: manifest.json has been tampered with or key is invalid.")

    # Parse manifest
    manifest_json = json.loads(manifest_bytes.decode("utf-8"))
    recorded_files: dict[str, str] = manifest_json.get("files", {})

    # Scan current directory state
    current_files = scan_directory_files(root)

    recorded_set = set(recorded_files.keys())
    current_set = set(current_files.keys())

    added = sorted(list(current_set - recorded_set))
    removed = sorted(list(recorded_set - current_set))
    modified = sorted([path for path in (recorded_set & current_set) if recorded_files[path] != current_files[path]])

    return {
        "added": added,
        "removed": removed,
        "modified": modified,
    }


# =====================================================================
# Command 4: sign (Ed25519 File Hash Signing)
# =====================================================================


def load_ed25519_private_key(privkey_path: Path | str) -> Ed25519PrivateKey:
    """Loads Ed25519 private key from PEM file."""
    with open(privkey_path, "rb") as f:
        data = f.read()
    key = serialization.load_pem_private_key(data, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError(f"Key in {privkey_path} is not an Ed25519 private key.")
    return key


def load_ed25519_public_key(pubkey_path: Path | str) -> Ed25519PublicKey:
    """Loads Ed25519 public key from PEM file."""
    with open(pubkey_path, "rb") as f:
        data = f.read()
    key = serialization.load_pem_public_key(data)
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError(f"Key in {pubkey_path} is not an Ed25519 public key.")
    return key


def sign_file(
    file_path: Path | str,
    privkey_path: Path | str,
    sig_out_path: Path | str | None = None,
) -> str:
    """
    Computes SHA-256 hash of file, signs the hash using Ed25519 private key,
    and writes 64-byte signature to <file_path>.sig.
    """
    target = Path(file_path)
    if not target.is_file():
        raise FileNotFoundError(f"File to sign not found: {file_path}")

    privkey = load_ed25519_private_key(privkey_path)
    file_sha256 = compute_file_sha256_bytes(target)

    # Sign the 32-byte SHA-256 hash
    signature = privkey.sign(file_sha256)

    out_path = Path(sig_out_path) if sig_out_path else Path(f"{file_path}.sig")
    with open(out_path, "wb") as f:
        f.write(signature)

    return str(out_path)


# =====================================================================
# Command 5: verify-signature (Ed25519 Verification)
# =====================================================================


def verify_file_signature(
    file_path: Path | str,
    sig_path: Path | str,
    pubkey_path: Path | str,
) -> bool:
    """
    Verifies Ed25519 signature of the file's SHA-256 hash.
    Uses cryptography's constant-time verify implementation.
    Raises InvalidSignature or ValueError on failure.
    """
    target = Path(file_path)
    signature_file = Path(sig_path)

    if not target.is_file():
        raise FileNotFoundError(f"Target file not found: {file_path}")
    if not signature_file.is_file():
        raise FileNotFoundError(f"Signature file not found: {sig_path}")

    pubkey = load_ed25519_public_key(pubkey_path)

    with open(signature_file, "rb") as f:
        signature = f.read()

    if len(signature) != 64:
        raise InvalidSignature(f"Invalid Ed25519 signature length ({len(signature)} bytes; expected 64).")

    file_sha256 = compute_file_sha256_bytes(target)

    # Constant-time Ed25519 cryptographic verification
    pubkey.verify(signature, file_sha256)
    return True


# =====================================================================
# CLI Entry Point
# =====================================================================


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="zkpm Integrity Toolkit: Ed25519 Signatures and HMAC Directory Monitoring",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # 1. generate-keys
    p_gen = subparsers.add_parser("generate-keys", help="Generate Ed25519 keypair and 32-byte HMAC key")
    p_gen.add_argument("--out-dir", default=".", help="Directory to save generated keys (default: current dir)")

    # 2. monitor
    p_mon = subparsers.add_parser("monitor", help="Scan directory and generate HMAC-signed manifest")
    p_mon.add_argument("--dir", required=True, help="Directory path to scan and monitor")
    p_mon.add_argument("--hmac-key", required=True, help="64-character hex key or path to hmac_key.hex")

    # 3. verify-dir
    p_ver = subparsers.add_parser("verify-dir", help="Verify directory integrity against manifest.json")
    p_ver.add_argument("--dir", required=True, help="Directory path to verify")
    p_ver.add_argument("--hmac-key", required=True, help="64-character hex key or path to hmac_key.hex")

    # 4. sign
    p_sign = subparsers.add_parser("sign", help="Sign the SHA-256 hash of a file with Ed25519 private key")
    p_sign.add_argument("--file", required=True, help="File to sign")
    p_sign.add_argument("--privkey", required=True, help="Path to Ed25519 private key PEM")
    p_sign.add_argument("--out", default=None, help="Custom signature output path (defaults to <file>.sig)")

    # 5. verify-signature
    p_vsig = subparsers.add_parser("verify-signature", help="Verify file signature using Ed25519 public key")
    p_vsig.add_argument("--file", required=True, help="File to verify")
    p_vsig.add_argument("--sig", required=True, help="Path to signature (.sig) file")
    p_vsig.add_argument("--pubkey", required=True, help="Path to Ed25519 public key PEM")

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    try:
        if args.command == "generate-keys":
            keys = generate_keys(args.out_dir)
            print("[+] Successfully generated cryptographic keys:")
            print(f"    Ed25519 Private Key : {keys['private_key_path']}")
            print(f"    Ed25519 Public Key  : {keys['public_key_path']}")
            print(f"    HMAC-SHA256 Key     : {keys['hmac_key_path']}")
            print(f"    HMAC Hex Value      : {keys['hmac_hex']}")

        elif args.command == "monitor":
            key_bytes = resolve_hmac_key(args.hmac_key)
            m_path, h_path = create_directory_manifest(args.dir, key_bytes)
            print(f"[+] Directory monitor scanned: '{args.dir}'")
            print(f"    Manifest written to : {m_path}")
            print(f"    HMAC written to     : {h_path}")

        elif args.command == "verify-dir":
            key_bytes = resolve_hmac_key(args.hmac_key)
            result = verify_directory(args.dir, key_bytes)
            print("[+] Manifest HMAC verification PASSED (constant-time compare_digest).")

            added = result["added"]
            removed = result["removed"]
            modified = result["modified"]

            has_changes = bool(added or removed or modified)
            if not has_changes:
                print(f"[+] Directory Integrity Clean: All files in '{args.dir}' match manifest perfectly.")
                sys.exit(0)
            else:
                print(f"[-] Directory Changes Detected in '{args.dir}':")
                if added:
                    print(f"    [+] Added files ({len(added)}):")
                    for f in added:
                        print(f"        + {f}")
                if removed:
                    print(f"    [-] Removed files ({len(removed)}):")
                    for f in removed:
                        print(f"        - {f}")
                if modified:
                    print(f"    [*] Modified files ({len(modified)}):")
                    for f in modified:
                        print(f"        * {f}")
                sys.exit(1)

        elif args.command == "sign":
            out_sig = sign_file(args.file, args.privkey, args.out)
            print(f"[+] File successfully signed: '{args.file}' -> '{out_sig}' (Ed25519)")

        elif args.command == "verify-signature":
            verify_file_signature(args.file, args.sig, args.pubkey)
            print(f"[+] Signature VERIFIED: '{args.file}' is authentic and intact.")
            sys.exit(0)

    except ValueError as err:
        sys.stderr.write(f"[-] Integrity Failure: {err}\n")
        sys.exit(1)
    except InvalidSignature:
        sys.stderr.write("[-] Signature Verification FAILED: Signature mismatch or corrupted file!\n")
        sys.exit(1)
    except FileNotFoundError as err:
        sys.stderr.write(f"[-] File Error: {err}\n")
        sys.exit(1)
    except Exception as err:
        sys.stderr.write(f"[-] Unexpected Error: {err}\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
