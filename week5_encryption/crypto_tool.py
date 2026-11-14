#!/usr/bin/env python3
"""
Week 5 File-Encryption Utility (crypto_tool.py)
Zero-Knowledge Password Manager (zkpm)

Supports:
1. Symmetric AES-256-GCM encryption/decryption with fresh 96-bit nonces.
2. Asymmetric Hybrid Encryption (X25519 + HKDF-SHA256 + AES-256-GCM).
3. Zero hardcoded keys (retrieved via CLI argument or ENCRYPTION_KEY environment variable).
"""

import argparse
import os
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

NONCE_SIZE_BYTES = 12  # 96 bits standard for AES-GCM
AES_KEY_SIZE_BYTES = 32  # 256 bits for AES-256
X25519_KEY_SIZE_BYTES = 32  # 256 bits raw public key
HYBRID_HEADER_SIZE = X25519_KEY_SIZE_BYTES + NONCE_SIZE_BYTES  # 44 bytes
HKDF_INFO = b"zkpm-hybrid-file-encryption-v1"


def get_symmetric_key(key_arg: str | None) -> bytes:
    """
    Retrieves the 256-bit AES key from --key or ENCRYPTION_KEY env var.
    Never hardcodes keys. Validates exact 32-byte (64 hex characters) length.
    """
    hex_key = key_arg or os.environ.get("ENCRYPTION_KEY")
    if not hex_key:
        sys.stderr.write(
            "Error: Symmetric key missing. Provide via '--key <hex_key>' "
            "or set the 'ENCRYPTION_KEY' environment variable.\n"
        )
        sys.exit(1)

    hex_key = hex_key.strip()
    try:
        key_bytes = bytes.fromhex(hex_key)
    except ValueError:
        sys.stderr.write("Error: Key must be a valid hexadecimal string.\n")
        sys.exit(1)

    if len(key_bytes) != AES_KEY_SIZE_BYTES:
        sys.stderr.write(
            f"Error: Invalid key length ({len(key_bytes)} bytes). "
            f"AES-256 requires exactly {AES_KEY_SIZE_BYTES} bytes (64 hex characters).\n"
        )
        sys.exit(1)

    return key_bytes


# =====================================================================
# Symmetric AES-256-GCM Routines
# =====================================================================


def encrypt_data(data: bytes, key: bytes) -> bytes:
    """
    Encrypts data using AES-256-GCM.
    Generates a cryptographically secure random 96-bit (12-byte) nonce.
    Returns: nonce (12 bytes) + ciphertext + authentication tag (16 bytes).
    """
    if len(key) != AES_KEY_SIZE_BYTES:
        raise ValueError(f"Key must be {AES_KEY_SIZE_BYTES} bytes for AES-256.")

    nonce = os.urandom(NONCE_SIZE_BYTES)
    aesgcm = AESGCM(key)
    ciphertext_and_tag = aesgcm.encrypt(nonce, data, None)
    return nonce + ciphertext_and_tag


def decrypt_data(encrypted_data: bytes, key: bytes) -> bytes:
    """
    Decrypts AES-256-GCM data.
    Extracts 96-bit nonce from the front and verifies authentication tag.
    Raises InvalidTag if tampered or corrupt (fails closed).
    """
    if len(key) != AES_KEY_SIZE_BYTES:
        raise ValueError(f"Key must be {AES_KEY_SIZE_BYTES} bytes for AES-256.")

    min_length = NONCE_SIZE_BYTES + 16  # nonce + minimum 16-byte GCM tag
    if len(encrypted_data) < min_length:
        raise InvalidTag("Encrypted payload is too short to be valid.")

    nonce = encrypted_data[:NONCE_SIZE_BYTES]
    ciphertext_and_tag = encrypted_data[NONCE_SIZE_BYTES:]

    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext_and_tag, None)


def encrypt_file(file_path: str, key: bytes, output_path: str | None = None) -> str:
    """Encrypts a file symmetrically to <file_path>.enc."""
    in_path = Path(file_path)
    if not in_path.is_file():
        raise FileNotFoundError(f"Input file not found: {file_path}")

    out_path = Path(output_path) if output_path else Path(f"{file_path}.enc")

    with open(in_path, "rb") as f:
        plaintext = f.read()

    encrypted_blob = encrypt_data(plaintext, key)

    with open(out_path, "wb") as f:
        f.write(encrypted_blob)

    return str(out_path)


def decrypt_file(file_path: str, key: bytes, output_path: str | None = None) -> str:
    """Decrypts a symmetrically encrypted file. Fails closed on InvalidTag."""
    in_path = Path(file_path)
    if not in_path.is_file():
        raise FileNotFoundError(f"Encrypted file not found: {file_path}")

    if output_path:
        out_path = Path(output_path)
    elif file_path.endswith(".enc"):
        out_path = Path(file_path[:-4])
    else:
        out_path = Path(f"{file_path}.dec")

    with open(in_path, "rb") as f:
        encrypted_blob = f.read()

    decrypted_data = decrypt_data(encrypted_blob, key)

    with open(out_path, "wb") as f:
        f.write(decrypted_data)

    return str(out_path)


# =====================================================================
# Asymmetric Hybrid Encryption (X25519 + HKDF + AES-256-GCM) Routines
# =====================================================================


def load_x25519_public_key(pubkey_path: str) -> X25519PublicKey:
    """Loads recipient's X25519 public key from PEM file."""
    with open(pubkey_path, "rb") as f:
        pem_data = f.read()
    key = serialization.load_pem_public_key(pem_data)
    if not isinstance(key, X25519PublicKey):
        raise TypeError(f"Key in {pubkey_path} is not an X25519 public key.")
    return key


def load_x25519_private_key(privkey_path: str) -> X25519PrivateKey:
    """Loads recipient's X25519 private key from PEM file."""
    with open(privkey_path, "rb") as f:
        pem_data = f.read()
    key = serialization.load_pem_private_key(pem_data, password=None)
    if not isinstance(key, X25519PrivateKey):
        raise TypeError(f"Key in {privkey_path} is not an X25519 private key.")
    return key


def hybrid_encrypt_data(data: bytes, recipient_pubkey: X25519PublicKey) -> bytes:
    """
    Performs hybrid encryption:
    1. Generates ephemeral X25519 private key.
    2. Performs Diffie-Hellman exchange to get shared secret.
    3. Derives 256-bit AES key via HKDF-SHA256.
    4. Encrypts data using AES-256-GCM with fresh 96-bit nonce.
    Returns: ephemeral_pub (32 bytes) + nonce (12 bytes) + ciphertext_and_tag.
    """
    ephemeral_privkey = X25519PrivateKey.generate()
    ephemeral_pubkey = ephemeral_privkey.public_key()
    ephemeral_pub_bytes = ephemeral_pubkey.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    shared_secret = ephemeral_privkey.exchange(recipient_pubkey)

    derived_aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE_BYTES,
        salt=None,
        info=HKDF_INFO,
    ).derive(shared_secret)

    nonce = os.urandom(NONCE_SIZE_BYTES)
    aesgcm = AESGCM(derived_aes_key)
    ciphertext_and_tag = aesgcm.encrypt(nonce, data, None)

    return ephemeral_pub_bytes + nonce + ciphertext_and_tag


def hybrid_decrypt_data(encrypted_data: bytes, recipient_privkey: X25519PrivateKey) -> bytes:
    """
    Decrypts hybrid encrypted payload:
    1. Parses ephemeral public key (32 bytes) and nonce (12 bytes).
    2. Performs Diffie-Hellman exchange with recipient private key.
    3. Derives identical 256-bit AES key via HKDF-SHA256.
    4. Authenticates and decrypts via AES-256-GCM.
    Raises InvalidTag on tampering or corruption.
    """
    if len(encrypted_data) < HYBRID_HEADER_SIZE + 16:
        raise InvalidTag("Hybrid encrypted payload is too short.")

    ephemeral_pub_bytes = encrypted_data[:X25519_KEY_SIZE_BYTES]
    nonce = encrypted_data[X25519_KEY_SIZE_BYTES:HYBRID_HEADER_SIZE]
    ciphertext_and_tag = encrypted_data[HYBRID_HEADER_SIZE:]

    ephemeral_pubkey = X25519PublicKey.from_public_bytes(ephemeral_pub_bytes)
    shared_secret = recipient_privkey.exchange(ephemeral_pubkey)

    derived_aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE_BYTES,
        salt=None,
        info=HKDF_INFO,
    ).derive(shared_secret)

    aesgcm = AESGCM(derived_aes_key)
    return aesgcm.decrypt(nonce, ciphertext_and_tag, None)


def hybrid_encrypt_file(file_path: str, pubkey_path: str, output_path: str | None = None) -> str:
    """Encrypts a file with hybrid encryption to <file_path>.enc."""
    in_path = Path(file_path)
    if not in_path.is_file():
        raise FileNotFoundError(f"Input file not found: {file_path}")

    recipient_pubkey = load_x25519_public_key(pubkey_path)

    out_path = Path(output_path) if output_path else Path(f"{file_path}.enc")

    with open(in_path, "rb") as f:
        plaintext = f.read()

    encrypted_blob = hybrid_encrypt_data(plaintext, recipient_pubkey)

    with open(out_path, "wb") as f:
        f.write(encrypted_blob)

    return str(out_path)


def hybrid_decrypt_file(file_path: str, privkey_path: str, output_path: str | None = None) -> str:
    """Decrypts a hybrid encrypted file. Fails closed on InvalidTag."""
    in_path = Path(file_path)
    if not in_path.is_file():
        raise FileNotFoundError(f"Encrypted file not found: {file_path}")

    recipient_privkey = load_x25519_private_key(privkey_path)

    if output_path:
        out_path = Path(output_path)
    elif file_path.endswith(".enc"):
        out_path = Path(file_path[:-4])
    else:
        out_path = Path(f"{file_path}.dec")

    with open(in_path, "rb") as f:
        encrypted_blob = f.read()

    decrypted_data = hybrid_decrypt_data(encrypted_blob, recipient_privkey)

    with open(out_path, "wb") as f:
        f.write(decrypted_data)

    return str(out_path)


# =====================================================================
# CLI Entry Point
# =====================================================================


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="zkpm File-Encryption Utility: AES-256-GCM and X25519 Hybrid Encryption",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # 1. encrypt
    p_enc = subparsers.add_parser("encrypt", help="Encrypt a file using AES-256-GCM")
    p_enc.add_argument("--file", required=True, help="Path of the file to encrypt")
    p_enc.add_argument("--key", default=None, help="256-bit hex key (or via ENCRYPTION_KEY env var)")
    p_enc.add_argument("--out", default=None, help="Custom output file path (defaults to <file>.enc)")

    # 2. decrypt
    p_dec = subparsers.add_parser("decrypt", help="Decrypt an AES-256-GCM encrypted file")
    p_dec.add_argument("--file", required=True, help="Path of the .enc file to decrypt")
    p_dec.add_argument("--key", default=None, help="256-bit hex key (or via ENCRYPTION_KEY env var)")
    p_dec.add_argument("--out", default=None, help="Custom output file path")

    # 3. hybrid-encrypt
    p_h_enc = subparsers.add_parser("hybrid-encrypt", help="Encrypt a file using X25519 recipient public key")
    p_h_enc.add_argument("--file", required=True, help="Path of the file to encrypt")
    p_h_enc.add_argument("--pubkey", required=True, help="Path to recipient's X25519 public key PEM")
    p_h_enc.add_argument("--out", default=None, help="Custom output file path (defaults to <file>.enc)")

    # 4. hybrid-decrypt
    p_h_dec = subparsers.add_parser("hybrid-decrypt", help="Decrypt a file using X25519 recipient private key")
    p_h_dec.add_argument("--file", required=True, help="Path of the .enc file to decrypt")
    p_h_dec.add_argument("--privkey", required=True, help="Path to recipient's X25519 private key PEM")
    p_h_dec.add_argument("--out", default=None, help="Custom output file path")

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    try:
        if args.command == "encrypt":
            key = get_symmetric_key(args.key)
            out_file = encrypt_file(args.file, key, args.out)
            print(f"[+] Successfully encrypted '{args.file}' -> '{out_file}' (AES-256-GCM)")

        elif args.command == "decrypt":
            key = get_symmetric_key(args.key)
            out_file = decrypt_file(args.file, key, args.out)
            print(f"[+] Successfully decrypted '{args.file}' -> '{out_file}' (AES-256-GCM)")

        elif args.command == "hybrid-encrypt":
            out_file = hybrid_encrypt_file(args.file, args.pubkey, args.out)
            print(f"[+] Successfully hybrid-encrypted '{args.file}' -> '{out_file}' (X25519 + AES-256-GCM)")

        elif args.command == "hybrid-decrypt":
            out_file = hybrid_decrypt_file(args.file, args.privkey, args.out)
            print(f"[+] Successfully hybrid-decrypted '{args.file}' -> '{out_file}' (X25519 + AES-256-GCM)")

    except InvalidTag:
        sys.stderr.write(
            "[-] Decryption FAILED: Authentication tag mismatch (InvalidTag)!\n"
            "[-] The ciphertext or header has been tampered with or corrupted.\n"
        )
        sys.exit(1)
    except FileNotFoundError as err:
        sys.stderr.write(f"[-] File Error: {err}\n")
        sys.exit(1)
    except Exception as err:
        sys.stderr.write(f"[-] Execution Error: {err}\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
