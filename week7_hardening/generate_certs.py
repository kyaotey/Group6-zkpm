#!/usr/bin/env python3
"""
Python Cross-Platform Certificate Generator (generate_certs.py)
Creates the exact same X.509 PKI architecture as generate_certs.sh using cryptography:
1. Private Root CA (RSA 2048, 10 years validity, ca.pem & ca.key)
2. Server Key & Certificate (RSA 2048, 365 days validity, CN=zkpm.local, server.crt & server.key)
"""

import datetime
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def generate_pki(output_dir: str = ".") -> dict[str, str]:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    ca_key_path = out / "ca.key"
    ca_cert_path = out / "ca.pem"
    server_key_path = out / "server.key"
    server_cert_path = out / "server.crt"

    now = datetime.datetime.now(datetime.timezone.utc)

    # 1. Generate Root CA Key & Certificate (RSA 2048, 10 years)
    ca_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    ca_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "GB"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Greater London"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, "London"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ZKPM Security"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Certification Authority"),
            x509.NameAttribute(NameOID.COMMON_NAME, "ZKPM Root CA"),
        ]
    )

    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=False,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_private_key.public_key()),
            critical=False,
        )
        .sign(ca_private_key, hashes.SHA256())
    )

    # Write CA files
    with open(ca_key_path, "wb") as f:
        f.write(
            ca_private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    with open(ca_cert_path, "wb") as f:
        f.write(ca_cert.public_bytes(serialization.Encoding.PEM))

    # 2. Generate Server Key & Certificate (RSA 2048, 365 days, CN=zkpm.local)
    server_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    server_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "GB"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Greater London"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, "London"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ZKPM Security"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Production"),
            x509.NameAttribute(NameOID.COMMON_NAME, "zkpm.local"),
        ]
    )

    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_subject)
        .issuer_name(ca_name)
        .public_key(server_private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("zkpm.local"),
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_private_key.public_key()),
            critical=False,
        )
        .sign(ca_private_key, hashes.SHA256())
    )

    # Write Server files
    with open(server_key_path, "wb") as f:
        f.write(
            server_private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    with open(server_cert_path, "wb") as f:
        f.write(server_cert.public_bytes(serialization.Encoding.PEM))

    return {
        "ca_pem": str(ca_cert_path),
        "ca_key": str(ca_key_path),
        "server_crt": str(server_cert_path),
        "server_key": str(server_key_path),
    }


def main():
    print("[*] Generating ZKPM Private Root CA and Server Certificates...")
    results = generate_pki()
    print(f"[+] Root CA Certificate generated : {results['ca_pem']} (10 years)")
    print(f"[+] Root CA Private Key generated : {results['ca_key']}")
    print(f"[+] Server Certificate generated  : {results['server_crt']} (365 days, CN=zkpm.local)")
    print(f"[+] Server Private Key generated  : {results['server_key']}")


if __name__ == "__main__":
    main()
