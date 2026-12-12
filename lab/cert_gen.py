"""Generate ephemeral X.509 certificates for local TLS test lab profiles."""

from __future__ import annotations

import datetime as dt
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def generate_lab_certificate(
    cert_path: Path,
    key_path: Path,
    *,
    common_name: str = "localhost",
    dns_sans: list[str] | None = None,
    ip_sans: list[str] | None = None,
    days_offset_start: int = -1,
    days_offset_end: int = 365,
) -> tuple[Path, Path]:
    """Generate a self-signed PEM cert and private key for local lab servers."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "WebSecChecker Lab"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )

    now = dt.datetime.now(dt.timezone.utc)
    san_entries: list[x509.GeneralName] = []
    for dns in dns_sans or []:
        san_entries.append(x509.DNSName(dns))
    for ip in ip_sans or []:
        san_entries.append(x509.IPAddress(ipaddress.ip_address(ip)))

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + dt.timedelta(days=days_offset_start))
        .not_valid_after(now + dt.timedelta(days=days_offset_end))
    )
    if san_entries:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(san_entries),
            critical=False,
        )

    cert = builder.sign(key, hashes.SHA256())

    cert_path.parent.mkdir(parents=True, exist_ok=True)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return cert_path, key_path
