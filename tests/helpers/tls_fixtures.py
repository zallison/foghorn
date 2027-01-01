"""Shared real-PEM TLS fixture generation for backend tests.

Brief:
  Tests exercising TLS configuration need file material that the load-time
  PEM validation can actually parse (``ssl.load_verify_locations`` for
  ``ca_file`` and ``ssl.load_cert_chain`` for the client pair). Inert
  placeholder content is rejected. This module generates a self-signed CA and
  a CA-signed client certificate/key pair using the declared ``cryptography``
  dependency.

Inputs:
  - directory: target directory (pytest tmp_path or any path-like) the PEM
    files are written into.

Outputs:
  - write_ca_pem: str path to a self-signed CA certificate PEM.
  - write_tls_material: dict tls config block mapping with absolute
    ca_file/cert_file/key_file paths holding real, parseable PEM content.

Notes:
  - Keys are unencrypted ECDSA P-256 (fast to generate). Passphrase-encrypted
    keys would fail load-time validation just as the drivers cannot prompt
    for a passphrase, so fixtures never encrypt.
  - The client certificate is signed by the CA and carries a ``localhost``
    SAN so it resembles material used in real handshakes.
"""

from __future__ import annotations

import datetime
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

_CERT_VALIDITY_DAYS = 3650


def _validity_window() -> tuple[datetime.datetime, datetime.datetime]:
    """Brief: Build the not-valid-before/after window for fixture certs.

    Inputs:
      - None.

    Outputs:
      - tuple[datetime.datetime, datetime.datetime]: UTC window starting one
        day in the past (tolerates clock skew) and ending years in the future.
    """

    now = datetime.datetime.now(datetime.UTC)
    return (
        now - datetime.timedelta(days=1),
        now + datetime.timedelta(days=_CERT_VALIDITY_DAYS),
    )


def _generate_ca() -> tuple[ec.EllipticCurvePrivateKey, x509.Name, x509.Certificate]:
    """Brief: Generate a fresh self-signed CA key, name and certificate.

    Inputs:
      - None.

    Outputs:
      - tuple: (CA private key, CA subject/issuer name, CA certificate).
    """

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.OID_COMMON_NAME, "foghorn-test-ca")])
    not_before, not_after = _validity_window()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, name, cert


def write_ca_pem(directory: Path) -> str:
    """Brief: Write a self-signed CA certificate PEM into ``directory``.

    Inputs:
      - directory: directory the ``ca.pem`` file is written into.

    Outputs:
      - str: path to the CA certificate PEM file.

    Notes:
      - Each call generates a fresh key pair; call sites that only need a CA
        bundle (no client material) use this instead of write_tls_material.
    """

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    _ca_key, _ca_name, ca_cert = _generate_ca()
    path = directory / "ca.pem"
    path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    return str(path)


def write_tls_material(directory: Path) -> dict[str, Any]:
    """Brief: Write CA + CA-signed client cert/key and return a tls block.

    Inputs:
      - directory: directory the ``ca.pem``/``client.pem``/``client-key.pem``
        files are written into.

    Outputs:
      - dict[str, Any]: tls config block mapping with absolute
        ca_file/cert_file/key_file paths; contents are real PEM material
        parseable by the load-time validation in
        ``foghorn.plugins.mysql_tls`` / ``foghorn.plugins.postgres_tls``.
    """

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    ca_key, ca_name, ca_cert = _generate_ca()

    client_key = ec.generate_private_key(ec.SECP256R1())
    not_before, not_after = _validity_window()
    client_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.OID_COMMON_NAME, "foghorn-test-client")]))
        .issuer_name(ca_name)
        .public_key(client_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    ca_path = directory / "ca.pem"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_path = directory / "client.pem"
    cert_path.write_bytes(client_cert.public_bytes(serialization.Encoding.PEM))
    key_path = directory / "client-key.pem"
    key_path.write_bytes(
        client_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return {
        "ca_file": str(ca_path),
        "cert_file": str(cert_path),
        "key_file": str(key_path),
    }
