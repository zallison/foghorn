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
  - write_combined_tls_material: dict with ca_file plus cert_file/key_file
    pointing at one combined PEM (certificate and key in a single file).
  - write_server_client_tls_material: one CA signing a server certificate
    (with caller-chosen SANs) and a client certificate, for real-server
    tests where both sides need CA-signed material.

Notes:
  - Keys are unencrypted ECDSA P-256 (fast to generate). Passphrase-encrypted
    keys would fail load-time validation just as the drivers cannot prompt
    for a passphrase, so fixtures never encrypt.
  - The client certificate is signed by the CA and carries a ``localhost``
    SAN so it resembles material used in real handshakes.
  - Private key material (including combined PEMs) is written with owner-only
    0600 permissions: libpq refuses key files with group/world access, and
    owner-only mode is what real deployments use.
"""

from __future__ import annotations

import datetime
import ipaddress
from collections.abc import Sequence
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


def _sign_leaf(
    ca_key: ec.EllipticCurvePrivateKey,
    ca_name: x509.Name,
    common_name: str,
    san_dns: Sequence[str],
    san_ips: Sequence[str],
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    """Brief: Sign a leaf certificate (BasicConstraints ca=False + SANs).

    Inputs:
      - ca_key/ca_name: the signing CA's key and subject name.
      - common_name: the leaf certificate's CN.
      - san_dns/san_ips: SubjectAlternativeName DNS names and IPv4 addresses.

    Outputs:
      - tuple: (leaf private key, leaf certificate).
    """

    key = ec.generate_private_key(ec.SECP256R1())
    san_entries = [x509.DNSName(name) for name in san_dns]
    san_entries += [x509.IPAddress(ipaddress.IPv4Address(addr)) for addr in san_ips]
    not_before, not_after = _validity_window()
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.OID_COMMON_NAME, common_name)]))
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


def _pem_private_key(key: ec.EllipticCurvePrivateKey) -> bytes:
    """Brief: Serialize a private key as unencrypted PEM.

    Inputs:
      - key: the private key.

    Outputs:
      - bytes: PEM encoding.
    """

    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )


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
    key_path.chmod(0o600)
    return {
        "ca_file": str(ca_path),
        "cert_file": str(cert_path),
        "key_file": str(key_path),
    }


def write_combined_tls_material(directory: Path) -> dict[str, Any]:
    """Brief: Write CA + one combined client PEM (certificate and key in one file).

    Inputs:
      - directory: directory the ``ca.pem``/``client-combined.pem`` files are
        written into.

    Outputs:
      - dict[str, Any]: tls config block mapping with absolute ca_file and
        cert_file/key_file paths; cert_file and key_file are the SAME combined
        file (what parser completion produces, and a form operators may write
        explicitly). Contents are real PEM material: the CA certificate, and
        a CA-signed client certificate followed by its private key.

    Notes:
      - Tests exercising one-sided completion can drop ``key_file`` from the
        returned block to simulate a config that only names the combined
        ``cert_file``.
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
    combined_path = directory / "client-combined.pem"
    combined_path.write_bytes(
        client_cert.public_bytes(serialization.Encoding.PEM)
        + client_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    combined_path.chmod(0o600)
    combined = str(combined_path)
    return {
        "ca_file": str(ca_path),
        "cert_file": combined,
        "key_file": combined,
    }


def write_server_client_tls_material(
    directory: Path,
    *,
    server_san_dns: Sequence[str] = ("localhost",),
    server_san_ips: Sequence[str] = ("127.0.0.1",),
    client_cn: str = "foghorn-test-client",
) -> dict[str, Any]:
    """Brief: One CA signs a server certificate and a client certificate.

    Inputs:
      - directory: directory the PEM files are written into.
      - server_san_dns/server_san_ips: SubjectAlternativeName entries for the
        server certificate (real-server tests need the server cert to cover
        the hostname/IP clients verify against).
      - client_cn: CN of the client certificate (PostgreSQL ``cert`` auth
        maps the CN to the database role).

    Outputs:
      - dict[str, Any]: paths under ca_file, server_cert_file,
        server_key_file, client_cert_file, client_key_file and
        client_combined_file (client certificate + key in one PEM). All key
        material is written 0600 (libpq rejects group/world-readable keys).

    Notes:
      - Generates a fresh CA per call; use this when both sides of a real
        handshake need CA-signed material (server cert + client cert).
    """

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    ca_key, ca_name, ca_cert = _generate_ca()

    server_key, server_cert = _sign_leaf(
        ca_key, ca_name, "localhost", server_san_dns, server_san_ips
    )
    client_key, client_cert = _sign_leaf(ca_key, ca_name, client_cn, ("localhost",), ("127.0.0.1",))

    ca_path = directory / "ca.pem"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    server_cert_path = directory / "server.pem"
    server_cert_path.write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))
    server_key_path = directory / "server-key.pem"
    server_key_path.write_bytes(_pem_private_key(server_key))
    server_key_path.chmod(0o600)
    client_cert_path = directory / "client.pem"
    client_cert_path.write_bytes(client_cert.public_bytes(serialization.Encoding.PEM))
    client_key_path = directory / "client-key.pem"
    client_key_path.write_bytes(_pem_private_key(client_key))
    client_key_path.chmod(0o600)
    combined_path = directory / "client-combined.pem"
    combined_path.write_bytes(
        client_cert.public_bytes(serialization.Encoding.PEM) + _pem_private_key(client_key)
    )
    combined_path.chmod(0o600)
    return {
        "ca_file": str(ca_path),
        "server_cert_file": str(server_cert_path),
        "server_key_file": str(server_key_path),
        "client_cert_file": str(client_cert_path),
        "client_key_file": str(client_key_path),
        "client_combined_file": str(combined_path),
    }
