"""TLS PEM block parsing and cert/key path normalization.

Brief:
  Operators may supply either separate certificate and private-key PEMs or a
  single combined PEM (certificate + key, optionally with intermediate certs).
  These helpers detect PEM block types, split/combine material, and normalize
  filesystem path pairs so every TLS consumer can accept either shape.

Inputs:
  - PEM bytes/text and optional cert_file/key_file paths.

Outputs:
  - Parsed block lists, split/combined PEM bytes, and completed path pairs.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

# RFC 7468-style PEM labels we care about for TLS server/client material.
_CERT_LABELS = frozenset(
    {
        b"CERTIFICATE",
        b"X509 CERTIFICATE",
        b"TRUSTED CERTIFICATE",
    }
)
_KEY_LABELS = frozenset(
    {
        b"PRIVATE KEY",
        b"RSA PRIVATE KEY",
        b"EC PRIVATE KEY",
        b"DSA PRIVATE KEY",
        b"ENCRYPTED PRIVATE KEY",
        b"OPENSSH PRIVATE KEY",
    }
)

# Linear PEM scan (no nested quantifiers) to avoid ReDoS on hostile PEMs.
_BEGIN_MARKER = b"-----BEGIN "
_END_PREFIX = b"-----END "


@dataclass(frozen=True)
class PemBlocks:
    """Brief: Classified PEM blocks from one blob.

    Inputs (fields):
      - certificates: Ordered CERTIFICATE blocks (leaf first when combined).
      - keys: Ordered private-key blocks.
      - other: Unrecognized PEM blocks preserved for round-trips.

    Outputs:
      - Immutable classification used by split/combine helpers.
    """

    certificates: tuple[bytes, ...] = ()
    keys: tuple[bytes, ...] = ()
    other: tuple[bytes, ...] = ()

    @property
    def has_certificate(self) -> bool:
        """Brief: True when at least one certificate block is present."""

        return bool(self.certificates)

    @property
    def has_private_key(self) -> bool:
        """Brief: True when at least one private-key block is present."""

        return bool(self.keys)

    @property
    def is_combined(self) -> bool:
        """Brief: True when both certificate and private-key material exist."""

        return self.has_certificate and self.has_private_key


def _as_bytes(pem: bytes | str | bytearray | memoryview) -> bytes:
    """Brief: Coerce PEM text/bytes to raw bytes.

    Inputs:
      - pem: PEM content as bytes-like or str.

    Outputs:
      - bytes: UTF-8 encoded when given str.
    """

    if isinstance(pem, (bytes, bytearray, memoryview)):
        return bytes(pem)
    return str(pem).encode("utf-8")


def iter_pem_blocks(pem: bytes | str | bytearray | memoryview) -> list[tuple[bytes, bytes]]:
    """Brief: Yield (label, full_block_bytes) for each PEM block in order.

    Inputs:
      - pem: PEM blob that may contain multiple blocks.

    Outputs:
      - list of (uppercased label without BEGIN/END, full block including
        headers and a trailing newline when the source had one).
    """

    data = _as_bytes(pem)
    out: list[tuple[bytes, bytes]] = []
    pos = 0
    while True:
        begin = data.find(_BEGIN_MARKER, pos)
        if begin < 0:
            break
        label_start = begin + len(_BEGIN_MARKER)
        label_end = data.find(b"-----", label_start)
        if label_end < 0:
            break
        label = data[label_start:label_end].strip().upper()
        header_end = data.find(b"\n", label_end)
        if header_end < 0:
            break
        end_needle = _END_PREFIX + label + b"-----"
        end = data.find(end_needle, header_end + 1)
        if end < 0:
            # Unknown/corrupt block; skip past this BEGIN to keep scanning linear.
            pos = label_end + 5
            continue
        block_end = end + len(end_needle)
        if block_end < len(data) and data[block_end : block_end + 1] in (b"\r", b"\n"):
            if data[block_end : block_end + 2] == b"\r\n":
                block_end += 2
            else:
                block_end += 1
        block = data[begin:block_end]
        if not block.endswith(b"\n"):
            block = block + b"\n"
        out.append((label, block))
        pos = block_end
    return out


def classify_pem_blocks(pem: bytes | str | bytearray | memoryview) -> PemBlocks:
    """Brief: Split a PEM blob into certificate, key, and other blocks.

    Inputs:
      - pem: PEM bytes or text (combined or single-purpose).

    Outputs:
      - PemBlocks with ordered certificate/key/other tuples.

    Example:
      >>> blocks = classify_pem_blocks(open('server.pem','rb').read())
      >>> blocks.is_combined
      True
    """

    certs: list[bytes] = []
    keys: list[bytes] = []
    other: list[bytes] = []
    for label, block in iter_pem_blocks(pem):
        if label in _CERT_LABELS:
            certs.append(block)
        elif label in _KEY_LABELS:
            keys.append(block)
        else:
            other.append(block)
    return PemBlocks(
        certificates=tuple(certs),
        keys=tuple(keys),
        other=tuple(other),
    )


def split_tls_pem(
    pem: bytes | str | bytearray | memoryview,
) -> tuple[bytes | None, bytes | None]:
    """Brief: Extract certificate chain and private-key PEMs from one blob.

    Inputs:
      - pem: Combined or single-purpose TLS PEM material.

    Outputs:
      - (cert_pem, key_pem): cert_pem is all certificate blocks joined (leaf
        first); key_pem is the first private-key block. Either side may be None
        when that material is absent.

    Notes:
      - Intermediate/CA certificates that share the file stay in cert_pem so
        load_cert_chain can present the full chain.
    """

    blocks = classify_pem_blocks(pem)
    cert_pem = b"".join(blocks.certificates) if blocks.certificates else None
    key_pem = blocks.keys[0] if blocks.keys else None
    return cert_pem, key_pem


def combine_tls_pem(
    cert_pem: bytes | str | bytearray | memoryview | None,
    key_pem: bytes | str | bytearray | memoryview | None,
) -> bytes:
    """Brief: Join certificate and private-key PEMs into one combined blob.

    Inputs:
      - cert_pem: Certificate (and optional chain) PEM bytes/text.
      - key_pem: Private-key PEM bytes/text.

    Outputs:
      - bytes: Combined PEM with certificates first, then the key. Empty when
        both inputs are empty/None.

    Example:
      >>> combine_tls_pem(b'-----BEGIN CERTIFICATE-----\\n...\\n', key)
    """

    parts: list[bytes] = []
    if cert_pem:
        cert_b = _as_bytes(cert_pem)
        if cert_b and not cert_b.endswith(b"\n"):
            cert_b = cert_b + b"\n"
        parts.append(cert_b)
    if key_pem:
        key_b = _as_bytes(key_pem)
        if key_b and not key_b.endswith(b"\n"):
            key_b = key_b + b"\n"
        parts.append(key_b)
    return b"".join(parts)


def read_pem_file(path: str | os.PathLike[str]) -> bytes:
    """Brief: Read PEM bytes from a filesystem path.

    Inputs:
      - path: Certificate/key/combined PEM path.

    Outputs:
      - bytes: File contents.

    Raises:
      - OSError / FileNotFoundError when the path cannot be read.
    """

    return Path(path).expanduser().read_bytes()


def pem_file_has_certificate(path: str | os.PathLike[str]) -> bool:
    """Brief: Return True when path contains at least one certificate block.

    Inputs:
      - path: PEM file path.

    Outputs:
      - bool. False when missing/unreadable/no cert blocks.
    """

    try:
        return classify_pem_blocks(read_pem_file(path)).has_certificate
    except OSError:
        return False


def pem_file_has_private_key(path: str | os.PathLike[str]) -> bool:
    """Brief: Return True when path contains at least one private-key block.

    Inputs:
      - path: PEM file path.

    Outputs:
      - bool. False when missing/unreadable/no key blocks.
    """

    try:
        return classify_pem_blocks(read_pem_file(path)).has_private_key
    except OSError:
        return False


def pem_file_is_combined(path: str | os.PathLike[str]) -> bool:
    """Brief: Return True when path holds both certificate and private key.

    Inputs:
      - path: PEM file path.

    Outputs:
      - bool.
    """

    try:
        return classify_pem_blocks(read_pem_file(path)).is_combined
    except OSError:
        return False


def normalize_tls_path_pair(
    cert_file: str | None,
    key_file: str | None,
    *,
    require_material: bool = False,
    location: str = "TLS",
) -> tuple[str | None, str | None]:
    """Brief: Accept separate or combined cert/key paths and complete the pair.

    Inputs:
      - cert_file: Optional certificate path (may be a combined PEM).
      - key_file: Optional private-key path.
      - require_material: When True, raise if a configured path is incomplete
        on disk (missing key material for cert-only, etc.).
      - location: Config path label for error text.

    Outputs:
      - (cert_file, key_file):
        * both None when neither configured
        * separate paths unchanged when both set
        * cert-only combined PEM completed as (path, path)
        * key-only combined PEM completed as (path, path) when the key file
          also carries a certificate

    Raises:
      - ValueError: key-only without certificate material; cert-only without
        private-key material when require_material and the file exists; or
        incomplete pair when require_material and files are missing.

    Notes:
      - Backends that accept a single combined file can ignore key_file when
        it equals cert_file. Backends that require two paths can pass both
        (same path twice is valid for ssl.load_cert_chain / uvicorn).
    """

    cert = str(cert_file).strip() if cert_file else None
    key = str(key_file).strip() if key_file else None
    if cert == "":
        cert = None
    if key == "":
        key = None

    if cert is None and key is None:
        return None, None

    if cert is not None and key is not None:
        if require_material:
            cert_ok = os.path.isfile(cert)
            key_ok = os.path.isfile(key)
            if not (cert_ok and key_ok):
                raise ValueError(
                    f"{location} TLS certificate/key not found; "
                    f"cert_file={cert} (exists={cert_ok}); "
                    f"key_file={key} (exists={key_ok})"
                )
            # Same path twice: treat as combined and validate both block types.
            # Separate files are left to the TLS stack (tests often use stubs).
            try:
                same = os.path.samefile(cert, key)
            except OSError:
                same = cert == key
            if same:
                blocks = classify_pem_blocks(read_pem_file(cert))
                if not blocks.has_certificate or not blocks.has_private_key:
                    raise ValueError(
                        f"{location} combined TLS PEM {cert!r} must contain "
                        "both a CERTIFICATE and a PRIVATE KEY block"
                    )
        return cert, key

    if key is not None and cert is None:
        # key_file alone: only valid when the file is a combined PEM.
        if not os.path.isfile(key):
            if require_material:
                raise ValueError(
                    f"{location} TLS key_file={key!r} is set without cert_file "
                    "and the file is missing"
                )
            return None, key
        blocks = classify_pem_blocks(read_pem_file(key))
        if blocks.is_combined:
            return key, key
        raise ValueError(
            f"{location} TLS key_file is set without cert_file; provide cert_file "
            "or a combined PEM that contains both CERTIFICATE and PRIVATE KEY "
            f"(key_file={key!r})"
        )

    assert cert is not None and key is None
    if not os.path.isfile(cert):
        if require_material:
            raise ValueError(
                f"{location} TLS cert_file={cert!r} is set without key_file "
                "and the file is missing (use a combined PEM or set key_file)"
            )
        # Not on disk yet (generation path); leave key unset for callers.
        return cert, None

    blocks = classify_pem_blocks(read_pem_file(cert))
    if blocks.is_combined:
        return cert, cert
    if blocks.has_private_key and not blocks.has_certificate:
        raise ValueError(
            f"{location} cert_file={cert!r} contains a PRIVATE KEY but no "
            "CERTIFICATE; set key_file/cert_file separately or use a combined PEM"
        )
    if require_material:
        raise ValueError(
            f"{location} cert_file={cert!r} is set without key_file and is not a "
            "combined PEM (missing PRIVATE KEY block); set key_file or combine them"
        )
    return cert, None


def load_cert_chain_paths(
    ctx: object,
    cert_file: str,
    key_file: str | None = None,
) -> None:
    """Brief: Load cert/key into an SSLContext, accepting combined PEMs.

    Inputs:
      - ctx: ssl.SSLContext (duck-typed; needs load_cert_chain).
      - cert_file: Certificate path or combined PEM path.
      - key_file: Optional private-key path; omitted/same-as-cert uses cert_file.

    Outputs:
      - None. Calls ctx.load_cert_chain.

    Notes:
      - When key_file is None or equals cert_file, keyfile is omitted so OpenSSL
        reads the private key from the certificate file.
    """

    load = getattr(ctx, "load_cert_chain", None)
    if not callable(load):
        raise TypeError("ctx must provide load_cert_chain")
    cert = str(cert_file)
    key = str(key_file).strip() if key_file else None
    if not key or key == cert:
        load(certfile=cert)
        return
    try:
        same = os.path.samefile(cert, key)
    except OSError:
        same = False
    if same:
        load(certfile=cert)
        return
    load(certfile=cert, keyfile=key)
