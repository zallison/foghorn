"""Tests for foghorn.utils.pem_tls combined/separate PEM helpers."""

from __future__ import annotations

from pathlib import Path

import pytest

from foghorn.utils import pem_tls

_CERT_BLOCK = (
    b"-----BEGIN CERTIFICATE-----\n"
    b"MIIBcertPAYLOAD\n"
    b"-----END CERTIFICATE-----\n"
)
_KEY_BLOCK = (
    b"-----BEGIN PRIVATE KEY-----\n"
    b"MIIBkeyPAYLOAD\n"
    b"-----END PRIVATE KEY-----\n"
)
_EXTRA_CERT = (
    b"-----BEGIN CERTIFICATE-----\n"
    b"MIIBchainPAYLOAD\n"
    b"-----END CERTIFICATE-----\n"
)


def test_classify_and_split_combined_pem() -> None:
    """Brief: Combined PEM yields cert chain + first private key.

    Inputs:
      - Combined cert+chain+key blob.

    Outputs:
      - is_combined True; split returns joined certs and key.
    """

    blob = _CERT_BLOCK + _EXTRA_CERT + _KEY_BLOCK
    blocks = pem_tls.classify_pem_blocks(blob)
    assert blocks.is_combined
    assert len(blocks.certificates) == 2
    assert len(blocks.keys) == 1
    cert, key = pem_tls.split_tls_pem(blob)
    assert cert == _CERT_BLOCK + _EXTRA_CERT
    assert key == _KEY_BLOCK


def test_combine_tls_pem_round_trip() -> None:
    """Brief: combine_tls_pem joins cert then key with trailing newlines.

    Inputs:
      - Separate cert and key PEMs.

    Outputs:
      - Combined bytes that classify as combined.
    """

    combined = pem_tls.combine_tls_pem(_CERT_BLOCK.rstrip(b"\n"), _KEY_BLOCK)
    assert combined.endswith(b"\n")
    assert pem_tls.classify_pem_blocks(combined).is_combined
    cert, key = pem_tls.split_tls_pem(combined)
    assert cert == _CERT_BLOCK
    assert key == _KEY_BLOCK


def test_normalize_separate_paths(tmp_path: Path) -> None:
    """Brief: Separate cert/key paths pass through unchanged.

    Inputs:
      - Two stub files under tmp_path.

    Outputs:
      - (cert, key) pair matching inputs.
    """

    cert = tmp_path / "c.pem"
    key = tmp_path / "k.pem"
    cert.write_text("CERT", encoding="utf-8")
    key.write_text("KEY", encoding="utf-8")
    assert pem_tls.normalize_tls_path_pair(str(cert), str(key)) == (
        str(cert),
        str(key),
    )


def test_normalize_combined_cert_only(tmp_path: Path) -> None:
    """Brief: cert_file alone completes to (path, path) when combined.

    Inputs:
      - Combined PEM written once.

    Outputs:
      - Both sides point at the same path.
    """

    path = tmp_path / "server.pem"
    path.write_bytes(_CERT_BLOCK + _KEY_BLOCK)
    assert pem_tls.normalize_tls_path_pair(str(path), None) == (str(path), str(path))
    assert pem_tls.normalize_tls_path_pair(
        str(path), None, require_material=True
    ) == (str(path), str(path))


def test_normalize_combined_key_only(tmp_path: Path) -> None:
    """Brief: key_file alone completes when the file is a combined PEM.

    Inputs:
      - Combined PEM referenced only as key_file.

    Outputs:
      - (path, path).
    """

    path = tmp_path / "server.pem"
    path.write_bytes(_CERT_BLOCK + _KEY_BLOCK)
    assert pem_tls.normalize_tls_path_pair(None, str(path)) == (str(path), str(path))


def test_normalize_cert_only_without_key_requires_combined(tmp_path: Path) -> None:
    """Brief: cert-only non-combined PEM fails when material is required.

    Inputs:
      - Certificate-only PEM path.

    Outputs:
      - ValueError mentioning combined PEM / key_file.
    """

    path = tmp_path / "cert.pem"
    path.write_bytes(_CERT_BLOCK)
    assert pem_tls.normalize_tls_path_pair(str(path), None) == (str(path), None)
    with pytest.raises(ValueError, match="combined PEM"):
        pem_tls.normalize_tls_path_pair(str(path), None, require_material=True)


def test_normalize_key_only_without_cert_rejects(tmp_path: Path) -> None:
    """Brief: key-only non-combined PEM is rejected.

    Inputs:
      - Private-key-only PEM path as key_file.

    Outputs:
      - ValueError.
    """

    path = tmp_path / "key.pem"
    path.write_bytes(_KEY_BLOCK)
    with pytest.raises(ValueError, match="without cert_file"):
        pem_tls.normalize_tls_path_pair(None, str(path))


def test_load_cert_chain_paths_omits_key_for_combined(tmp_path: Path, monkeypatch) -> None:
    """Brief: load_cert_chain_paths omits keyfile when paths match.

    Inputs:
      - Dummy SSLContext recording load_cert_chain kwargs.

    Outputs:
      - certfile only when key is None or same path.
    """

    calls: list[dict[str, object]] = []

    class _Ctx:
        def load_cert_chain(self, certfile=None, keyfile=None, password=None):
            calls.append({"certfile": certfile, "keyfile": keyfile})

    path = tmp_path / "c.pem"
    path.write_bytes(_CERT_BLOCK + _KEY_BLOCK)
    pem_tls.load_cert_chain_paths(_Ctx(), str(path), str(path))
    pem_tls.load_cert_chain_paths(_Ctx(), str(path), None)
    assert calls == [
        {"certfile": str(path), "keyfile": None},
        {"certfile": str(path), "keyfile": None},
    ]

    key = tmp_path / "k.pem"
    key.write_bytes(_KEY_BLOCK)
    pem_tls.load_cert_chain_paths(_Ctx(), str(path), str(key))
    assert calls[-1] == {"certfile": str(path), "keyfile": str(key)}


def test_resolve_admin_tls_files_allows_cert_only() -> None:
    """Brief: resolve_admin_tls_files accepts cert_file without key_file.

    Inputs:
      - Config mapping with only cert_file.

    Outputs:
      - (cert, None); key-only returns (None, key).
    """

    from foghorn.servers.webserver import tls_certs

    assert tls_certs.resolve_admin_tls_files({"cert_file": "a.pem"}) == ("a.pem", None)
    assert tls_certs.resolve_admin_tls_files({"key_file": "a.key"}) == (None, "a.key")
    assert tls_certs.resolve_admin_tls_files(
        {"cert_file": "a.pem", "key_file": "a.key"}
    ) == ("a.pem", "a.key")


def test_ensure_admin_tls_files_combined_pem(tmp_path: Path) -> None:
    """Brief: ensure_admin_tls_files completes a combined cert_file PEM.

    Inputs:
      - web_cfg with cert_file pointing at a combined PEM under tmp_path.

    Outputs:
      - (path, path) with generate=no.
    """

    from foghorn.servers.webserver.tls_certs import ensure_admin_tls_files

    combined = tmp_path / "server.pem"
    combined.write_bytes(_CERT_BLOCK + _KEY_BLOCK)
    # config_path under the same tree so path allowlist accepts the PEM.
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text("server: {}\n", encoding="utf-8")
    web_cfg = {"cert_file": str(combined), "generate": "no"}
    cert, key = ensure_admin_tls_files(
        web_cfg, config_path=str(cfg_path), location="server.http"
    )
    assert cert == str(combined)
    assert key == str(combined)
    assert web_cfg["cert_file"] == str(combined)
    assert web_cfg["key_file"] == str(combined)
