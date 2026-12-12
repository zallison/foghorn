"""Brief: Additional coverage tests for zone signer key helpers.

Inputs:
  - None directly; generated EC keys and stub secrets routers only.

Outputs:
  - None; assertions on PEM loading and secrets lookup fallbacks.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from foghorn.dnssec import zone_signer


def _ec_pem() -> bytes:
    """Brief: Generate a fresh EC private key and return its PEM bytes.

    Inputs:
      - None.

    Outputs:
      - bytes: PKCS8 PEM encoding of an SECP256R1 private key.
    """

    key = ec.generate_private_key(ec.SECP256R1())
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def test_candidate_key_lookup_dirs_skips_non_config_parts() -> None:
    """Brief: Relative paths without config segments keep only the base dir.

    Inputs:
      - Relative keys directory with plain segments.

    Outputs:
      - None; assertion that only the configured dir is returned.
    """

    dirs = zone_signer._candidate_key_lookup_dirs(Path("keys/sub"))
    assert dirs == [Path("keys/sub")]


def test_private_key_from_pem_rejects_non_bytes() -> None:
    """Brief: Non-bytes PEM inputs return None.

    Inputs:
      - None and a plain string.

    Outputs:
      - None; assertions that both return None.
    """

    assert zone_signer._private_key_from_pem(None) is None
    assert zone_signer._private_key_from_pem("string") is None


def test_private_key_from_pem_rejects_empty() -> None:
    """Brief: Empty PEM buffers return None.

    Inputs:
      - Empty bytes and bytearray.

    Outputs:
      - None; assertions that both return None.
    """

    assert zone_signer._private_key_from_pem(b"") is None
    assert zone_signer._private_key_from_pem(bytearray()) is None


def test_private_key_from_pem_loads_valid_key() -> None:
    """Brief: A valid PKCS8 PEM loads into a key object.

    Inputs:
      - Generated EC private key PEM.

    Outputs:
      - None; assertion that a non-None key is returned.
    """

    key = zone_signer._private_key_from_pem(_ec_pem())
    assert key is not None


def test_private_key_from_pem_rejects_garbage() -> None:
    """Brief: Unparseable PEM bytes return None without raising.

    Inputs:
      - Garbage bytes.

    Outputs:
      - None; assertion that None is returned.
    """

    assert zone_signer._private_key_from_pem(b"not-a-pem") is None


def test_try_load_dnssec_from_secrets_extracts_ids(monkeypatch) -> None:
    """Brief: Secrets lookup forwards backend and key ids from config.

    Inputs:
      - Stub router returning one record; dnssec_signing-style config dict.

    Outputs:
      - None; assertions that ids reach the router and invalid PEM yields None.
    """

    seen: dict[str, object] = {}

    class FakeRouter:
        def get_dnssec_keys(
            self,
            zone: str,
            *,
            backend: str | None = None,
            ksk_id: str | None = None,
            zsk_id: str | None = None,
        ) -> tuple[object, object]:
            seen["zone"] = zone
            seen["backend"] = backend
            seen["ksk_id"] = ksk_id
            seen["zsk_id"] = zsk_id
            return SimpleNamespace(private_key_pem=b"pem"), None

    monkeypatch.setattr(
        "foghorn.plugins.secrets.router.get_active_secrets_router",
        lambda: FakeRouter(),
    )
    ksk, zsk = zone_signer._try_load_dnssec_from_secrets(
        "example.com.",
        secrets_cfg={"backend": "file", "ksk_id": "k1", "zsk_id": "z1"},
    )
    assert seen == {
        "zone": "example.com.",
        "backend": "file",
        "ksk_id": "k1",
        "zsk_id": "z1",
    }
    assert ksk is None
    assert zsk is None


def test_try_load_dnssec_from_secrets_handles_lookup_failure(monkeypatch) -> None:
    """Brief: A raising secrets router yields (None, None).

    Inputs:
      - Stub router whose get_dnssec_keys raises; no config dict.

    Outputs:
      - None; assertions that both keys are None.
    """

    class BrokenRouter:
        def get_dnssec_keys(
            self, *args: object, **kwargs: object
        ) -> tuple[object, object]:
            raise RuntimeError("boom")

    monkeypatch.setattr(
        "foghorn.plugins.secrets.router.get_active_secrets_router",
        lambda: BrokenRouter(),
    )
    ksk, zsk = zone_signer._try_load_dnssec_from_secrets(
        "example.com.", secrets_cfg=None
    )
    assert ksk is None
    assert zsk is None
