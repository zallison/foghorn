"""Unit tests for the secrets plugin family (file/inline backends + router)."""

from __future__ import annotations

from pathlib import Path

import pytest

from foghorn.plugins.resolve.zone_records import update_helpers
from foghorn.plugins.secrets import (
    SecretRecord,
    SecretsRouter,
    discover_secrets_backends,
    get_secrets_backend_class,
    load_secrets_router,
    set_active_secrets_router,
)
from foghorn.plugins.secrets.file import FileSecrets
from foghorn.plugins.secrets.inline import InlineSecrets
from foghorn.plugins.secrets.resolve import (
    materialize_tls_paths,
    resolve_token_value,
)


def test_discover_file_inline_and_mysql_aliases() -> None:
    """Brief: Registry exposes file/inline/mysql aliases.

    Inputs:
      - None.

    Outputs:
      - Asserts known aliases resolve.
    """

    reg = discover_secrets_backends()
    assert "file" in reg
    assert "inline" in reg
    assert "mysql" in reg or "mariadb" in reg
    assert get_secrets_backend_class("file") is FileSecrets
    assert get_secrets_backend_class("inline") is InlineSecrets


def test_file_backend_tsig_token_tls(tmp_path: Path) -> None:
    """Brief: File backend loads tsig/token/tls entries from paths only.

    Inputs:
      - tmp_path: Pytest temp directory.

    Outputs:
      - Asserts get/list return expected material.
    """

    secret_file = tmp_path / "tsig.secret"
    secret_file.write_text("dGVzdC1zZWNyZXQ=\n", encoding="utf-8")
    token_file = tmp_path / "api.token"
    token_file.write_text("super-token\n", encoding="utf-8")
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    cert.write_text("CERT\n", encoding="utf-8")
    key.write_text("KEY\n", encoding="utf-8")

    store = FileSecrets(
        entries=[
            {
                "id": "k1",
                "type": "tsig",
                "name": "key.example.com.",
                "algorithm": "hmac-sha256",
                "path": str(secret_file),
            },
            {
                "id": "admin-api",
                "type": "token",
                "path": str(token_file),
            },
            {
                "id": "admin-tls-cert",
                "type": "tls",
                "path": str(cert),
            },
            {
                "id": "admin-tls-key",
                "type": "tls",
                "path": str(key),
            },
        ]
    )
    assert store.validate_connection() is True
    tsig = store.get("k1")
    assert tsig is not None
    assert tsig.secret == "dGVzdC1zZWNyZXQ="
    assert tsig.as_tsig_key_dict()["name"] == "key.example.com."
    tok = store.get("admin-api")
    assert tok is not None and tok.token == "super-token"
    tls_cert = store.get("admin-tls-cert")
    tls_key = store.get("admin-tls-key")
    assert tls_cert is not None and tls_cert.cert_pem == b"CERT\n"
    assert tls_key is not None and tls_key.cert_pem == b"KEY\n"
    assert len(store.list(type="tsig")) == 1


def test_file_backend_rejects_inline_fields(tmp_path: Path) -> None:
    """Brief: File backend fails closed on inline token/secret/PEM fields.

    Inputs:
      - tmp_path: Pytest temp directory.

    Outputs:
      - Asserts ValueError naming module inline.
    """

    with pytest.raises(ValueError, match="module 'inline'"):
        FileSecrets(entries=[{"id": "t", "type": "token", "token": "nope"}])

    with pytest.raises(ValueError, match="module 'inline'"):
        FileSecrets(
            entries=[
                {
                    "id": "k",
                    "type": "tsig",
                    "name": "k.",
                    "secret": "dGVzdA==",
                }
            ]
        )


def test_inline_backend_tsig_token_tls() -> None:
    """Brief: Inline backend loads embedded tsig/token/tls values.

    Inputs:
      - None.

    Outputs:
      - Asserts get returns inline material.
    """

    store = InlineSecrets(
        entries=[
            {
                "id": "k1",
                "type": "tsig",
                "name": "key.example.com.",
                "algorithm": "hmac-sha256",
                "secret": "dGVzdC1zZWNyZXQ=",
            },
            {"id": "admin-api", "type": "token", "token": "super-token"},
            {
                "id": "admin-tls",
                "type": "tls",
                "cert_pem": "CERT",
                "key_pem": "KEY",
            },
        ]
    )
    assert store.validate_connection() is True
    assert store.get("k1") is not None and store.get("k1").secret == "dGVzdC1zZWNyZXQ="
    assert store.get("admin-api").token == "super-token"
    tls = store.get("admin-tls")
    assert tls is not None and tls.cert_pem == b"CERT" and tls.key_pem == b"KEY"


def test_inline_backend_rejects_file_fields(tmp_path: Path) -> None:
    """Brief: Inline backend fails closed on path fields.

    Inputs:
      - tmp_path: Pytest temp directory.

    Outputs:
      - Asserts ValueError naming module file.
    """

    token_file = tmp_path / "t"
    token_file.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError, match="module 'file'"):
        InlineSecrets(
            entries=[
                {
                    "id": "t",
                    "type": "token",
                    "value_file": str(token_file),
                }
            ]
        )


def test_router_requires_backend_and_key() -> None:
    """Brief: Consumer refs require backend/id plus lookup key.

    Inputs:
      - None.

    Outputs:
      - Asserts preferred {id,key} shape and rejects bare strings.
    """

    a = InlineSecrets(
        entries=[
            {"id": "shared", "type": "token", "token": "from-a"},
            {"id": "server1-tls-cert-secret", "type": "tls", "cert_pem": "CERT"},
            {"id": "server1-tls-secret", "type": "tls", "key_pem": "KEY"},
        ]
    )
    b = InlineSecrets(
        entries=[
            {"id": "shared", "type": "token", "token": "from-b"},
            {"id": "only-b", "type": "token", "token": "unique"},
        ]
    )
    router = SecretsRouter()
    router.add_backend("admin-tls", a)
    router.add_backend("b", b)

    cert = router.resolve_ref(
        {"id": "admin-tls", "key": "server1-tls-cert-secret"}, require=True
    )
    key = router.resolve_ref(
        {"id": "admin-tls", "key": "server1-tls-secret"}, require=True
    )
    assert cert is not None and cert.cert_pem == b"CERT"
    assert key is not None and key.key_pem == b"KEY"

    rec = router.get("only-b", backend="b", require=True)
    assert rec is not None and rec.token == "unique" and rec.backend_id == "b"

    rec2 = router.resolve_ref({"backend": "admin-tls", "key": "shared"}, require=True)
    assert rec2 is not None and rec2.token == "from-a"

    with pytest.raises(ValueError, match="backend/id and key"):
        router.resolve_ref("shared", require=True)

    with pytest.raises(ValueError, match="missing key"):
        router.resolve_ref({"id": "admin-tls"}, require=True)

    with pytest.raises(ValueError, match="ambiguous"):
        router.get("shared", require=True)


def test_load_secrets_router_from_config(tmp_path: Path) -> None:
    """Brief: load_secrets_router builds file and inline backends from config.

    Inputs:
      - tmp_path: Pytest temp directory.

    Outputs:
      - Asserts backend ids and token resolution.
    """

    token_path = tmp_path / "t"
    token_path.write_text("abc123", encoding="utf-8")
    cfg = {
        "backends": [
            {
                "id": "local",
                "module": "file",
                "config": {
                    "entries": [
                        {
                            "id": "admin",
                            "type": "token",
                            "path": str(token_path),
                        }
                    ]
                },
            },
            {
                "id": "dev",
                "module": "inline",
                "config": {
                    "entries": [
                        {"id": "demo", "type": "token", "token": "demo-token"},
                    ]
                },
            },
        ]
    }
    router = load_secrets_router(cfg)
    assert router is not None
    assert router.backend_ids == ["local", "dev"]
    rec = router.get("admin", backend="local")
    assert rec is not None and rec.token == "abc123"
    demo = router.get("demo", backend="dev")
    assert demo is not None and demo.token == "demo-token"


def test_tsig_key_sources_secrets_loader() -> None:
    """Brief: TSIG key_sources type=secrets pulls from active router.

    Inputs:
      - None.

    Outputs:
      - Asserts resolve_tsig_key_configs includes store keys.
    """

    store = InlineSecrets(
        entries=[
            {
                "id": "dyn",
                "type": "tsig",
                "name": "dyn.key.",
                "secret": "c2VjcmV0",
                "algorithm": "hmac-sha256",
            }
        ]
    )
    router = SecretsRouter({"tsig-db": store})
    set_active_secrets_router(router)
    try:
        zone = {
            "tsig": {
                "keys": [],
                "key_sources": [{"type": "secrets", "id": "tsig-db", "key": "dyn"}],
            }
        }
        keys = update_helpers.resolve_tsig_key_configs(zone)
        assert any(
            k.get("name") == "dyn.key." and k.get("secret") == "c2VjcmV0" for k in keys
        )
    finally:
        set_active_secrets_router(None)


def test_token_and_tls_resolve_helpers(tmp_path: Path) -> None:
    """Brief: Consumer helpers resolve token_secret and TLS material.

    Inputs:
      - tmp_path: Pytest temp directory.

    Outputs:
      - Asserts token value and path materialization from file-backed TLS.
    """

    cert = tmp_path / "c.pem"
    key = tmp_path / "k.pem"
    cert.write_bytes(b"CERTDATA")
    key.write_bytes(b"KEYDATA")
    files = FileSecrets(
        entries=[
            {
                "id": "server1-tls-cert-secret",
                "type": "tls",
                "path": str(cert),
            },
            {
                "id": "server1-tls-secret",
                "type": "tls",
                "path": str(key),
            },
        ]
    )
    tokens = InlineSecrets(
        entries=[{"id": "tok", "type": "token", "token": "tok-value"}]
    )
    router = SecretsRouter({"admin-tls": files, "inline-tokens": tokens})
    set_active_secrets_router(router)
    try:
        assert (
            resolve_token_value({"token_secret": {"id": "inline-tokens", "key": "tok"}})
            == "tok-value"
        )
        cfg = materialize_tls_paths(
            {
                "cert_secret": {
                    "id": "admin-tls",
                    "key": "server1-tls-cert-secret",
                },
                "key_secret": {
                    "id": "admin-tls",
                    "key": "server1-tls-secret",
                },
            }
        )
        assert Path(cfg["cert_file"]).read_bytes() == b"CERTDATA"
        assert Path(cfg["key_file"]).read_bytes() == b"KEYDATA"
    finally:
        set_active_secrets_router(None)


def test_file_dnssec_keys_dir_index(tmp_path: Path) -> None:
    """Brief: A DNSSEC keys directory entry is indexed as dnssec secrets.

    Inputs:
      - tmp_path: Pytest temp directory.

    Outputs:
      - Asserts KSK/ZSK records discovered by zone.
    """

    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    (keys_dir / "domainkey_example_com.ksk.key").write_bytes(b"KSKPEM")
    (keys_dir / "domainkey_example_com.zsk.key").write_bytes(b"ZSKPEM")
    store = FileSecrets(entries=[{"id": "keys", "path": str(keys_dir)}])
    ksk, zsk = store.get_dnssec_keys_for_zone("example.com.")
    assert ksk is not None and ksk.private_key_pem == b"KSKPEM"
    assert zsk is not None and zsk.private_key_pem == b"ZSKPEM"


def test_secret_record_put_file_backend(tmp_path: Path) -> None:
    """Brief: File backend put stores DNSSEC PEM under the keys directory entry.

    Inputs:
      - tmp_path: Pytest temp directory.

    Outputs:
      - Asserts put + get round-trip and on-disk file.
    """

    keys_dir = tmp_path / "dnssec"
    store = FileSecrets(
        entries=[{"id": "keys", "type": "dnssec", "path": str(keys_dir)}]
    )
    rec = SecretRecord(
        id="example.com-ksk",
        type="dnssec",
        zone="example.com",
        key_type="ksk",
        algorithm="ECDSAP256SHA256",
        private_key_pem=b"PRIVATE",
    )
    store.put(rec)
    got = store.get("example.com-ksk")
    assert got is not None and got.private_key_pem == b"PRIVATE"
    assert (keys_dir / "domainkey_example_com.ksk.key").read_bytes() == b"PRIVATE"


def test_inline_put_round_trip() -> None:
    """Brief: Inline backend put updates in-memory catalog.

    Inputs:
      - None.

    Outputs:
      - Asserts put + get for a token record.
    """

    store = InlineSecrets(entries=[])
    store.put(SecretRecord(id="t1", type="token", token="hello"))
    got = store.get("t1")
    assert got is not None and got.token == "hello"
