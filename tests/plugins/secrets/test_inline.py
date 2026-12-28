"""Tests for foghorn.plugins.secrets.inline (InlineSecrets backend)."""

from __future__ import annotations

import logging

import pytest

from foghorn.plugins.secrets.base import SecretRecord
from foghorn.plugins.secrets.inline import InlineSecrets


def _entry(**overrides) -> dict:
    """Brief: Build a minimal inline catalog entry with overrides.

    Inputs:
      - Keyword overrides merged over id/type defaults.
    Outputs:
      - dict entry mapping.
    """

    entry = {"id": "s1", "type": "token", "token": "tok"}
    entry.update(overrides)
    return entry


def test_inline_rejects_keys_dir_config():
    """Brief: Non-empty keys_dir config is refused for the inline backend.

    Inputs:
      - InlineSecrets configured with keys_dir values.
    Outputs:
      - ValueError for non-empty keys_dir; None for empty/whitespace keys_dir.
    """

    with pytest.raises(ValueError, match="does not support keys_dir"):
        InlineSecrets(keys_dir="/tmp/keys")

    store = InlineSecrets(keys_dir="   ")
    assert store.validate_connection() is True


def test_inline_ignores_non_list_entries():
    """Brief: entries values that are not lists are ignored.

    Inputs:
      - entries=None, a dict, and a string.
    Outputs:
      - Empty catalog in every case.
    """

    for entries in (None, {"id": "s1"}, "token"):
        store = InlineSecrets(entries=entries)
        assert store.list() == []


def test_inline_skips_non_dict_entries():
    """Brief: Non-dict entries in the list are skipped silently.

    Inputs:
      - entries list mixing None, a string and one valid dict entry.
    Outputs:
      - Catalog holds only the valid entry.
    """

    store = InlineSecrets(entries=[None, "nope", _entry()])
    assert [rec.id for rec in store.list()] == ["s1"]


def test_inline_entry_missing_id_or_type_ignored(caplog):
    """Brief: Entries without id or type are warned and ignored.

    Inputs:
      - Entries missing id (but with name), missing type, and blank id.
    Outputs:
      - Warning log; only the name-fallback entry is stored.
    """

    entries = [
        {"type": "token", "token": "t", "name": "from-name"},
        {"id": "s2"},
        {"id": "   ", "type": "token", "token": "t"},
    ]
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.inline"):
        store = InlineSecrets(entries=entries)
    assert "missing id/type" in caplog.text
    assert [rec.id for rec in store.list()] == ["from-name"]


def test_inline_entry_type_normalized():
    """Brief: type is trimmed/lowercased; identity fields stripped from gnupg meta.

    Inputs:
      - Padded mixed-case type entry and a gnupg entry with extra meta.

    Outputs:
      - Normalized type; gnupg meta excludes id/type/comment.
    """

    store = InlineSecrets(
        entries=[
            _entry(id="old", type=" GNUPG ", token=None),
            {
                "id": "g",
                "type": "gnupg",
                "comment": "c",
                "keyserver": "ks",
            },
        ]
    )
    assert store.get("old").type == "gnupg"
    g = store.get("g")
    assert g.type == "gnupg"
    assert g.meta == {"keyserver": "ks"}


def test_inline_rejects_file_fields():
    """Brief: File-path fields on inline entries raise ValueError.

    Inputs:
      - Entries carrying cert_file / secret_file / path / root / keys_dir
        fields.
    Outputs:
      - ValueError listing the offending fields; None-valued fields pass.
    """

    with pytest.raises(ValueError, match="has file fields \\['cert_file'\\]"):
        InlineSecrets(entries=[_entry(cert_file="/etc/cert.pem")])

    with pytest.raises(ValueError, match="has file fields \\['path'\\]"):
        InlineSecrets(entries=[_entry(path="/etc/cert.pem")])

    with pytest.raises(ValueError, match="has file fields"):
        InlineSecrets(entries=[_entry(root="/srv", base_dir="/srv", keys_dir="/k")])

    store = InlineSecrets(entries=[_entry(cert_file=None, root=None, path=None)])
    assert store.list()[0].id == "s1"


def test_inline_tls_pems_and_missing_material():
    """Brief: TLS entries encode PEM fields; all-missing raises ValueError.

    Inputs:
      - TLS entry with all three PEMs, one with only ca_pem, one with none.
    Outputs:
      - Bytes PEMs on records; ValueError for the empty TLS entry.
    """

    store = InlineSecrets(
        entries=[
            _entry(
                id="t1",
                type="tls",
                cert_pem="CERT",
                key_pem="KEY",
                ca_pem="CA",
                token=None,
            ),
            _entry(id="t2", type="tls", ca_pem="CA", token=None),
        ]
    )
    t1 = store.get("t1")
    assert t1.cert_pem == b"CERT"
    assert t1.key_pem == b"KEY"
    assert t1.ca_pem == b"CA"
    assert store.get("t2").cert_pem is None

    with pytest.raises(ValueError, match="type=tls requires"):
        InlineSecrets(entries=[_entry(id="t3", type="tls", token=None)])


def test_inline_tsig_defaults_and_secret_required():
    """Brief: TSIG entries default name/algorithm and require secret.

    Inputs:
      - TSIG entry with explicit name/algorithm and extras; one missing secret.
    Outputs:
      - Record with defaults applied; ValueError when secret is None.
    """

    store = InlineSecrets(
        entries=[
            _entry(
                id="k1",
                type="tsig",
                token=None,
                secret="sec",
                algorithm="hmac-md5",
                allow_names=["a.example"],
                allow_clients_files=["/f"],
            )
        ]
    )
    rec = store.get("k1")
    assert rec.name == "k1"
    assert rec.algorithm == "hmac-md5"
    assert rec.secret == "sec"
    assert rec.extra == {"allow_names": ["a.example"], "allow_clients_files": ["/f"]}

    with pytest.raises(ValueError, match="type=tsig requires secret"):
        InlineSecrets(entries=[_entry(id="k2", type="tsig", token=None, secret=None)])


def test_inline_token_value_secret_precedence():
    """Brief: Token entries prefer token, then value, then secret.

    Inputs:
      - Token entries supplying each field alone and all three at once.
    Outputs:
      - Record token follows precedence; ValueError when none present.
    """

    store = InlineSecrets(
        entries=[
            _entry(id="a", token="tk", value="vl", secret="sc"),
            _entry(id="b", type="token", token=None, value="vl", secret=None),
            _entry(id="c", type="token", token=None, value=None, secret="sc"),
        ]
    )
    assert store.get("a").token == "tk"
    assert store.get("b").token == "vl"
    assert store.get("c").token == "sc"

    with pytest.raises(ValueError, match="type=token requires"):
        InlineSecrets(
            entries=[_entry(id="d", type="token", token=None, value=None, secret=None)]
        )


def test_inline_dnssec_normalization_and_missing_key():
    """Brief: DNSSEC entries normalize zone/key_type and require PEM.

    Inputs:
      - DNSSEC entry with mixed-case zone, str PEM; one missing private_key_pem.
    Outputs:
      - Normalized zone/algorithm/bytes PEM; ValueError when PEM missing.
    """

    store = InlineSecrets(
        entries=[
            _entry(
                id="z1",
                type="dnssec",
                token=None,
                zone="Example.COM.",
                key_type=" KSK ",
                private_key_pem="PEM",
            )
        ]
    )
    rec = store.get("z1")
    assert rec.zone == "example.com"
    assert rec.key_type == "ksk"
    assert rec.algorithm == "ECDSAP256SHA256"
    assert rec.private_key_pem == b"PEM"

    with pytest.raises(ValueError, match="type=dnssec requires private_key_pem"):
        InlineSecrets(
            entries=[_entry(id="z2", type="dnssec", token=None, zone="example.com.")]
        )


def test_inline_dnssec_keeps_bytes_pem():
    """Brief: DNSSEC private_key_pem given as bytes is preserved as-is.

    Inputs:
      - DNSSEC entry with a bytes PEM value.
    Outputs:
      - Record private_key_pem equals the original bytes.
    """

    pem = b"\x00\x01binary"
    store = InlineSecrets(
        entries=[
            _entry(
                id="z3",
                type="dnssec",
                token=None,
                private_key_pem=pem,
            )
        ]
    )
    assert store.get("z3").private_key_pem == pem


def test_inline_gnupg_stores_meta_only():
    """Brief: gnupg entries keep opaque meta minus identity fields.

    Inputs:
      - gnupg entry with comment and extra metadata fields.
    Outputs:
      - Record meta excludes id/name/type/comment, keeps the rest.
    """

    store = InlineSecrets(
        entries=[
            {
                "id": "g1",
                "type": "gnupg",
                "comment": "hello",
                "keyserver": "keys.openpgp.org",
            }
        ]
    )
    rec = store.get("g1")
    assert rec.meta == {"keyserver": "keys.openpgp.org"}
    assert rec.token is None


def test_inline_unknown_type_stores_meta(caplog):
    """Brief: Unknown types are warned and store non-secret meta only.

    Inputs:
      - Entry with type 'mystery' and a note field.
    Outputs:
      - Warning log; type on record; identity keys absent from meta.
    """

    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.inline"):
        store = InlineSecrets(
            entries=[_entry(id="u1", type="mystery", token=None, note="keep")]
        )
    assert "Unknown secrets type" in caplog.text
    rec = store.get("u1")
    assert rec.type == "mystery"
    assert rec.meta.get("note") == "keep"
    assert "type" not in rec.meta
    assert "id" not in rec.meta


def test_inline_get_strips_id_and_returns_copy():
    """Brief: get() strips ids, misses return None, copies are detached.

    Inputs:
      - Padded id lookup, unknown id, and mutation of a returned record.
    Outputs:
      - Found record; None for misses; store unaffected by caller mutation.
    """

    store = InlineSecrets(entries=[_entry()])
    store.backend_id = "backend-1"

    rec = store.get("  s1  ")
    assert rec is not None
    assert rec.backend_id == "backend-1"
    rec.extra["mutated"] = True
    rec.meta["mutated"] = True
    assert store.get("s1").extra == {}
    assert store.get("nope") is None


def test_inline_list_sorted_and_type_filtered():
    """Brief: list() sorts by id and filters case-insensitively by type.

    Inputs:
      - Mixed-type catalog queried with None, 'TOKEN', and '' filters.
    Outputs:
      - Sorted ids; filtered subsets; empty filter returns everything.
    """

    store = InlineSecrets(
        entries=[
            _entry(id="b", type="tsig", token=None, secret="s"),
            _entry(id="a", type="token", token="t"),
            _entry(id="c", type="gnupg", token=None),
        ]
    )
    assert [r.id for r in store.list()] == ["a", "b", "c"]
    assert [r.id for r in store.list(type=" TOKEN ")] == ["a"]
    assert [r.id for r in store.list(type="")] == ["a", "b", "c"]
    assert store.list(type="tsig")[0].secret == "s"


def test_inline_put_read_only_raises():
    """Brief: writable=False makes put() raise RuntimeError.

    Inputs:
      - Read-only store receiving a SecretRecord.
    Outputs:
      - RuntimeError mentioning read-only.
    """

    store = InlineSecrets(entries=[_entry()], writable=False)
    with pytest.raises(RuntimeError, match="read-only"):
        store.put(SecretRecord(id="x", type="token", token="t"))


def test_inline_put_requires_id():
    """Brief: put() with blank id raises ValueError.

    Inputs:
      - Writable store receiving a record with whitespace-only id.
    Outputs:
      - ValueError about SecretRecord.id.
    """

    store = InlineSecrets()
    with pytest.raises(ValueError, match="SecretRecord.id is required"):
        store.put(SecretRecord(id="   ", type="token"))


def test_inline_put_stores_lowercased_type_copy():
    """Brief: put() stores a detached record with lowercased type.

    Inputs:
      - Record with type 'Token' and extra dict shared with the caller.
    Outputs:
      - get() returns lowercased type; caller mutations do not leak.
    """

    store = InlineSecrets()
    extra = {"k": 1}
    store.put(SecretRecord(id="n1", type="Token", token="t", extra=extra))
    extra["k"] = 2
    rec = store.get("n1")
    assert rec.type == "token"
    assert rec.extra == {"k": 1}


def test_inline_reload_rebuilds_from_config():
    """Brief: reload() discards put() changes and re-ingests config entries.

    Inputs:
      - Store with one config entry; a put() record added before reload.
    Outputs:
      - After reload only the config entry remains.
    """

    store = InlineSecrets(entries=[_entry()])
    store.put(SecretRecord(id="added", type="token", token="t"))
    assert store.get("added") is not None

    store.reload()
    assert store.get("added") is None
    assert store.get("s1") is not None


def test_inline_missing_id_log_omits_secrets(caplog):
    """Brief: Missing id/type logs key names, not token values.

    Inputs:
      - Entry missing type with a token value.
      - caplog at WARNING.

    Outputs:
      - Warning has keys= and omits the token string.
    """

    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.inline"):
        store = InlineSecrets(
            entries=[{"id": "x", "token": "super-secret-token-value"}]
        )
    assert store.list() == []
    assert "super-secret-token-value" not in caplog.text
    assert "keys=" in caplog.text


def test_inline_unknown_type_meta_strips_secrets():
    """Brief: Unknown inline types keep non-secret meta only.

    Inputs:
      - type=mystery with token and note fields.

    Outputs:
      - meta has note only; token not in meta/record.
    """

    store = InlineSecrets(
        entries=[{"id": "m", "type": "mystery", "token": "nope", "note": "keep"}]
    )
    rec = store.get("m")
    assert rec is not None
    assert rec.meta.get("note") == "keep"
    assert "token" not in rec.meta
    assert rec.token is None


def test_inline_tsig_empty_secret_raises():
    """Brief: TSIG secret present but empty/whitespace fails closed (audit #48).

    Inputs:
      - tsig entries with empty and whitespace-only secret values.

    Outputs:
      - Asserts ValueError naming the entry id and the secret field.
    """

    for secret in ("", "   ", "\n\t"):
        with pytest.raises(
            ValueError, match=r"entry 'ts' type=tsig secret must be non-empty"
        ):
            InlineSecrets(
                entries=[_entry(id="ts", type="tsig", token=None, secret=secret)]
            )


def test_inline_token_empty_values_raise_without_fallthrough():
    """Brief: Empty token/value/secret raise naming the field, no fall-through.

    Inputs:
      - Token entries with an empty preferred field and non-empty others.

    Outputs:
      - Asserts ValueError names the explicitly-present empty field.
    """

    with pytest.raises(
        ValueError, match=r"entry 'a' type=token token must be non-empty"
    ):
        InlineSecrets(entries=[_entry(id="a", token="", value="vl", secret="sc")])

    with pytest.raises(
        ValueError, match=r"entry 'b' type=token value must be non-empty"
    ):
        InlineSecrets(
            entries=[_entry(id="b", type="token", token=None, value="  ", secret=None)]
        )

    with pytest.raises(
        ValueError, match=r"entry 'c' type=token secret must be non-empty"
    ):
        InlineSecrets(
            entries=[_entry(id="c", type="token", token=None, value=None, secret=" \n")]
        )


def test_inline_rejects_username_user_password_file_fields():
    """Brief: username_file/user_file/password_file are refused on inline entries.

    Inputs:
      - Entries carrying each of the three credential file fields (audit #49).

    Outputs:
      - Asserts ValueError lists the offending field; None-valued fields pass.
    """

    for field in ("username_file", "user_file", "password_file"):
        with pytest.raises(ValueError, match=rf"has file fields \['{field}'\]"):
            InlineSecrets(entries=[_entry(id="f1", **{field: "/etc/secret"})])

    store = InlineSecrets(
        entries=[
            _entry(
                id="f2",
                cert_file=None,
                username_file=None,
                user_file=None,
                password_file=None,
            )
        ]
    )
    assert store.list()[0].id == "f2"


def test_inline_connection_security_is_local():
    """Brief: The inline backend classifies as local (no network transport).

    Inputs:
      - Empty config.

    Outputs:
      - None; asserts "local".
    """

    assert InlineSecrets.connection_security({}) == "local"
