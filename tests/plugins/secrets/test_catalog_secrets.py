"""Tests for foghorn.plugins.secrets.catalog_secrets (CatalogSecrets backend).

Covers JSON/JSONL/JSONC/YAML loading, every SECRET_TYPES entry shape, scoped
and bare lookups, duplicate/missing/malformed inputs, config validation
errors, in-memory put/reload, and router integration for module: catalog/json/yaml.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from foghorn.plugins.secrets.base import SecretRecord
from foghorn.plugins.secrets.catalog_secrets import (
    CatalogSecrets,
    _strip_jsonc,
    _strip_jsonc_comments,
    _strip_jsonc_trailing_commas,
)
from foghorn.plugins.secrets.registry import get_secrets_backend_class
from foghorn.plugins.secrets.router import load_secrets_router


def _write(tmp_path: Path, name: str, text: str) -> Path:
    """Brief: Write a catalog file under tmp_path and return its path.

    Inputs:
      - tmp_path: pytest temporary directory.
      - name: File name (may include subdirectories).
      - text: File content.

    Outputs:
      - Path to the written file.
    """

    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _token_file(tmp_path: Path) -> Path:
    """Brief: Write a one-entry token catalog file.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - Path to secrets.json containing id=admin-token type=token.
    """

    return _write(
        tmp_path,
        "secrets.json",
        json.dumps(
            [
                {
                    "id": "admin-token",
                    "type": "token",
                    "value": "foo-bar-baz",
                }
            ]
        ),
    )


def test_registry_resolves_catalog_aliases() -> None:
    """Brief: Registry exposes catalog/json/yaml aliases for CatalogSecrets.

    Inputs:
      - None.

    Outputs:
      - catalog, json, yaml (and *_files) aliases resolve to CatalogSecrets.
    """

    for alias in (
        "catalog",
        "catalog_files",
        "json",
        "json_files",
        "yaml",
        "yaml_files",
    ):
        assert get_secrets_backend_class(alias) is CatalogSecrets


def test_json_array_document_token_and_tls(tmp_path: Path) -> None:
    """Brief: User-example entries load from a JSON array document.

    Inputs:
      - secrets.json with a token entry and a tls entry using nested values.

    Outputs:
      - Token retrievable by id; TLS PEMs populated from values mapping.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps(
            [
                {"id": "admin-token", "type": "token", "value": "foo-bar-baz"},
                {
                    "id": "private-tls",
                    "type": "tls",
                    "values": {
                        "key": "KEY-PEM",
                        "cert": "CERT-PEM",
                        "ca": "CA-PEM",
                    },
                },
            ]
        ),
    )
    store = CatalogSecrets(files=[str(path)])

    tok = store.get("admin-token")
    assert tok is not None
    assert tok.type == "token"
    assert tok.token == "foo-bar-baz"

    tls = store.get("private-tls")
    assert tls is not None
    assert tls.type == "tls"
    assert tls.key_pem == b"KEY-PEM"
    assert tls.cert_pem == b"CERT-PEM"
    assert tls.ca_pem == b"CA-PEM"


def test_jsonl_document_with_blank_lines(tmp_path: Path) -> None:
    """Brief: JSON Lines documents load one entry per non-blank line.

    Inputs:
      - secrets.jsonl with two entries separated by a blank line.

    Outputs:
      - Both entries retrievable; blank lines ignored.
    """

    path = _write(
        tmp_path,
        "secrets.jsonl",
        '{"id": "one", "type": "token", "value": "1"}\n'
        "\n"
        '{"id": "two", "type": "token", "value": "2"}\n',
    )
    store = CatalogSecrets(files=[str(path)])
    assert store.get("one").token == "1"
    assert store.get("two").token == "2"
    assert [r.id for r in store.list()] == ["one", "two"]


def test_jsonl_ndjson_suffix(tmp_path: Path) -> None:
    """Brief: .ndjson files are detected as JSON Lines.

    Inputs:
      - keys.ndjson with one entry.

    Outputs:
      - Entry loads via suffix-based format detection.
    """

    path = _write(
        tmp_path,
        "keys.ndjson",
        '{"id": "nd", "type": "token", "value": "v"}\n',
    )
    store = CatalogSecrets(files=[str(path)])
    assert store.get("nd").token == "v"


def test_jsonc_comments_and_trailing_commas(tmp_path: Path) -> None:
    """Brief: JSONC comments and trailing commas are stripped before parsing.

    Inputs:
      - notes.jsonc with // and /* */ comments plus trailing commas.

    Outputs:
      - Both entries load; comments never leak into values.
    """

    path = _write(
        tmp_path,
        "notes.jsonc",
        """
        {
          // line comment
          "alpha": {
            "type": "token", /* inline comment */
            "value": "keep // not-a-comment",
          },
          "beta": {
            "type": "token",
            "value": "bee",
          },
        }
        """,
    )
    store = CatalogSecrets(files=[str(path)])
    assert store.get("alpha").token == "keep // not-a-comment"
    assert store.get("beta").token == "bee"


def test_yaml_entries_wrapper_and_yml_suffix(tmp_path: Path) -> None:
    """Brief: YAML catalogs load via .yaml/.yml suffix and format=yaml.

    Inputs:
      - tokens.yaml with an entries: list; alt.yml with a label->entry map.

    Outputs:
      - Both files load tokens; explicit format=yaml and yml alias work.
    """

    yaml_path = _write(
        tmp_path,
        "tokens.yaml",
        "entries:\n"
        "  - id: admin-api\n"
        "    type: token\n"
        "    value: from-yaml\n"
        "  - id: query-tsig\n"
        "    type: tsig\n"
        "    name: query.\n"
        "    algorithm: hmac-sha256\n"
        "    secret: dGVzdA==\n",
    )
    yml_path = _write(
        tmp_path,
        "alt.yml",
        "scoped-token:\n" "  type: token\n" "  value: yml-value\n",
    )
    store = CatalogSecrets(
        files=[
            {"path": str(yaml_path), "id": "tokens"},
            {"path": str(yml_path), "format": "yml"},
        ]
    )
    assert store.get("admin-api").token == "from-yaml"
    assert store.get("query-tsig").secret == "dGVzdA=="
    assert store.get("scoped-token").token == "yml-value"
    assert store.get("tokens:admin-api").token == "from-yaml"


def test_yaml_invalid_document_raises(tmp_path: Path) -> None:
    """Brief: Malformed YAML fails fast for explicit files.

    Inputs:
      - bad.yaml with invalid YAML content and format=yaml.

    Outputs:
      - CatalogSecrets raises ValueError mentioning YAML.
    """

    path = _write(tmp_path, "bad.yaml", "entries: [\n  - id: x\n    type: token\n")
    with pytest.raises(ValueError, match="[Yy][Aa][Mm][Ll]"):
        CatalogSecrets(files=[{"path": str(path), "format": "yaml"}])


def test_jsonc_stripper_string_safety() -> None:
    """Brief: The JSONC strippers preserve string contents verbatim.

    Inputs:
      - Text with comment-like sequences inside strings and escaped quotes.

    Outputs:
      - Only real comments/trailing commas are removed.
    """

    assert _strip_jsonc_comments('{"a": "http://x"}') == '{"a": "http://x"}'
    assert _strip_jsonc_comments('{"a": 1} // tail') == '{"a": 1} '
    assert (
        _strip_jsonc_comments(r'{"a": "he said \" // nope", "b": 2}')
        == r'{"a": "he said \" // nope", "b": 2}'
    )
    assert _strip_jsonc_trailing_commas('{"a": [1, 2,],}') == '{"a": [1, 2]}'
    assert _strip_jsonc_trailing_commas('{"a": "x,y,"}') == '{"a": "x,y,"}'
    assert json.loads(_strip_jsonc('{"a": 1, /* c */}')) == {"a": 1}


def test_auto_detect_unknown_suffix(tmp_path: Path) -> None:
    """Brief: Files with unknown extensions are content-sniffed.

    Inputs:
      - catalog.dat with JSON, catalog2.dat with JSONL, catalog3.dat with JSONC.

    Outputs:
      - All three load under format=auto.
    """

    p1 = _write(tmp_path, "catalog.dat", '[{"id": "j", "type": "token", "value": "1"}]')
    p2 = _write(tmp_path, "catalog2.dat", '{"id": "l", "type": "token", "value": "2"}\n')
    p3 = _write(
        tmp_path,
        "catalog3.dat",
        '// c\n[{"id": "c", "type": "token", "value": "3",},]\n',
    )
    store = CatalogSecrets(files=[str(p1), str(p2), str(p3)])
    assert store.get("j").token == "1"
    assert store.get("l").token == "2"
    assert store.get("c").token == "3"


def test_explicit_format_overrides_suffix(tmp_path: Path) -> None:
    """Brief: An explicit format wins over the file suffix.

    Inputs:
      - data.json containing JSON Lines, configured with format=jsonl.

    Outputs:
      - Both line entries load.
    """

    path = _write(
        tmp_path,
        "data.json",
        '{"id": "a", "type": "token", "value": "1"}\n'
        '{"id": "b", "type": "token", "value": "2"}\n',
    )
    store = CatalogSecrets(files=[{"path": str(path), "format": "jsonl"}])
    assert store.get("a").token == "1"
    assert store.get("b").token == "2"


def test_backend_wide_format_default(tmp_path: Path) -> None:
    """Brief: A backend-wide format applies to every file.

    Inputs:
      - Two .json files containing JSON Lines, config format=jsonl.

    Outputs:
      - Entries from both files load.
    """

    p1 = _write(tmp_path, "a.json", '{"id": "a", "type": "token", "value": "1"}\n')
    p2 = _write(tmp_path, "b.json", '{"id": "b", "type": "token", "value": "2"}\n')
    store = CatalogSecrets(files=[str(p1), str(p2)], format="jsonl")
    assert store.get("a").token == "1"
    assert store.get("b").token == "2"


def test_suffix_mismatch_warns(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """Brief: An explicit format contradicting the suffix warns but loads.

    Inputs:
      - catalog.json holding JSONC content, opened with format=jsonc.

    Outputs:
      - Warning naming both formats; entries still load.
    """

    path = _write(
        tmp_path,
        "catalog.json",
        '// comment\n[{"id": "x", "type": "token", "value": "v"}]\n',
    )
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.catalog_secrets"):
        store = CatalogSecrets(files=[{"path": str(path), "format": "jsonc"}])
    assert store.get("x").token == "v"
    assert any(
        "looks like json but was parsed as jsonc" in rec.getMessage() for rec in caplog.records
    )


def test_tls_pem_and_file_fields(tmp_path: Path) -> None:
    """Brief: TLS PEM fields and *_file path fields populate the record.

    Inputs:
      - tls entry with cert_pem/key_pem and cert_file/ca_file under root.

    Outputs:
      - PEM bytes and resolved cert_path/ca_path on the record.
    """

    (tmp_path / "keys").mkdir()
    (tmp_path / "keys" / "admin.crt").write_text("FILE-CERT", encoding="utf-8")
    (tmp_path / "keys" / "admin.ca").write_text("FILE-CA", encoding="utf-8")
    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps(
            [
                {
                    "id": "tls1",
                    "type": "tls",
                    "cert_pem": "PEM-CERT",
                    "key_pem": "PEM-KEY",
                    "cert_file": "keys/admin.crt",
                    "ca_file": "keys/admin.ca",
                }
            ]
        ),
    )
    store = CatalogSecrets(files=[str(path)], root=str(tmp_path))
    rec = store.get("tls1")
    assert rec.key_pem == b"PEM-KEY"
    # cert_file is applied last, so it wins over the inline cert_pem.
    assert rec.cert_pem == b"FILE-CERT"
    assert rec.ca_pem == b"FILE-CA"
    assert rec.cert_path is not None and rec.cert_path.endswith("admin.crt")
    assert rec.ca_path is not None and rec.ca_path.endswith("admin.ca")


def test_tls_top_level_pem_beats_nested_values(tmp_path: Path) -> None:
    """Brief: Top-level *_pem fields override the nested values mapping.

    Inputs:
      - tls entry with values.cert and cert_pem both set.

    Outputs:
      - cert_pem carries the top-level value.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps(
            [
                {
                    "id": "tls2",
                    "type": "tls",
                    "values": {"cert": "NESTED", "key": "NESTED-KEY"},
                    "cert_pem": "TOP",
                }
            ]
        ),
    )
    store = CatalogSecrets(files=[str(path)])
    rec = store.get("tls2")
    assert rec.cert_pem == b"TOP"
    assert rec.key_pem == b"NESTED-KEY"


def test_tls_missing_material_raises(tmp_path: Path) -> None:
    """Brief: A tls entry with no PEM material fails the load.

    Inputs:
      - tls entry with only an id/type.

    Outputs:
      - ValueError at backend init.
    """

    path = _write(tmp_path, "secrets.json", json.dumps([{"id": "tls3", "type": "tls"}]))
    with pytest.raises(ValueError, match="type=tls requires"):
        CatalogSecrets(files=[str(path)])


def test_tls_bare_cert_key_ca_rejected(tmp_path: Path) -> None:
    """Brief: Bare cert/key/ca fields are refused with guidance.

    Inputs:
      - tls entry with a bare "cert" string field.

    Outputs:
      - ValueError naming the bare fields.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps([{"id": "tls4", "type": "tls", "cert": "CERT"}]),
    )
    with pytest.raises(ValueError, match=r"bare \['cert'\] fields"):
        CatalogSecrets(files=[str(path)])


def test_tls_values_shape_errors(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """Brief: values must be an object of strings; unknown keys warn.

    Inputs:
      - Three files: non-object values, non-string member, unknown member.

    Outputs:
      - ValueError for the first two; warning plus load for the third.
    """

    bad1 = _write(
        tmp_path,
        "bad1.json",
        json.dumps([{"id": "t", "type": "tls", "values": "nope"}]),
    )
    with pytest.raises(ValueError, match="'values' must be a JSON object"):
        CatalogSecrets(files=[str(bad1)])

    bad2 = _write(
        tmp_path,
        "bad2.json",
        json.dumps([{"id": "t", "type": "tls", "values": {"cert": 5}}]),
    )
    with pytest.raises(ValueError, match="values.cert must be a string"):
        CatalogSecrets(files=[str(bad2)])

    odd = _write(
        tmp_path,
        "odd.json",
        json.dumps(
            [
                {
                    "id": "t",
                    "type": "tls",
                    "values": {"cert": "C", "extra": "ignored"},
                }
            ]
        ),
    )
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.catalog_secrets"):
        store = CatalogSecrets(files=[str(odd)])
    assert store.get("t").cert_pem == b"C"
    assert any("unknown values keys" in rec.getMessage() for rec in caplog.records)


def test_token_field_precedence(tmp_path: Path) -> None:
    """Brief: token beats value beats secret for token entries.

    Inputs:
      - Three entries exercising each precedence slot.

    Outputs:
      - Each record carries the highest-precedence field.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps(
            [
                {"id": "a", "type": "token", "token": "T", "value": "V", "secret": "S"},
                {"id": "b", "type": "token", "value": "V", "secret": "S"},
                {"id": "c", "type": "token", "secret": "S"},
            ]
        ),
    )
    store = CatalogSecrets(files=[str(path)])
    assert store.get("a").token == "T"
    assert store.get("b").token == "V"
    assert store.get("c").token == "S"


def test_token_value_file_relative_to_root(tmp_path: Path) -> None:
    """Brief: value_file paths resolve against the configured root.

    Inputs:
      - root dir with token.txt; entry referencing it relatively.

    Outputs:
      - Token content read and stripped.
    """

    (tmp_path / "token.txt").write_text("  file-token\n", encoding="utf-8")
    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps([{"id": "ft", "type": "token", "value_file": "token.txt"}]),
    )
    store = CatalogSecrets(files=[str(path)], root=str(tmp_path))
    assert store.get("ft").token == "file-token"


def test_token_missing_material_raises(tmp_path: Path) -> None:
    """Brief: A token entry without material fails the load.

    Inputs:
      - token entry with no token/value/secret/*_file fields.

    Outputs:
      - ValueError at init.
    """

    path = _write(tmp_path, "secrets.json", json.dumps([{"id": "t", "type": "token"}]))
    with pytest.raises(ValueError, match="type=token requires"):
        CatalogSecrets(files=[str(path)])


def test_token_unreadable_value_file_raises(tmp_path: Path) -> None:
    """Brief: A value_file pointing at a missing path fails the load.

    Inputs:
      - token entry with value_file=missing.txt.

    Outputs:
      - ValueError naming the field.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps([{"id": "t", "type": "token", "value_file": "missing.txt"}]),
    )
    with pytest.raises(ValueError, match="readable value_file"):
        CatalogSecrets(files=[str(path)])


def test_tsig_defaults_and_extras(tmp_path: Path) -> None:
    """Brief: TSIG entries get name/algorithm defaults and extra scopes.

    Inputs:
      - tsig entry with secret plus allow_names/block_update_ips extras.

    Outputs:
      - name defaults to the id, algorithm to hmac-sha256, extras preserved.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps(
            [
                {
                    "id": "zone-tsig",
                    "type": "tsig",
                    "secret": "c2VjcmV0LW1hdGVyaWFs",
                    "algorithm": "hmac-sha512",
                    "allow_names": ["example.com."],
                    "block_update_ips": ["10.0.0.1"],
                }
            ]
        ),
    )
    store = CatalogSecrets(files=[str(path)])
    rec = store.get("zone-tsig")
    assert rec.name == "zone-tsig"
    assert rec.algorithm == "hmac-sha512"
    assert rec.secret == "c2VjcmV0LW1hdGVyaWFs"
    assert rec.extra["allow_names"] == ["example.com."]
    assert rec.extra["block_update_ips"] == ["10.0.0.1"]


def test_tsig_name_and_secret_file(tmp_path: Path) -> None:
    """Brief: TSIG entries accept an explicit name and secret_file.

    Inputs:
      - tsig entry with name and secret_file under root.

    Outputs:
      - name preserved; secret read from the file.
    """

    (tmp_path / "k.secret").write_text("file-secret\n", encoding="utf-8")
    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps(
            [
                {
                    "id": "ts2",
                    "type": "tsig",
                    "name": "external-key",
                    "secret_file": "k.secret",
                }
            ]
        ),
    )
    store = CatalogSecrets(files=[str(path)], root=str(tmp_path))
    rec = store.get("ts2")
    assert rec.name == "external-key"
    assert rec.secret == "file-secret"
    assert rec.algorithm == "hmac-sha256"


def test_tsig_missing_secret_raises(tmp_path: Path) -> None:
    """Brief: A tsig entry without secret material fails the load.

    Inputs:
      - tsig entry with no secret/secret_file.

    Outputs:
      - ValueError at init.
    """

    path = _write(tmp_path, "secrets.json", json.dumps([{"id": "ts3", "type": "tsig"}]))
    with pytest.raises(ValueError, match="type=tsig requires secret"):
        CatalogSecrets(files=[str(path)])


def test_dnssec_zone_normalization_and_fields(tmp_path: Path) -> None:
    """Brief: DNSSEC zones normalize (lower-case, no trailing dot).

    Inputs:
      - dnssec entry with zone "EXAMPLE.COM." and KSK metadata.

    Outputs:
      - zone "example.com", key_type "ksk", default algorithm, PEM bytes.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps(
            [
                {
                    "id": "ksk",
                    "type": "dnssec",
                    "zone": "EXAMPLE.COM.",
                    "key_type": "KSK",
                    "private_key_pem": "PRIVATE-KEY",
                }
            ]
        ),
    )
    store = CatalogSecrets(files=[str(path)])
    rec = store.get("ksk")
    assert rec.zone == "example.com"
    assert rec.key_type == "ksk"
    assert rec.algorithm == "ECDSAP256SHA256"
    assert rec.private_key_pem == b"PRIVATE-KEY"


def test_dnssec_key_file_relative_to_base_dir(tmp_path: Path) -> None:
    """Brief: DNSSEC private keys load from key_file under base_dir.

    Inputs:
      - base_dir with k.pem; dnssec entry referencing key_file relatively.

    Outputs:
      - private_key_pem carries the file bytes.
    """

    (tmp_path / "keys").mkdir()
    (tmp_path / "keys" / "k.pem").write_bytes(b"KEY-BYTES")
    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps(
            [
                {
                    "id": "zsk",
                    "type": "dnssec",
                    "zone": "example.com",
                    "key_file": "keys/k.pem",
                }
            ]
        ),
    )
    store = CatalogSecrets(files=[str(path)], base_dir=str(tmp_path))
    assert store.get("zsk").private_key_pem == b"KEY-BYTES"


def test_dnssec_missing_key_raises(tmp_path: Path) -> None:
    """Brief: A dnssec entry without key material fails the load.

    Inputs:
      - dnssec entry with zone only.

    Outputs:
      - ValueError at init.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps([{"id": "d", "type": "dnssec", "zone": "example.com"}]),
    )
    with pytest.raises(ValueError, match="type=dnssec requires"):
        CatalogSecrets(files=[str(path)])


def test_gnupg_meta_only(tmp_path: Path) -> None:
    """Brief: gnupg entries store meta without secret blobs.

    Inputs:
      - gnupg entry with fingerprint and comment fields.

    Outputs:
      - Record has type gnupg; meta keeps fingerprint but drops identity
        fields (id/type/comment), matching the inline backend convention.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps(
            [
                {
                    "id": "gpg",
                    "type": "gnupg",
                    "fingerprint": "ABCD1234",
                    "comment": "ops key",
                }
            ]
        ),
    )
    store = CatalogSecrets(files=[str(path)])
    rec = store.get("gpg")
    assert rec.type == "gnupg"
    assert rec.meta["fingerprint"] == "ABCD1234"
    assert "id" not in rec.meta
    assert "type" not in rec.meta
    assert "comment" not in rec.meta


def test_unknown_type_meta_only_warns(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """Brief: Unknown secret types store meta and warn.

    Inputs:
      - Entry with type "https" (reserved).

    Outputs:
      - Record loads with meta; warning logged.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps([{"id": "u", "type": "https", "host": "x"}]),
    )
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.catalog_secrets"):
        store = CatalogSecrets(files=[str(path)])
    rec = store.get("u")
    assert rec.type == "https"
    assert rec.meta["host"] == "x"
    assert any("Unknown secrets type" in r.getMessage() for r in caplog.records)


def test_legacy_kind_entry_rejected(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """Brief: kind-only entries raise; type wins over a stale kind key.

    Inputs:
      - One file with a kind-only entry; one with kind+type conflicting.

    Outputs:
      - kind-only construction raises ValueError naming the legacy key;
        the kind+type entry loads as type with no rename warning.
    """

    kind_only = _write(
        tmp_path,
        "kind_only.json",
        json.dumps([{"id": "a", "kind": "token", "token": "A"}]),
    )
    with pytest.raises(ValueError, match="legacy 'kind'"):
        CatalogSecrets(files=[str(kind_only)])

    both = _write(
        tmp_path,
        "both.json",
        json.dumps([{"id": "b", "kind": "gnupg", "type": "token", "token": "B"}]),
    )
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.catalog_secrets"):
        store = CatalogSecrets(files=[str(both)])
    assert store.get("b").type == "token"
    assert not any("legacy 'kind'" in r.getMessage() for r in caplog.records)


def test_entry_missing_id_or_type_warns_and_skips(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Brief: Entries without id or type are skipped with a warning.

    Inputs:
      - Array with one well-formed entry, one missing id, one missing type.

    Outputs:
      - Only the well-formed entry loads; two warnings logged.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps(
            [
                {"id": "ok", "type": "token", "value": "v"},
                {"type": "token", "value": "no-id"},
                {"id": "no-type", "value": "x"},
            ]
        ),
    )
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.catalog_secrets"):
        store = CatalogSecrets(files=[str(path)])
    assert [r.id for r in store.list()] == ["ok"]
    assert sum("missing id/type" in r.getMessage() for r in caplog.records) == 2


def test_entry_name_fallback_id(tmp_path: Path) -> None:
    """Brief: Entries without id fall back to the name field.

    Inputs:
      - token entry keyed by name only.

    Outputs:
      - Record id equals the name.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps([{"name": "via-name", "type": "token", "value": "v"}]),
    )
    store = CatalogSecrets(files=[str(path)])
    assert store.get("via-name").token == "v"


def test_mapping_document_uses_labels_as_ids(tmp_path: Path) -> None:
    """Brief: Label->entry mapping documents take ids from the mapping keys.

    Inputs:
      - Mapping with two entries lacking ids.

    Outputs:
      - Labels become record ids.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps(
            {
                "alpha": {"type": "token", "value": "A"},
                "beta": {"type": "token", "value": "B"},
            }
        ),
    )
    store = CatalogSecrets(files=[str(path)])
    assert store.get("alpha").token == "A"
    assert store.get("beta").token == "B"


def test_mapping_key_beats_conflicting_entry_id(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Brief: A mapping key overrides a conflicting entry id, with warning.

    Inputs:
      - Mapping entry whose id differs from its label.

    Outputs:
      - Record uses the label; warning logged.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps({"label-a": {"id": "other", "type": "token", "value": "v"}}),
    )
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.catalog_secrets"):
        store = CatalogSecrets(files=[str(path)])
    assert store.get("label-a") is not None
    assert store.get("other") is None
    assert any("conflicts with mapping key" in r.getMessage() for r in caplog.records)


def test_wrapper_entries_and_secrets_keys(tmp_path: Path) -> None:
    """Brief: entries/secrets wrapper keys unwrap to catalog lists.

    Inputs:
      - Two documents: {"entries": [...]} and {"secrets": [...]}.

    Outputs:
      - Wrapped entries load in both.
    """

    p1 = _write(
        tmp_path,
        "a.json",
        json.dumps({"entries": [{"id": "e", "type": "token", "value": "1"}]}),
    )
    p2 = _write(
        tmp_path,
        "b.json",
        json.dumps({"secrets": [{"id": "s", "type": "token", "value": "2"}]}),
    )
    store = CatalogSecrets(files=[str(p1), str(p2)])
    assert store.get("e").token == "1"
    assert store.get("s").token == "2"


def test_single_entry_document(tmp_path: Path) -> None:
    """Brief: A top-level entry object loads as one record.

    Inputs:
      - secrets.json holding a bare entry mapping.

    Outputs:
      - Single record retrievable by id.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps({"id": "solo", "type": "token", "value": "v"}),
    )
    store = CatalogSecrets(files=[str(path)])
    assert store.get("solo").token == "v"


def test_documents_with_bad_shapes_raise(tmp_path: Path) -> None:
    """Brief: Scalars, non-object items, and non-object mapping values fail.

    Inputs:
      - Three malformed catalog documents.

    Outputs:
      - ValueError for each at init.
    """

    scalar = _write(tmp_path, "scalar.json", '"hello"')
    with pytest.raises(ValueError, match="must be a mapping/object or array"):
        CatalogSecrets(files=[str(scalar)])

    bad_item = _write(tmp_path, "bad_item.json", '["just-a-string"]')
    with pytest.raises(ValueError, match="entry #1 is not a mapping/object"):
        CatalogSecrets(files=[str(bad_item)])

    bad_map = _write(tmp_path, "bad_map.json", '{"alpha": "not-an-object"}')
    with pytest.raises(ValueError, match="mapping value for 'alpha'"):
        CatalogSecrets(files=[str(bad_map)])


def test_scoped_lookup_label_basename_stem(tmp_path: Path) -> None:
    """Scoped <file>:<id> keys resolve via label, basename, and stem.

    Inputs:
      - Labeled file secrets.json with entry admin-token.

    Outputs:
      - All three scoped variants return the record.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps([{"id": "admin-token", "type": "token", "value": "v"}]),
    )
    store = CatalogSecrets(files=[{"id": "primary", "path": str(path)}])
    assert store.get("primary:admin-token").token == "v"
    assert store.get("secrets.json:admin-token").token == "v"
    assert store.get("secrets:admin-token").token == "v"


def test_missing_and_ambiguous_lookups_return_none(tmp_path: Path) -> None:
    """Brief: Unknown ids, empty keys, and unknown scopes return None.

    Inputs:
      - One-entry store queried with several invalid keys.

    Outputs:
      - None for each; ids are case-sensitive.
    """

    path = _token_file(tmp_path)
    store = CatalogSecrets(files=[str(path)])
    assert store.get("nope") is None
    assert store.get("") is None
    assert store.get("ADMIN-TOKEN") is None
    assert store.get("unknown-file:admin-token") is None


def test_empty_file_warns_and_loads_nothing(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Brief: Whitespace-only catalog files warn and contribute nothing.

    Inputs:
      - secrets.json containing only whitespace.

    Outputs:
      - Warning logged; empty catalog; validate_connection still True.
    """

    path = _write(tmp_path, "secrets.json", "   \n\t\n")
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.catalog_secrets"):
        store = CatalogSecrets(files=[str(path)])
    assert store.list() == []
    assert any("is empty" in r.getMessage() for r in caplog.records)
    assert store.validate_connection() is True


def test_bom_prefixed_file_parses(tmp_path: Path) -> None:
    """Brief: A UTF-8 BOM before JSON content is tolerated.

    Inputs:
      - secrets.json written with a leading BOM.

    Outputs:
      - Entry loads normally.
    """

    path = tmp_path / "secrets.json"
    path.write_bytes(
        ("\ufeff" + json.dumps([{"id": "bom", "type": "token", "value": "v"}])).encode("utf-8")
    )
    store = CatalogSecrets(files=[str(path)])
    assert store.get("bom").token == "v"


def test_malformed_explicit_json_raises(tmp_path: Path) -> None:
    """Brief: Malformed content in an explicit file aborts init.

    Inputs:
      - secrets.json with truncated JSON.

    Outputs:
      - ValueError mentioning invalid JSON.
    """

    path = _write(tmp_path, "secrets.json", '{"id": "x", ')
    with pytest.raises(ValueError, match="invalid JSON"):
        CatalogSecrets(files=[str(path)])


def test_malformed_jsonl_line_reports_lineno(tmp_path: Path) -> None:
    """Brief: Bad JSONL lines error with their line number.

    Inputs:
      - secrets.jsonl whose second line is malformed.

    Outputs:
      - ValueError citing line 2.
    """

    path = _write(
        tmp_path,
        "secrets.jsonl",
        '{"id": "a", "type": "token", "value": "1"}\n{oops\n',
    )
    with pytest.raises(ValueError, match=r":2:"):
        CatalogSecrets(files=[str(path)])


def test_dir_discovered_bad_file_skipped(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """Brief: Broken files found via dir warn and skip; good files load.

    Inputs:
      - dir/ with good.json and broken.json (invalid content).

    Outputs:
      - Good entry loads; warning names the broken file.
    """

    _write(tmp_path, "good.json", '[{"id": "g", "type": "token", "value": "v"}]')
    _write(tmp_path, "broken.json", "{oops")
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.catalog_secrets"):
        store = CatalogSecrets(dir=str(tmp_path))
    assert [r.id for r in store.list()] == ["g"]
    assert any("broken.json" in r.getMessage() for r in caplog.records)


def test_dir_ignores_non_matching_files(tmp_path: Path) -> None:
    """Brief: dir scans skip other extensions, subdirectories, and dots.

    Inputs:
      - dir/ with a.yaml, notes.txt, and a subdir; only .json matches.

    Outputs:
      - Only the .json file's entry loads.
    """

    _write(tmp_path, "a.yaml", "id: nope\n")
    _write(tmp_path, "notes.txt", "hello")
    (tmp_path / "sub.json").mkdir()
    _write(tmp_path, "real.json", '[{"id": "r", "type": "token", "value": "v"}]')
    store = CatalogSecrets(dir=str(tmp_path))
    assert [r.id for r in store.list()] == ["r"]


def test_duplicate_ids_within_file_raise(tmp_path: Path) -> None:
    """Brief: Duplicate ids inside one catalog file fail fast.

    Inputs:
      - secrets.json defining id "x" twice.

    Outputs:
      - ValueError naming the duplicate id.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps(
            [
                {"id": "x", "type": "token", "value": "1"},
                {"id": "x", "type": "token", "value": "2"},
            ]
        ),
    )
    with pytest.raises(ValueError, match="duplicate secret id 'x'"):
        CatalogSecrets(files=[str(path)])


def test_duplicate_ids_across_files_last_wins(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Brief: Cross-file id collisions warn; the last file wins bare lookups.

    Inputs:
      - a.json and b.json both defining "shared" with different values.

    Outputs:
      - Bare lookup returns b.json's value; scoped keys keep both; warning.
    """

    _write(tmp_path, "a.json", '[{"id": "shared", "type": "token", "value": "from-a"}]')
    _write(tmp_path, "b.json", '[{"id": "shared", "type": "token", "value": "from-b"}]')
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.catalog_secrets"):
        store = CatalogSecrets(files=[str(tmp_path / "a.json"), str(tmp_path / "b.json")])
    assert store.get("shared").token == "from-b"
    assert store.get("a.json:shared").token == "from-a"
    assert store.get("b.json:shared").token == "from-b"
    assert any("more than one file" in r.getMessage() for r in caplog.records)


def test_files_mapping_shapes(tmp_path: Path) -> None:
    """Brief: files accepts {label: paths} and {path|file, id|name} dicts.

    Inputs:
      - Mapping form with a list value and dict form with file/name keys.

    Outputs:
      - Entries from all referenced files load under their labels.
    """

    p1 = _write(tmp_path, "one.json", '[{"id": "e1", "type": "token", "value": "1"}]')
    p2 = _write(tmp_path, "two.json", '[{"id": "e2", "type": "token", "value": "2"}]')
    p3 = _write(tmp_path, "three.json", '[{"id": "e3", "type": "token", "value": "3"}]')
    store = CatalogSecrets(
        files={
            "group": [str(p1), str(p2)],
            "single": str(p3),
        }
    )
    assert store.get("group:e1").token == "1"
    assert store.get("group:e2").token == "2"
    assert store.get("single:e3").token == "3"

    store2 = CatalogSecrets(
        files=[{"file": str(p1), "name": "lbl"}, {"path": str(p2), "id": "lbl2"}]
    )
    assert store2.get("lbl:e1").token == "1"
    assert store2.get("lbl2:e2").token == "2"


def test_root_and_base_dir_are_equivalent_aliases(tmp_path: Path) -> None:
    """Brief: root and base_dir both anchor relative file paths.

    Inputs:
      - Two stores over the same layout, one using root, one base_dir.

    Outputs:
      - Both resolve the relative catalog file identically.
    """

    sub = tmp_path / "cfg"
    sub.mkdir()
    cat = sub / "secrets.json"
    cat.write_text('[{"id": "r", "type": "token", "value": "v"}]', encoding="utf-8")
    s1 = CatalogSecrets(files=["secrets.json"], root=str(sub))
    s2 = CatalogSecrets(files=["secrets.json"], base_dir=str(sub))
    assert s1.get("r").token == "v"
    assert s2.get("r").token == "v"


def test_files_and_dir_dedup_stays_explicit(tmp_path: Path) -> None:
    """Brief: A file listed in files and found via dir loads once and stays
    explicit (fail-fast on errors).

    Inputs:
      - dir/ containing secrets.json; files lists the same path with a label.

    Outputs:
      - Single copy of entries; scoped label lookup works.
    """

    cat = _write(
        tmp_path,
        "secrets.json",
        '[{"id": "dedup", "type": "token", "value": "v"}]',
    )
    store = CatalogSecrets(files=[{"id": "L", "path": str(cat)}], dir=str(tmp_path))
    assert [r.id for r in store.list()] == ["dedup"]
    assert store.get("L:dedup").token == "v"


def test_invalid_config_requires_files_or_dir() -> None:
    """Brief: Empty config fails with a hint when entries were supplied.

    Inputs:
      - CatalogSecrets() and CatalogSecrets(entries=[...]).

    Outputs:
      - ValueError for both; the second mentions module file/inline.
    """

    with pytest.raises(ValueError, match="requires config.files or config.dir"):
        CatalogSecrets()
    with pytest.raises(ValueError, match="module 'file'/'inline'"):
        CatalogSecrets(entries=[{"id": "x"}])


def test_invalid_config_keys_dir_rejected(tmp_path: Path) -> None:
    """Brief: Non-empty keys_dir is refused for this backend.

    Inputs:
      - Valid files config plus keys_dir.

    Outputs:
      - ValueError; whitespace-only keys_dir is accepted.
    """

    path = _token_file(tmp_path)
    with pytest.raises(ValueError, match="does not support keys_dir"):
        CatalogSecrets(files=[str(path)], keys_dir="/tmp/keys")
    store = CatalogSecrets(files=[str(path)], keys_dir="   ")
    assert store.get("admin-token") is not None


def test_invalid_config_bad_format(tmp_path: Path) -> None:
    """Brief: Unsupported format values fail at backend and per-file level.

    Inputs:
      - format=xml backend-wide; a files entry with format=toml.

    Outputs:
      - ValueError for each.
    """

    path = _token_file(tmp_path)
    with pytest.raises(ValueError, match="unsupported format"):
        CatalogSecrets(files=[str(path)], format="xml")
    with pytest.raises(ValueError, match="unsupported format"):
        CatalogSecrets(files=[{"path": str(path), "format": "toml"}])


def test_credentials_inline_and_scoped(tmp_path: Path) -> None:
    """Brief: type=credentials loads username/password pairs.

    Inputs:
      - Catalog with a credentials entry (username + password).

    Outputs:
      - Record exposes username/password; aliases like userpass normalize.
    """

    path = _write(
        tmp_path,
        "db.json",
        json.dumps(
            [
                {
                    "id": "mysql-stats",
                    "type": "userpass",
                    "username": "foghorn",
                    "password": "s3cret",
                }
            ]
        ),
    )
    store = CatalogSecrets(files=[{"id": "db", "path": str(path)}])
    rec = store.get("mysql-stats")
    assert rec is not None
    assert rec.type == "credentials"
    assert rec.username == "foghorn"
    assert rec.password == "s3cret"
    assert store.get("db:mysql-stats").username == "foghorn"


def test_invalid_config_missing_dir(tmp_path: Path) -> None:
    """Brief: A configured dir that is not a directory fails init.

    Inputs:
      - dir pointing at a file, and at a missing path.

    Outputs:
      - ValueError for each.
    """

    with pytest.raises(ValueError, match="is not a directory"):
        CatalogSecrets(dir=str(_token_file(tmp_path)))
    with pytest.raises(ValueError, match="is not a directory"):
        CatalogSecrets(dir=str(tmp_path / "nope"))


def test_invalid_config_files_shapes(tmp_path: Path) -> None:
    """Brief: Malformed files config values fail with clear errors.

    Inputs:
      - files as a string, empty path, non-string mapping value, dict
        without path, and a non-str/list item.

    Outputs:
      - ValueError for each.
    """

    with pytest.raises(ValueError, match="must be a list or mapping"):
        CatalogSecrets(files="secrets.json")
    with pytest.raises(ValueError, match="non-empty string"):
        CatalogSecrets(files=["   "])
    with pytest.raises(ValueError, match="must map to path string"):
        CatalogSecrets(files={"lbl": 123})
    with pytest.raises(ValueError, match="requires path"):
        CatalogSecrets(files=[{"id": "lbl"}])
    with pytest.raises(ValueError, match="path string or a"):
        CatalogSecrets(files=[42])
    with pytest.raises(ValueError, match="empty label"):
        CatalogSecrets(files={"  ": "x.json"})


def test_put_is_in_memory_and_reload_drops_it(tmp_path: Path) -> None:
    """Brief: put() updates the in-memory catalog; reload() reverts to files.

    Inputs:
      - Store over secrets.json; a new record put; the file then edited.

    Outputs:
      - put visible via get; after editing the file and reload, the file's
        values win and the put record is gone.
    """

    path = _token_file(tmp_path)
    store = CatalogSecrets(files=[str(path)])
    store.put(SecretRecord(id="added", type="token", token="new"))
    assert store.get("added").token == "new"

    path.write_text(
        json.dumps([{"id": "admin-token", "type": "token", "value": "rotated"}]),
        encoding="utf-8",
    )
    store.reload()
    assert store.get("admin-token").token == "rotated"
    assert store.get("added") is None


def test_put_readonly_and_empty_id(tmp_path: Path) -> None:
    """Brief: Read-only stores refuse put(); empty ids are invalid.

    Inputs:
      - writable=False store; empty-id record.

    Outputs:
      - RuntimeError for put on read-only; ValueError for empty id.
    """

    path = _token_file(tmp_path)
    ro = CatalogSecrets(files=[str(path)], writable=False)
    with pytest.raises(RuntimeError, match="read-only"):
        ro.put(SecretRecord(id="x", type="token", token="v"))

    store = CatalogSecrets(files=[str(path)])
    with pytest.raises(ValueError, match="id is required"):
        store.put(SecretRecord(id="  ", type="token", token="v"))


def test_put_updates_scoped_copies(tmp_path: Path) -> None:
    """Brief: put() also refreshes scoped variants of the same id.

    Inputs:
      - Existing entry re-put with a new token.

    Outputs:
      - Bare and scoped lookups both return the new value.
    """

    path = _token_file(tmp_path)
    store = CatalogSecrets(files=[{"id": "L", "path": str(path)}])
    store.put(SecretRecord(id="admin-token", type="token", token="v2"))
    assert store.get("admin-token").token == "v2"
    assert store.get("L:admin-token").token == "v2"


def test_validate_connection_detects_removed_file(tmp_path: Path) -> None:
    """Brief: validate_connection fails when a catalog file disappears.

    Inputs:
      - Store over secrets.json; the file is then deleted.

    Outputs:
      - True before deletion, False after.
    """

    path = _token_file(tmp_path)
    store = CatalogSecrets(files=[str(path)])
    assert store.validate_connection() is True
    path.unlink()
    assert store.validate_connection() is False


def test_list_filter_sorted_and_copy_isolation(tmp_path: Path) -> None:
    """Brief: list() filters by type, sorts by id, and returns copies.

    Inputs:
      - Catalog with token and tls entries.

    Outputs:
      - Filtered/sorted results; mutating a copy does not affect the store.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps(
            [
                {"id": "t2", "type": "token", "value": "2"},
                {"id": "t1", "type": "token", "value": "1"},
                {"id": "z", "type": "tls", "values": {"cert": "C"}},
            ]
        ),
    )
    store = CatalogSecrets(files=[str(path)])
    assert [r.id for r in store.list()] == ["t1", "t2", "z"]
    assert [r.id for r in store.list(type="token")] == ["t1", "t2"]
    assert [r.id for r in store.list(type="TLS")] == ["z"]

    rec = store.get("t1")
    rec.token = "mutated"
    assert store.get("t1").token == "1"


def test_router_integration_module_json(tmp_path: Path) -> None:
    """Brief: The router loads module json backends and resolves refs.

    Inputs:
      - secrets.backends entry with module json; consumer ref {id, key}.

    Outputs:
      - resolve_ref returns the record with backend_id stamped; shorthand
        single-backend config also works.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps([{"id": "admin-token", "type": "token", "value": "foo"}]),
    )
    router = load_secrets_router(
        {"backends": [{"id": "jsonb", "module": "json", "config": {"files": [str(path)]}}]}
    )
    assert router is not None
    rec = router.resolve_ref({"id": "jsonb", "key": "admin-token"}, require=True)
    assert rec.token == "foo"
    assert rec.backend_id == "jsonb"

    shorthand = load_secrets_router({"module": "json_files", "config": {"files": [str(path)]}})
    assert shorthand is not None
    rec2 = shorthand.resolve_ref({"id": "json_files", "key": "admin-token"})
    assert rec2 is not None and rec2.token == "foo"


def test_catalog_connection_security_is_local():
    """Brief: The catalog backend classifies as local (no network transport).

    Inputs:
      - Empty config.

    Outputs:
      - None; asserts "local".
    """

    assert CatalogSecrets.connection_security({}) == "local"
