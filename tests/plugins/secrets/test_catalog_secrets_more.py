"""Supplementary edge-case tests for foghorn.plugins.secrets.catalog_secrets.

Covers error branches not exercised by test_catalog_secrets.py: unreadable
*_file material fields, non-object JSONL lines, wholly unparseable content,
explicit format parse failures, and directory-as-file configs.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from foghorn.plugins.secrets.base import SecretRecord
from foghorn.plugins.secrets.catalog_secrets import (
    CatalogSecrets,
    _strip_jsonc_trailing_commas,
)


def _write(tmp_path: Path, name: str, text: str) -> Path:
    """Brief: Write a catalog file under tmp_path and return its path.

    Inputs:
      - tmp_path: pytest temporary directory.
      - name: File name.
      - text: File content.

    Outputs:
      - Path to the written file.
    """

    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_jsonl_line_must_be_object(tmp_path: Path) -> None:
    """Brief: A JSONL line holding a non-object fails with its line number.

    Inputs:
      - secrets.jsonl whose first line is a JSON array.

    Outputs:
      - ValueError citing line 1 and the object requirement.
    """

    path = _write(tmp_path, "secrets.jsonl", "[1, 2]\n")
    with pytest.raises(ValueError, match=r":1: JSONL line must be a JSON object"):
        CatalogSecrets(files=[str(path)])


def test_unparseable_content_reports_all_attempts(tmp_path: Path) -> None:
    """Brief: Content that is neither JSON, JSONC, nor JSONL fails loudly.

    Inputs:
      - catalog.txt with garbage text (auto format, unknown suffix).

    Outputs:
      - ValueError mentioning all three candidate formats.
    """

    path = _write(tmp_path, "catalog.txt", "this is not any kind of catalog\n")
    with pytest.raises(
        ValueError, match="unable to parse as JSON, JSONL, JSONC, or YAML"
    ):
        CatalogSecrets(files=[str(path)])


def test_explicit_jsonc_format_parse_failure(tmp_path: Path) -> None:
    """Brief: format=jsonc on broken content reports the JSONC error.

    Inputs:
      - data.json with an unterminated comment structure, format=jsonc.

    Outputs:
      - ValueError mentioning invalid JSONC.
    """

    path = _write(tmp_path, "data.json", '{"a": /* broken')
    with pytest.raises(ValueError, match="invalid JSONC"):
        CatalogSecrets(files=[{"path": str(path), "format": "jsonc"}])


def test_directory_passed_as_explicit_file_raises(tmp_path: Path) -> None:
    """Brief: A directory listed in files fails as not-a-regular-file.

    Inputs:
      - files=[<tmp_path>] (the directory itself).

    Outputs:
      - ValueError naming the path as not a regular file.
    """

    with pytest.raises(ValueError, match="is not a regular file"):
        CatalogSecrets(files=[str(tmp_path)])


def test_tsig_unreadable_secret_file_raises(tmp_path: Path) -> None:
    """Brief: A tsig secret_file pointing at a missing path fails.

    Inputs:
      - tsig entry with secret_file=missing.secret.

    Outputs:
      - ValueError naming the unreadable secret_file.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps([{"id": "t", "type": "tsig", "secret_file": "missing.secret"}]),
    )
    with pytest.raises(ValueError, match="readable secret_file"):
        CatalogSecrets(files=[str(path)])


def test_tls_unreadable_cert_file_raises(tmp_path: Path) -> None:
    """Brief: A tls cert_file pointing at a missing path fails.

    Inputs:
      - tls entry with cert_file=missing.crt.

    Outputs:
      - ValueError naming the unreadable cert_file.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps([{"id": "t", "type": "tls", "cert_file": "missing.crt"}]),
    )
    with pytest.raises(ValueError, match=r"readable cert_file"):
        CatalogSecrets(files=[str(path)])


def test_tls_non_string_pem_field_raises(tmp_path: Path) -> None:
    """Brief: A numeric cert_pem field is refused with a clear error.

    Inputs:
      - tls entry with cert_pem set to a number.

    Outputs:
      - ValueError requiring a string.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps([{"id": "t", "type": "tls", "cert_pem": 42}]),
    )
    with pytest.raises(ValueError, match="cert_pem must be a string"):
        CatalogSecrets(files=[str(path)])


def test_dnssec_unreadable_key_file_raises(tmp_path: Path) -> None:
    """Brief: A dnssec key_file pointing at a missing path fails.

    Inputs:
      - dnssec entry with key_file=missing.pem.

    Outputs:
      - ValueError naming the unreadable key_file.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps(
            [
                {
                    "id": "d",
                    "type": "dnssec",
                    "zone": "example.com",
                    "key_file": "missing.pem",
                }
            ]
        ),
    )
    with pytest.raises(ValueError, match="readable key_file"):
        CatalogSecrets(files=[str(path)])


def test_empty_mapping_key_falls_back_to_name(tmp_path: Path) -> None:
    """Brief: A mapping document with an empty label uses the entry name.

    Inputs:
      - {"": {"name": "fallback", "type": "token", "value": "v"}}.

    Outputs:
      - Record id is "fallback".
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps({"": {"name": "fallback", "type": "token", "value": "v"}}),
    )
    store = CatalogSecrets(files=[str(path)])
    assert store.get("fallback").token == "v"


def test_gnupg_without_extras_has_empty_meta(tmp_path: Path) -> None:
    """Brief: A bare gnupg entry loads with empty meta.

    Inputs:
      - gnupg entry with only id/type.

    Outputs:
      - Record loads; meta is empty.
    """

    path = _write(
        tmp_path,
        "secrets.json",
        json.dumps([{"id": "g", "type": "gnupg"}]),
    )
    store = CatalogSecrets(files=[str(path)])
    rec = store.get("g")
    assert rec.type == "gnupg"
    assert rec.meta == {}


def test_missing_explicit_file_raises(tmp_path: Path) -> None:
    """Brief: An explicit files entry pointing at a missing path fails.

    Inputs:
      - files=[<tmp>/nope.json] (never created).

    Outputs:
      - ValueError naming the missing file.
    """

    with pytest.raises(ValueError, match="does not exist"):
        CatalogSecrets(files=[str(tmp_path / "nope.json")])


def test_comma_stripper_escape_safety() -> None:
    """Brief: The trailing-comma stripper honors backslash escapes in strings.

    Inputs:
      - Text with an escaped quote followed by a real trailing comma.

    Outputs:
      - Only the trailing comma after the closing quote is removed.
    """

    assert _strip_jsonc_trailing_commas(r'{"a": "x\", y",}') == r'{"a": "x\", y"}'


def test_data_root_blocks_path_escape(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Brief: value_file paths must stay under server.data_root when set.

    Inputs:
      - tmp_path with contained root and an outside secret file.
      - monkeypatch sets process data_root to the contained root.

    Outputs:
      - ValueError when the catalog points outside data_root.
    """

    from foghorn.utils.safe_paths import set_data_root

    root = tmp_path / "contained"
    root.mkdir()
    outside = tmp_path / "outside.token"
    outside.write_text("LEAK", encoding="utf-8")
    catalog = root / "c.json"
    catalog.write_text(
        json.dumps([{"id": "t", "type": "token", "value_file": "../outside.token"}]),
        encoding="utf-8",
    )
    set_data_root(str(root))
    try:
        with pytest.raises(ValueError, match="data_root"):
            CatalogSecrets(files=[str(catalog)], root=str(root))
    finally:
        set_data_root(None)


def test_data_root_blocks_catalog_root_escape(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Brief: backend root/base_dir must stay under server.data_root when set.

    Inputs:
      - tmp_path with a contained root and a catalog file inside it; the
        backend root points outside the contained root.

    Outputs:
      - ValueError when the catalog backend root escapes data_root.
    """

    from foghorn.utils.safe_paths import set_data_root

    root = tmp_path / "contained"
    root.mkdir()
    catalog = root / "c.json"
    catalog.write_text(
        json.dumps([{"id": "t", "type": "token", "token": "x"}]),
        encoding="utf-8",
    )
    set_data_root(str(root))
    try:
        with pytest.raises(ValueError, match="data_root"):
            CatalogSecrets(files=[str(catalog)], root=str(tmp_path))
    finally:
        set_data_root(None)


def test_missing_id_type_log_omits_secret_values(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Brief: Bad entries log key names only, not secret values.

    Inputs:
      - Catalog entry missing type but carrying a token value.
      - caplog at WARNING.

    Outputs:
      - Warning mentions keys= but not the token value itself.
    """

    path = tmp_path / "bad.json"
    path.write_text(
        json.dumps([{"id": "x", "token": "super-secret-token-value"}]),
        encoding="utf-8",
    )
    with caplog.at_level(logging.WARNING):
        store = CatalogSecrets(files=[str(path)])
    assert store.list() == []
    assert "super-secret-token-value" not in caplog.text
    assert "keys=" in caplog.text


def test_put_registers_scoped_keys_for_new_ids(tmp_path: Path) -> None:
    """Brief: put() of a new id is reachable via label-scoped keys.

    Inputs:
      - Labeled catalog file plus a put() of a brand-new id.

    Outputs:
      - Both bare and label-scoped lookups return the put record.
    """

    path = tmp_path / "a.json"
    path.write_text(
        json.dumps([{"id": "a", "type": "token", "value": "1"}]),
        encoding="utf-8",
    )
    store = CatalogSecrets(files=[{"path": str(path), "id": "lab"}])
    store.put(SecretRecord(id="new", type="token", token="fresh"))
    bare = store.get("new")
    scoped = store.get("lab:new")
    assert bare is not None and bare.token == "fresh"
    assert scoped is not None and scoped.token == "fresh"


def test_duplicate_label_warns(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Brief: Shared labels across files log a scoped-prefix warning.

    Inputs:
      - Two catalogs both labeled 'same'.
      - caplog at WARNING.

    Outputs:
      - Warning about shared lookup prefix; scoped key uses last file.
    """

    a = tmp_path / "a.json"
    b = tmp_path / "b.json"
    a.write_text(
        json.dumps([{"id": "x", "type": "token", "value": "1"}]), encoding="utf-8"
    )
    b.write_text(
        json.dumps([{"id": "x", "type": "token", "value": "2"}]), encoding="utf-8"
    )
    with caplog.at_level(logging.WARNING):
        store = CatalogSecrets(
            files=[
                {"path": str(a), "id": "same"},
                {"path": str(b), "id": "same"},
            ]
        )
    assert "lookup prefix" in caplog.text or "scoped key" in caplog.text
    assert store.get("same:x").token == "2"


def test_get_stamps_backend_id(tmp_path: Path) -> None:
    """Brief: get() stamps the live store backend_id onto copies.

    Inputs:
      - Store with backend_id set after construction.

    Outputs:
      - Returned record.backend_id matches the store.
    """

    path = tmp_path / "a.json"
    path.write_text(
        json.dumps([{"id": "a", "type": "token", "value": "1"}]),
        encoding="utf-8",
    )
    store = CatalogSecrets(files=[str(path)])
    store.backend_id = "json-backend-1"
    rec = store.get("a")
    assert rec is not None
    assert rec.backend_id == "json-backend-1"


def test_empty_token_rejected(tmp_path: Path) -> None:
    """Brief: Empty/whitespace token values fail closed.

    Inputs:
      - Catalog token entry with blank value.

    Outputs:
      - ValueError naming non-empty string requirement.
    """

    path = tmp_path / "a.json"
    path.write_text(
        json.dumps([{"id": "a", "type": "token", "value": "   "}]),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="non-empty"):
        CatalogSecrets(files=[str(path)])


def test_unknown_type_meta_strips_secrets(tmp_path: Path) -> None:
    """Brief: Unknown types keep only non-secret meta fields.

    Inputs:
      - Entry with type=mystery and a token field.

    Outputs:
      - meta has no token; type is mystery.
    """

    path = tmp_path / "a.json"
    path.write_text(
        json.dumps([{"id": "m", "type": "mystery", "token": "nope", "note": "keep"}]),
        encoding="utf-8",
    )
    store = CatalogSecrets(files=[str(path)])
    rec = store.get("m")
    assert rec is not None
    assert rec.type == "mystery"
    assert rec.meta.get("note") == "keep"
    assert "token" not in rec.meta
    assert rec.token is None


def test_dir_discovered_undecodable_file_warns_and_skips(
    tmp_path: Path, caplog
) -> None:
    """Brief: A dir-discovered file with invalid UTF-8 is skipped (#50).

    Inputs:
      - good.json with a valid entry, bad.json with invalid UTF-8 bytes.

    Outputs:
      - None; asserts the good file loads, the bad one is skipped with a
        warning naming its path (no decode error escapes).
    """

    (tmp_path / "good.json").write_text(
        json.dumps([{"id": "ok", "type": "token", "token": "v"}]),
        encoding="utf-8",
    )
    (tmp_path / "bad.json").write_bytes(b'{"id": "bad", "token": "\xff\xfe"}')

    with caplog.at_level("WARNING", logger="foghorn.plugins.secrets.catalog_secrets"):
        store = CatalogSecrets(dir=str(tmp_path))

    assert store.get("ok") is not None
    assert store.get("bad") is None
    assert any(
        "bad.json" in r.message and "skipping" in r.message for r in caplog.records
    )


def test_dir_discovered_unreadable_file_warns_and_skips(
    tmp_path: Path, monkeypatch, caplog
) -> None:
    """Brief: A dir-discovered file whose read fails with OSError is skipped.

    Inputs:
      - good.json (valid) and locked.json (content fine, read simulated to
        fail with PermissionError via monkeypatch).

    Outputs:
      - None; asserts the good file loads and the unreadable one is skipped
        with a warning, rather than aborting startup.
    """

    (tmp_path / "good.json").write_text(
        json.dumps([{"id": "ok", "type": "token", "token": "v"}]),
        encoding="utf-8",
    )
    locked = tmp_path / "locked.json"
    locked.write_text(
        json.dumps([{"id": "locked", "type": "token", "token": "v"}]),
        encoding="utf-8",
    )

    real_read_text = Path.read_text

    def _fake_read_text(self, *args, **kwargs):
        if self == locked:
            raise PermissionError(13, "Permission denied")
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", _fake_read_text)

    with caplog.at_level("WARNING", logger="foghorn.plugins.secrets.catalog_secrets"):
        store = CatalogSecrets(dir=str(tmp_path))

    assert store.get("ok") is not None
    assert store.get("locked") is None
    assert any(
        "locked.json" in r.message and "skipping" in r.message for r in caplog.records
    )


def test_explicit_undecodable_file_raises(tmp_path: Path) -> None:
    """Brief: An explicitly listed file with invalid UTF-8 fails closed (#50).

    Inputs:
      - secrets.json containing invalid UTF-8 bytes, listed in files.

    Outputs:
      - None; asserts UnicodeDecodeError propagates (explicit secrets paths
        are never silently skipped).
    """

    path = tmp_path / "secrets.json"
    path.write_bytes(b'{"id": "x", "token": "\xff\xfe"}')

    with pytest.raises(UnicodeDecodeError):
        CatalogSecrets(files=[str(path)])


def test_explicit_unreadable_file_raises(tmp_path: Path, monkeypatch) -> None:
    """Brief: An explicitly listed file whose read fails raises (#50).

    Inputs:
      - secrets.json with valid content, read simulated to fail with
        PermissionError via monkeypatch.

    Outputs:
      - None; asserts PermissionError propagates instead of being skipped.
    """

    path = _write(tmp_path, "secrets.json", "[]")

    real_read_text = Path.read_text

    def _fake_read_text(self, *args, **kwargs):
        if self == path:
            raise PermissionError(13, "Permission denied")
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", _fake_read_text)

    with pytest.raises(PermissionError):
        CatalogSecrets(files=[str(path)])
