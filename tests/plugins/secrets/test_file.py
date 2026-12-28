"""Tests for foghorn.plugins.secrets.file (FileSecrets backend)."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from foghorn.plugins.secrets.base import SecretRecord
from foghorn.plugins.secrets.file import (
    FileSecrets,
    _reject_inline_fields,
    _resolve_path,
    _sanitize_zone_name,
)


def _write(path: Path, content: str | bytes) -> Path:
    """Brief: Write text or bytes to a file, creating parents.

    Inputs:
      - path: Destination file path.
      - content: str or bytes payload.
    Outputs:
      - The same path for chaining.
    """

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content if isinstance(content, bytes) else content.encode())
    return path


def test_resolve_path_none_blank_and_absolute():
    """Brief: _resolve_path maps None/blank to None and keeps absolutes.

    Inputs:
      - None, empty and whitespace strings, and an absolute path.
    Outputs:
      - None for blank inputs; resolved absolute Path otherwise.
    """

    assert _resolve_path(None, base=None) is None
    assert _resolve_path("", base=None) is None
    assert _resolve_path("   ", base=Path("/tmp")) is None

    abs_path = Path("/etc/foghorn/cert.pem")
    assert _resolve_path(str(abs_path), base=Path("/tmp")) == abs_path.resolve()


def test_resolve_path_relative_to_base_and_expanduser(tmp_path, monkeypatch):
    """Brief: Relative paths join the base; ~ expands to HOME.

    Inputs:
      - Relative candidate with a base dir, and a ~ path with patched HOME.
    Outputs:
      - Resolved paths under base and under HOME respectively.
    """

    base = tmp_path / "root"
    assert _resolve_path("rel/cert.pem", base=base) == (base / "rel/cert.pem").resolve()

    monkeypatch.setenv("HOME", str(tmp_path))
    assert _resolve_path("~/sec/cert.pem", base=None) == (tmp_path / "sec" / "cert.pem").resolve()


def test_sanitize_zone_name_strips_and_replaces():
    """Brief: _sanitize_zone_name drops trailing dots and maps dots to underscores.

    Inputs:
      - Mixed-case zone, double trailing dot, empty and None inputs.
    Outputs:
      - Filename-safe fragments with original case preserved.
    """

    assert _sanitize_zone_name("Example.COM.") == "Example_COM"
    assert _sanitize_zone_name("example.com..") == "example_com"
    assert _sanitize_zone_name("") == ""
    assert _sanitize_zone_name(None) == ""


def test_reject_inline_fields_helper_and_entry():
    """Brief: Inline value fields are rejected on file entries.

    Inputs:
      - Helper call with one set and one None field; entry with 'token' field.
    Outputs:
      - ValueError listing bad fields for set values; silent for None.
    """

    with pytest.raises(ValueError, match=r"has inline fields \['secret'\]"):
        _reject_inline_fields({"secret": "x", "value": None}, sid="s")
    _reject_inline_fields({"secret": None}, sid="s")

    with pytest.raises(ValueError, match="has inline fields"):
        FileSecrets(entries=[{"id": "s", "type": "token", "token": "inline"}])


def test_file_ignores_non_list_entries_and_non_dicts():
    """Brief: Non-list entries values are ignored; non-dict items skipped.

    Inputs:
      - entries=None/dict/string, and a list mixing junk with one dict.
    Outputs:
      - Empty catalog for bad values; only the dict entry stored.
    """

    for entries in (None, {"id": "s"}, "cert.pem"):
        assert FileSecrets(entries=entries).list() == []

    store = FileSecrets(entries=[None, 42, {"id": "s1", "type": "gnupg"}])
    assert [rec.id for rec in store.list()] == ["s1"]


def test_file_entry_missing_id_or_type_ignored(caplog):
    """Brief: Entries without id or type are warned and ignored.

    Inputs:
      - Entries lacking id/name, lacking type, and with a blank id, plus one
        name-fallback gnupg entry.
    Outputs:
      - Warning log; only the name-fallback entry is stored.
    """

    entries = [
        {"type": "token", "path": "/nonexistent"},
        {"id": "s2", "path": "/nonexistent"},
        {"id": "  ", "type": "token", "path": "/nonexistent"},
        {"name": "from-name", "type": "gnupg"},
    ]
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.file"):
        store = FileSecrets(entries=entries)
    assert "missing id/type" in caplog.text
    assert [rec.id for rec in store.list()] == ["from-name"]


def test_file_entry_type_normalized():
    """Brief: type is trimmed/lowercased; identity fields stripped from gnupg meta.

    Inputs:
      - Padded mixed-case type entry and a gnupg entry with extra meta.
    Outputs:
      - Normalized type; gnupg meta excludes id/type/comment.
    """

    store = FileSecrets(
        entries=[
            {"id": "old", "type": " GNUPG "},
            {"id": "g", "type": "gnupg", "comment": "c", "keyserver": "ks"},
        ]
    )
    assert store.get("old").type == "gnupg"
    g = store.get("g")
    assert g.type == "gnupg"
    assert g.meta == {"keyserver": "ks"}


def test_file_legacy_path_fields_rejected():
    """Brief: Removed per-entry path field names raise, naming 'path'.

    Inputs:
      - Entries using each removed field name (value_file/cert_file/...).
    Outputs:
      - ValueError naming the removed fields and the single 'path' field.
    """

    for field in (
        "value_file",
        "token_file",
        "secret_file",
        "cert_file",
        "cert",
        "key_file",
        "key",
        "ca_file",
        "ca",
        "private_key_file",
    ):
        with pytest.raises(ValueError, match=r"uses removed path fields") as excinfo:
            FileSecrets(entries=[{"id": "t", "type": "tls", field: "/tmp/x.pem"}])
        assert field in str(excinfo.value)
        assert "'path'" in str(excinfo.value)


def test_file_backend_keys_dir_rejected():
    """Brief: Backend-level keys_dir raises, pointing at entry 'path'.

    Inputs:
      - Config with keys_dir set.
    Outputs:
      - ValueError naming the entry path replacement.
    """

    with pytest.raises(ValueError, match="no longer supports config 'keys_dir'") as excinfo:
        FileSecrets(keys_dir="/tmp/keys")
    assert "'path'" in str(excinfo.value)


def test_file_root_base_dir_resolution(tmp_path):
    """Brief: root wins over base_dir; empty root disables the base.

    Inputs:
      - Stores configured with root+base_dir, base_dir only, and root=''.
    Outputs:
      - Relative entry path resolves under root, then base_dir, then nowhere.
    """

    root = tmp_path / "root"
    _write(root / "cert.pem", b"CERT")
    _write(tmp_path / "other.pem", b"OTHER")

    store = FileSecrets(
        root=str(root),
        base_dir=str(tmp_path),
        entries=[{"id": "t", "type": "tls", "path": "cert.pem"}],
    )
    assert store.get("t").cert_pem == b"CERT"

    store = FileSecrets(
        base_dir=str(tmp_path),
        entries=[{"id": "t", "type": "tls", "path": "other.pem"}],
    )
    assert store.get("t").cert_pem == b"OTHER"

    store = FileSecrets(
        root="",
        entries=[{"id": "t", "type": "tls", "path": str(root / "cert.pem")}],
    )
    assert store.get("t").cert_pem == b"CERT"


def test_file_dnssec_dir_relative_to_root(tmp_path):
    """Brief: A directory entry path resolves against root/base_dir.

    Inputs:
      - root set; entry path 'keys' (relative) containing one domainkey_ file.
    Outputs:
      - The keys directory record is indexed under its normalized zone id.
    """

    root = tmp_path / "root"
    _write(root / "keys" / "domainkey_rel_org.ksk.key", b"K1")
    store = FileSecrets(root=str(root), entries=[{"id": "keys", "path": "keys"}])
    rec = store.get("rel.org-ksk")
    assert rec is not None
    assert rec.private_key_pem == b"K1"
    assert rec.zone == "rel.org"
    assert rec.key_type == "ksk"


def test_file_tls_single_path_entries_store_cert_slot(tmp_path):
    """Brief: Single-path TLS entries store the PEM in the cert slot.

    Inputs:
      - Three tls entries, one path each (cert/key/ca material).
    Outputs:
      - Bytes PEMs in cert_pem and resolved cert_path on each record.
    """

    cert = _write(tmp_path / "c.pem", b"\x00\x01bin")
    key = _write(tmp_path / "k.pem", b"KEY")
    ca = _write(tmp_path / "ca.pem", b"CA")
    store = FileSecrets(
        entries=[
            {"id": "t-cert", "type": "tls", "path": str(cert)},
            {"id": "t-key", "type": "tls", "path": str(key)},
            {"id": "t-ca", "type": "tls", "path": str(ca)},
        ]
    )
    assert store.get("t-cert").cert_pem == b"\x00\x01bin"
    assert Path(store.get("t-cert").cert_path) == cert.resolve()
    assert store.get("t-key").cert_pem == b"KEY"
    assert Path(store.get("t-key").cert_path) == key.resolve()
    assert store.get("t-ca").cert_pem == b"CA"
    assert Path(store.get("t-ca").cert_path) == ca.resolve()


def test_file_tls_missing_material_raises(tmp_path):
    """Brief: TLS entries fail closed on absent or unreadable paths.

    Inputs:
      - Entry with no path; entry with a missing path file; entry whose path
        is a directory with an explicit tls type.
    Outputs:
      - ValueError 'type=tls requires readable path' for the first two;
        ValueError naming the directory conflict for the third.
    """

    with pytest.raises(ValueError, match=r"type=tls requires readable path"):
        FileSecrets(entries=[{"id": "t", "type": "tls"}])

    with pytest.raises(ValueError, match=r"type=tls requires readable path"):
        FileSecrets(
            entries=[
                {
                    "id": "t",
                    "type": "tls",
                    "path": str(tmp_path / "nope.pem"),
                }
            ]
        )

    with pytest.raises(ValueError, match="is a directory"):
        FileSecrets(entries=[{"id": "t", "type": "tls", "path": str(tmp_path)}])


def test_file_tls_unreadable_file_raises_value_error(tmp_path, monkeypatch):
    """Brief: An existing but unreadable path raises ValueError, not OSError.

    Inputs:
      - TLS entry path exists; module _read_bytes patched to raise
        PermissionError.
    Outputs:
      - ValueError naming the entry id and the path.
    """

    cert = _write(tmp_path / "c.pem", b"CERT")

    def _boom(path: Path) -> bytes:
        raise PermissionError("denied")

    monkeypatch.setattr("foghorn.plugins.secrets.file._read_bytes", _boom)
    with pytest.raises(ValueError, match=r"type=tls path .* is not readable"):
        FileSecrets(entries=[{"id": "t", "type": "tls", "path": str(cert)}])


def test_file_tls_raise_names_entry_id_and_path(tmp_path):
    """Brief: TLS failures name the entry id and the path field.

    Inputs:
      - Entry with a distinct id whose explicit path is missing.

    Outputs:
      - None; asserts the ValueError message contains both the entry id
        and the path field (never other entries' material).
    """

    with pytest.raises(ValueError) as excinfo:
        FileSecrets(
            entries=[
                {
                    "id": "web-tls",
                    "type": "tls",
                    "path": str(tmp_path / "nope.pem"),
                }
            ]
        )
    message = str(excinfo.value)
    assert "web-tls" in message
    assert "path" in message


def test_file_tls_empty_file_accepted(tmp_path):
    """Brief: An existing but empty cert file yields b'' without raising.

    Inputs:
      - TLS entry whose path exists but has zero bytes.
    Outputs:
      - Record with cert_pem == b'' and no ValueError.
    """

    cert = _write(tmp_path / "empty.pem", b"")
    store = FileSecrets(entries=[{"id": "t", "type": "tls", "path": str(cert)}])
    assert store.get("t").cert_pem == b""


def test_file_tsig_reads_stripped_secret_and_extras(tmp_path):
    """Brief: TSIG reads stripped secret text and collects extra fields.

    Inputs:
      - path with surrounding whitespace; algorithm/allow_names set.
    Outputs:
      - Stripped secret, defaults applied, extra dict populated.
    """

    sec = _write(tmp_path / "tsig.secret", "  mysecret\n")
    store = FileSecrets(
        entries=[
            {
                "id": "k",
                "type": "tsig",
                "path": str(sec),
                "algorithm": "hmac-md5",
                "allow_names": ["a.example"],
            }
        ]
    )
    rec = store.get("k")
    assert rec.secret == "mysecret"
    assert rec.algorithm == "hmac-md5"
    assert rec.name == "k"
    assert rec.extra == {"allow_names": ["a.example"]}


def test_file_tsig_missing_path_raises(tmp_path):
    """Brief: TSIG without a readable path raises ValueError.

    Inputs:
      - Entry with no path and one with a missing path.
    Outputs:
      - ValueError 'type=tsig requires readable path' in both cases.
    """

    for entry in (
        {"id": "k", "type": "tsig"},
        {"id": "k", "type": "tsig", "path": str(tmp_path / "gone")},
    ):
        with pytest.raises(ValueError, match="type=tsig requires readable path"):
            FileSecrets(entries=[entry])


def test_file_token_reads_path(tmp_path):
    """Brief: Token entries read their secret from the single path field.

    Inputs:
      - Token entry with a path to a real file.
    Outputs:
      - Token value read from the file.
    """

    v = _write(tmp_path / "v", "V")
    store = FileSecrets(entries=[{"id": "a", "type": "token", "path": str(v)}])
    assert store.get("a").token == "V"


def test_file_token_missing_and_empty(tmp_path):
    """Brief: Token without readable file raises; empty file contents raise.

    Inputs:
      - Entry with no path, and one whose path file is empty.
    Outputs:
      - ValueError for the missing file; ValueError naming the entry id and
        path for empty file contents (fail closed, audit #48).
    """

    with pytest.raises(ValueError, match="type=token requires readable"):
        FileSecrets(entries=[{"id": "a", "type": "token"}])

    v = _write(tmp_path / "v", b"")
    with pytest.raises(ValueError, match=r"entry 'b' type=token path"):
        FileSecrets(entries=[{"id": "b", "type": "token", "path": str(v)}])


def test_file_dnssec_reads_key_and_normalizes(tmp_path):
    """Brief: DNSSEC normalizes zone/key_type and reads the key file bytes.

    Inputs:
      - Entry with mixed-case zone, ' ZSK ' key_type, and a key path.
    Outputs:
      - Normalized zone/key_type, default algorithm, bytes PEM.
    """

    k = _write(tmp_path / "k.pem", b"KEY")
    store = FileSecrets(
        entries=[
            {
                "id": "z",
                "type": "dnssec",
                "zone": "Example.COM.",
                "key_type": " ZSK ",
                "path": str(k),
            }
        ]
    )
    rec = store.get("z")
    assert rec.zone == "example.com"
    assert rec.key_type == "zsk"
    assert rec.algorithm == "ECDSAP256SHA256"
    assert rec.private_key_pem == b"KEY"


def test_file_dnssec_missing_key_raises(tmp_path):
    """Brief: DNSSEC file entry without a path raises ValueError.

    Inputs:
      - Entry with no path.
    Outputs:
      - ValueError 'type=dnssec requires readable path'.
    """

    with pytest.raises(ValueError, match="type=dnssec requires readable path"):
        FileSecrets(entries=[{"id": "z", "type": "dnssec"}])


def test_file_dnssec_missing_path_is_on_demand_keys_dir(tmp_path):
    """Brief: A dnssec entry with a missing path becomes the keys dir put() creates.

    Inputs:
      - Entry with explicit type=dnssec and a not-yet-existing path.
    Outputs:
      - No records indexed; put() of a dnssec record creates the directory
        and writes the domainkey file (old backend-level keys_dir behavior).
    """

    keys = tmp_path / "newkeys"
    store = FileSecrets(entries=[{"id": "keys", "type": "dnssec", "path": str(keys)}])
    assert store.list() == []
    store.put(
        SecretRecord(
            id="new.org-ksk",
            type="dnssec",
            zone="new.org",
            key_type="ksk",
            private_key_pem=b"NEWKEY",
        )
    )
    written = keys / "domainkey_new_org.ksk.key"
    assert written.read_bytes() == b"NEWKEY"
    assert written.stat().st_mode & 0o777 == 0o600


def test_file_gnupg_meta_only_and_unknown_type(caplog):
    """Brief: gnupg keeps meta minus identity fields; unknown types warn.

    Inputs:
      - A gnupg entry with comment/extra and an entry of type 'mystery'.
    Outputs:
      - gnupg meta excludes id/type/comment; unknown type warns with full meta.
    """

    store = FileSecrets(
        entries=[
            {"id": "g", "type": "gnupg", "comment": "c", "keyserver": "ks"},
            {"id": "u", "type": "mystery", "foo": "bar"},
        ]
    )
    assert store.get("g").meta == {"keyserver": "ks"}

    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.file"):
        store2 = FileSecrets(entries=[{"id": "u2", "type": "mystery", "foo": "bar"}])
    assert "Unknown secrets type" in caplog.text
    # Unknown types keep non-secret meta only (identity keys stripped).
    assert store2.get("u2").meta == {"foo": "bar"}


def test_file_dnssec_dir_explicit_zones_primary_wins(tmp_path):
    """Brief: Explicit zones index domainkey_ keys; legacy files are ignored.

    Inputs:
      - Directory entry path with primary and legacy KSK; zones list with one
        zone plus blank entries.
    Outputs:
      - Primary KSK indexed; legacy KSK not indexed; blank zones ignored.
    """

    keys = tmp_path / "keys"
    _write(keys / "domainkey_example_com.ksk.key", b"PRIMARY-KSK")
    _write(keys / "Kexample_com.ksk.key", b"LEGACY-KSK")

    store = FileSecrets(
        entries=[{"id": "keys", "path": str(keys)}],
        zones=["Example.COM.", "", "   "],
    )
    ksk = store.get("example.com-ksk")
    assert ksk.private_key_pem == b"PRIMARY-KSK"
    assert ksk.zone == "example.com"
    assert ksk.key_type == "ksk"
    assert store.get("example.com-zsk") is None

    # A non-list zones value falls back to scanning the directory; the
    # legacy KSK file is skipped there too.
    scanned = FileSecrets(
        entries=[{"id": "keys", "path": str(keys)}], zones="not-a-list"
    )
    assert {r.id for r in scanned.list()} == {"example.com-ksk"}
    absent = FileSecrets(
        entries=[{"id": "keys", "path": str(keys)}], zones=["missing.org."]
    )
    assert absent.list() == []


def test_file_dnssec_dir_explicit_zone_legacy_only_raises(tmp_path):
    """Brief: An explicitly configured zone with only a legacy key fails closed.

    Inputs:
      - Directory entry path containing only the legacy Kexample_com.zsk.key
        file; the zone is named in the explicit zones list.

    Outputs:
      - ValueError naming the legacy file and the migration script; nothing
        is indexed.
    """

    keys = tmp_path / "keys"
    _write(keys / "Kexample_com.zsk.key", b"LEGACY-ZSK")

    with pytest.raises(ValueError, match="Legacy DNSSEC key file") as exc_info:
        FileSecrets(entries=[{"id": "keys", "path": str(keys)}], zones=["Example.COM."])
    assert "migrate_dnssec_key_files" in str(exc_info.value)


def test_file_dnssec_dir_scan_skips_bad_names(tmp_path, caplog):
    """Brief: Scan indexes domainkey_ keys and skips legacy/other names.

    Inputs:
      - Directory entry path with a valid key, a legacy K file,
        lowercase-k/other-prefixed/wrong-suffix files, and a directory named
        like a key (read failure).
    Outputs:
      - Only the valid record indexed; legacy-skip and read-failure warnings
        logged.
    """

    keys = tmp_path / "keys"
    _write(keys / "domainkey_scan_org.ksk.key", b"SCAN-KSK")
    _write(keys / "Klegacy_org.zsk.key", b"SCAN-ZSK")
    _write(keys / "lower_org.ksk.key", b"NO")
    _write(keys / "other_org.ksk.key", b"NO")
    _write(keys / "notes.txt.key", b"NO")
    (keys / "domainkey_bad.ksk.key").mkdir()

    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.file"):
        store = FileSecrets(entries=[{"id": "keys", "path": str(keys)}])
    assert "Failed reading DNSSEC key" in caplog.text
    assert "Skipping legacy DNSSEC key file" in caplog.text
    assert {r.id for r in store.list()} == {"scan.org-ksk"}


def test_file_dnssec_dir_duplicate_sid_entry_wins(tmp_path):
    """Brief: An existing entry id shadows a keys directory record with same sid.

    Inputs:
      - gnupg entry whose id matches the keys directory zone-key id, in both
        entry orders.
    Outputs:
      - The entry record is kept in either order; the key file is not indexed
        over it.
    """

    keys = tmp_path / "keys"
    _write(keys / "domainkey_dup_org.ksk.key", b"KEYSDIR")

    entry_first = FileSecrets(
        entries=[
            {"id": "dup.org-ksk", "type": "gnupg"},
            {"id": "keys", "path": str(keys)},
        ]
    )
    rec = entry_first.get("dup.org-ksk")
    assert rec.type == "gnupg"
    assert rec.private_key_pem is None

    dir_first = FileSecrets(
        entries=[
            {"id": "keys", "path": str(keys)},
            {"id": "dup.org-ksk", "type": "gnupg"},
        ]
    )
    rec2 = dir_first.get("dup.org-ksk")
    assert rec2.type == "gnupg"
    assert rec2.private_key_pem is None


def test_file_dnssec_dir_missing_id_warns(tmp_path, caplog):
    """Brief: A directory entry without an id warns and indexes nothing.

    Inputs:
      - Directory entry path with no id/name (type omitted).
    Outputs:
      - 'Ignoring DNSSEC directory entry missing id' warning; empty catalog.
    """

    keys = tmp_path / "keys"
    _write(keys / "domainkey_x_org.ksk.key", b"K")
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.file"):
        store = FileSecrets(entries=[{"path": str(keys)}])
    assert "Ignoring DNSSEC directory entry missing id" in caplog.text
    assert store.list() == []


def test_file_dnssec_dir_deleted_warns_on_reload(tmp_path, caplog):
    """Brief: A removed keys directory warns during reload.

    Inputs:
      - Store over a directory entry; the directory is removed before reload.
    Outputs:
      - 'is not a directory' warning on reload.
    """

    keys = tmp_path / "keys"
    keys.mkdir()
    store = FileSecrets(entries=[{"id": "keys", "type": "dnssec", "path": str(keys)}])
    keys.rmdir()
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.file"):
        store.reload()
    assert "is not a directory" in caplog.text


def test_file_dnssec_dir_unreadable_key_warns_and_skips(tmp_path, monkeypatch, caplog):
    """Brief: Discovery warns and skips unreadable keys; readable ones index.

    Inputs:
      - Directory entry path with two domainkey_*.ksk.key files; read_bytes
        fails for one.

    Outputs:
      - The unreadable key is skipped with a warning naming the path; the
        readable key is still indexed (discovery never raises).
    """

    keys = tmp_path / "keys"
    _write(keys / "domainkey_ok_org.ksk.key", b"KEY-OK")
    _write(keys / "domainkey_bad_org.ksk.key", b"KEY-BAD")

    real_read_bytes = Path.read_bytes

    def _boom(path):
        if path.name.startswith("domainkey_bad_org"):
            raise PermissionError("denied")
        return real_read_bytes(path)

    monkeypatch.setattr(Path, "read_bytes", _boom)
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.file"):
        store = FileSecrets(entries=[{"id": "keys", "path": str(keys)}])

    assert store.get("ok.org-ksk") is not None
    assert store.get("bad.org-ksk") is None
    assert "Failed reading DNSSEC key" in caplog.text


def test_file_validate_connection_tolerates_missing_keys_dir(tmp_path, caplog):
    """Brief: validate_connection returns True and debug-logs a missing keys dir.

    Inputs:
      - Store whose dnssec entry path does not exist yet (on-demand dir).
    Outputs:
      - True; debug message 'does not exist yet'.
    """

    store = FileSecrets(
        entries=[{"id": "keys", "type": "dnssec", "path": str(tmp_path / "missing")}]
    )
    assert store.validate_connection() is True
    with caplog.at_level(logging.DEBUG, logger="foghorn.plugins.secrets.file"):
        store.validate_connection()
    assert "does not exist yet" in caplog.text


def test_file_get_strips_id_and_returns_copy(tmp_path):
    """Brief: get() strips ids, misses return None, copies are detached.

    Inputs:
      - Padded lookup, unknown id, mutation of a returned record.
    Outputs:
      - Record with backend_id applied; None for misses; store unchanged.
    """

    v = _write(tmp_path / "v", b"tok")
    store = FileSecrets(entries=[{"id": "s1", "type": "token", "path": str(v)}])
    store.backend_id = "backend-1"

    rec = store.get("  s1  ")
    assert rec is not None
    assert rec.backend_id == "backend-1"
    rec.extra["mutated"] = True
    assert store.get("s1").extra == {}
    assert store.get("nope") is None


def test_file_list_sorted_and_type_filtered(tmp_path):
    """Brief: list() sorts by id and filters case-insensitively by type.

    Inputs:
      - Mixed-type catalog queried with None, ' TOKEN ' and '' filters.
    Outputs:
      - Sorted ids; matching subset; empty filter returns everything.
    """

    v = _write(tmp_path / "v", b"tok")
    store = FileSecrets(
        entries=[
            {"id": "b", "type": "tsig", "path": str(v)},
            {"id": "a", "type": "token", "path": str(v)},
            {"id": "c", "type": "gnupg"},
        ]
    )
    assert [r.id for r in store.list()] == ["a", "b", "c"]
    assert [r.id for r in store.list(type=" TOKEN ")] == ["a"]
    assert [r.id for r in store.list(type="")] == ["a", "b", "c"]


def test_file_put_read_only_and_missing_id(tmp_path):
    """Brief: Read-only put raises RuntimeError; blank id raises ValueError.

    Inputs:
      - writable=False store and a record with whitespace-only id.
    Outputs:
      - RuntimeError 'read-only'; ValueError about SecretRecord.id.
    """

    ro = FileSecrets(writable=False)
    with pytest.raises(RuntimeError, match="read-only"):
        ro.put(SecretRecord(id="x", type="token", token="t"))

    store = FileSecrets()
    with pytest.raises(ValueError, match="SecretRecord.id is required"):
        store.put(SecretRecord(id="   ", type="token"))


def test_file_put_dnssec_writes_keys_dir_with_mode_600(tmp_path):
    """Brief: put() of a dnssec record writes domainkey file chmod 0600.

    Inputs:
      - Store with an on-demand keys dir (entry path not existing yet);
        complete dnssec record.
    Outputs:
      - File created under the keys dir with PEM bytes and 0o600 permissions.
    """

    keys = tmp_path / "keys"
    store = FileSecrets(entries=[{"id": "keys", "type": "dnssec", "path": str(keys)}])
    store.put(
        SecretRecord(
            id="new.org-ksk",
            type="dnssec",
            zone="new.org",
            key_type="ksk",
            private_key_pem=b"NEWKEY",
        )
    )
    written = keys / "domainkey_new_org.ksk.key"
    assert written.read_bytes() == b"NEWKEY"
    assert written.stat().st_mode & 0o777 == 0o600
    assert store.get("new.org-ksk").private_key_pem == b"NEWKEY"


def test_file_put_dnssec_chmod_failure_raises(tmp_path, monkeypatch):
    """Brief: chmod failure while writing a dnssec key is fatal (audit #11).

    Inputs:
      - Store over an existing keys dir; Path.chmod patched to raise; put()
        with a dnssec record.
    Outputs:
      - put() raises OSError naming the chmod failure instead of only warning.
    """

    keys = tmp_path / "keys"
    keys.mkdir()
    store = FileSecrets(entries=[{"id": "keys", "type": "dnssec", "path": str(keys)}])

    def _boom(self: Path, *args: object, **kwargs: object) -> None:
        raise OSError("chmod denied")

    monkeypatch.setattr(Path, "chmod", _boom)
    with pytest.raises(OSError, match="failed to chmod"):
        store.put(
            SecretRecord(
                id="c.org-ksk",
                type="dnssec",
                zone="c.org",
                key_type="ksk",
                private_key_pem=b"K",
            )
        )


def test_file_put_dnssec_without_keys_dir_or_fields_no_write(tmp_path):
    """Brief: dnssec put without a keys dir entry or incomplete fields skips writing.

    Inputs:
      - Store without a keys dir entry; record missing key_type/pem entirely.
    Outputs:
      - Records stored in memory; no filesystem side effects.
    """

    store = FileSecrets()
    store.put(
        SecretRecord(
            id="x",
            type="dnssec",
            zone="x.org",
            key_type="ksk",
            private_key_pem=b"K",
        )
    )
    assert store.get("x").private_key_pem == b"K"

    store.put(SecretRecord(id="y", type="dnssec", zone="y.org"))
    assert store.get("y").zone == "y.org"
    assert not list(tmp_path.iterdir())


def test_file_reload_rebuilds_entries_and_keys_dir(tmp_path):
    """Brief: reload() re-reads config entries and the keys dir, dropping puts.

    Inputs:
      - Store over root + directory entry + tls entry; files modified on disk;
        a put() record added.
    Outputs:
      - After reload: put() record gone, entry and keys re-read from disk.
    """

    root = tmp_path / "root"
    _write(root / "cert.pem", b"CERT1")
    keys = root / "keys"
    _write(keys / "domainkey_r_org.ksk.key", b"K1")

    store = FileSecrets(
        root=str(root),
        entries=[
            {"id": "t", "type": "tls", "path": "cert.pem"},
            {"id": "keys", "type": "dnssec", "path": "keys"},
        ],
    )
    assert store.get("t") is not None
    assert store.get("r.org-ksk") is not None

    _write(root / "cert.pem", b"CERT2")
    _write(keys / "domainkey_r_org.ksk.key", b"K2")
    store.put(SecretRecord(id="added", type="token", token="t"))

    store.reload()
    assert store.get("added") is None
    assert store.get("t").cert_pem == b"CERT2"
    assert store.get("r.org-ksk").private_key_pem == b"K2"


def test_file_missing_id_log_omits_secrets(caplog, tmp_path):
    """Brief: Missing id/type logs key names, not path contents.

    Inputs:
      - Entry missing type with a path.
      - caplog at WARNING.

    Outputs:
      - Warning has keys= and does not embed a fake secret string.
    """

    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.file"):
        store = FileSecrets(entries=[{"id": "x", "path": "/tmp/super-secret-token-value"}])
    assert store.list() == []
    assert "super-secret-token-value" not in caplog.text
    assert "keys=" in caplog.text


def test_file_unknown_type_meta_strips_secrets():
    """Brief: Unknown file entry types keep non-secret meta only.

    Inputs:
      - Entry type=mystery with comment and keyserver.

    Outputs:
      - meta has keyserver only (identity/comment stripped).
    """

    store = FileSecrets(entries=[{"id": "m", "type": "mystery", "comment": "c", "keyserver": "ks"}])
    rec = store.get("m")
    assert rec is not None
    assert rec.meta.get("keyserver") == "ks"
    assert "comment" not in rec.meta


def test_file_data_root_blocks_entry_path_escape(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Brief: Entry path must stay under server.data_root when set.

    Inputs:
      - tmp_path with contained root and an outside secret file.
      - set_data_root points the process data_root at the contained root.

    Outputs:
      - ValueError when the file backend entry points outside data_root.
    """

    from foghorn.utils.safe_paths import set_data_root

    root = tmp_path / "contained"
    root.mkdir()
    outside = tmp_path / "outside.token"
    outside.write_text("LEAK", encoding="utf-8")

    set_data_root(str(root))
    try:
        with pytest.raises(ValueError, match="data_root"):
            FileSecrets(
                root=str(root),
                entries=[{"id": "t", "type": "token", "path": "../outside.token"}],
            )
    finally:
        set_data_root(None)


def test_file_data_root_blocks_root_escape(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Brief: root/base_dir must stay under server.data_root when set.

    Inputs:
      - tmp_path with contained root; backend root pointing outside it.

    Outputs:
      - ValueError when the backend root escapes data_root.
    """

    from foghorn.utils.safe_paths import set_data_root

    root = tmp_path / "contained"
    root.mkdir()

    set_data_root(str(root))
    try:
        with pytest.raises(ValueError, match="data_root"):
            FileSecrets(root=str(tmp_path))
    finally:
        set_data_root(None)


def test_file_data_root_blocks_dir_path_escape(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Brief: A DNSSEC keys directory path must stay under server.data_root.

    Inputs:
      - tmp_path with contained root; directory entry path outside it.

    Outputs:
      - ValueError when the keys directory path escapes data_root.
    """

    from foghorn.utils.safe_paths import set_data_root

    root = tmp_path / "contained"
    root.mkdir()
    outside = tmp_path / "outside-keys"
    outside.mkdir()

    set_data_root(str(root))
    try:
        with pytest.raises(ValueError, match="data_root"):
            FileSecrets(
                root=str(root),
                entries=[{"id": "keys", "type": "dnssec", "path": str(outside)}],
            )
    finally:
        set_data_root(None)


def test_file_connection_security_is_local():
    """Brief: The file backend classifies as local (no network transport).

    Inputs:
      - Empty config.

    Outputs:
      - None; asserts "local".
    """

    assert FileSecrets.connection_security({}) == "local"
