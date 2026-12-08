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
    assert (
        _resolve_path("~/sec/cert.pem", base=None)
        == (tmp_path / "sec" / "cert.pem").resolve()
    )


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
        {"type": "token", "value_file": "/nonexistent"},
        {"id": "s2", "value_file": "/nonexistent"},
        {"id": "  ", "type": "token", "value_file": "/nonexistent"},
        {"name": "from-name", "type": "gnupg"},
    ]
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.file"):
        store = FileSecrets(entries=entries)
    assert "missing id/type" in caplog.text
    assert [rec.id for rec in store.list()] == ["from-name"]


def test_file_entry_type_normalized_and_legacy_kind(caplog):
    """Brief: type is trimmed/lowercased; legacy kind accepted; type wins.

    Inputs:
      - Padded mixed-case type; kind-only entry; conflicting kind+type.
    Outputs:
      - Normalized types; deprecation warning for kind-only; type beats kind.
    """

    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.file"):
        store = FileSecrets(
            entries=[
                {"id": "old", "type": " GNUPG "},
                {"id": "kind-only", "kind": "gnupg"},
                {"id": "both", "type": "gnupg", "kind": "token"},
            ]
        )
    assert "uses deprecated 'kind'" in caplog.text
    assert store.get("old").type == "gnupg"
    assert store.get("kind-only").type == "gnupg"
    both = store.get("both")
    assert both.type == "gnupg"
    # kind/type/id are stripped from gnupg meta
    assert both.meta == {}


def test_file_root_base_dir_resolution(tmp_path):
    """Brief: root wins over base_dir; empty root disables the base.

    Inputs:
      - Stores configured with root+base_dir, base_dir only, and root=''.
    Outputs:
      - Relative cert_file resolves under root, then base_dir, then nowhere.
    """

    root = tmp_path / "root"
    _write(root / "cert.pem", b"CERT")
    _write(tmp_path / "other.pem", b"OTHER")

    store = FileSecrets(
        root=str(root),
        base_dir=str(tmp_path),
        entries=[{"id": "t", "type": "tls", "cert_file": "cert.pem"}],
    )
    assert store.get("t").cert_pem == b"CERT"

    store = FileSecrets(
        base_dir=str(tmp_path),
        entries=[{"id": "t", "type": "tls", "cert_file": "other.pem"}],
    )
    assert store.get("t").cert_pem == b"OTHER"

    store = FileSecrets(
        root="",
        entries=[{"id": "t", "type": "tls", "cert_file": str(root / "cert.pem")}],
    )
    assert store.get("t").cert_pem == b"CERT"


def test_file_keys_dir_relative_to_root(tmp_path):
    """Brief: Relative keys_dir resolves against root/base_dir.

    Inputs:
      - root set, keys_dir='keys' containing one domainkey_ file.
    Outputs:
      - The keys_dir record is indexed under its normalized zone id.
    """

    root = tmp_path / "root"
    _write(root / "keys" / "domainkey_rel_org.ksk.key", b"K1")
    store = FileSecrets(root=str(root), keys_dir="keys")
    rec = store.get("rel.org-ksk")
    assert rec is not None
    assert rec.private_key_pem == b"K1"
    assert rec.zone == "rel.org"
    assert rec.key_type == "ksk"


def test_file_tls_reads_pems_paths_and_aliases(tmp_path):
    """Brief: TLS reads cert/key/ca via both field aliases and records paths.

    Inputs:
      - Entry using 'cert'/'key_file'/'ca_file' pointing at real files.
    Outputs:
      - Bytes PEMs and resolved cert_path/key_path/ca_path on the record.
    """

    cert = _write(tmp_path / "c.pem", b"\x00\x01bin")
    key = _write(tmp_path / "k.pem", b"KEY")
    ca = _write(tmp_path / "ca.pem", b"CA")
    store = FileSecrets(
        entries=[
            {
                "id": "t",
                "type": "tls",
                "cert": str(cert),
                "key_file": str(key),
                "ca_file": str(ca),
            }
        ]
    )
    rec = store.get("t")
    assert rec.cert_pem == b"\x00\x01bin"
    assert rec.key_pem == b"KEY"
    assert rec.ca_pem == b"CA"
    assert Path(rec.cert_path) == cert.resolve()
    assert Path(rec.key_path) == key.resolve()
    assert Path(rec.ca_path) == ca.resolve()


def test_file_tls_missing_material_raises(tmp_path):
    """Brief: TLS entry whose paths are all absent raises ValueError.

    Inputs:
      - cert_file pointing at a nonexistent file; no key/ca fields.
    Outputs:
      - ValueError mentioning type=tls requires readable.
    """

    with pytest.raises(ValueError, match="type=tls requires readable"):
        FileSecrets(
            entries=[
                {
                    "id": "t",
                    "type": "tls",
                    "cert_file": str(tmp_path / "nope.pem"),
                }
            ]
        )


def test_file_tls_empty_file_accepted(tmp_path):
    """Brief: An existing but empty cert file yields b'' without raising.

    Inputs:
      - TLS entry whose cert_file exists but has zero bytes.
    Outputs:
      - Record with cert_pem == b'' and no ValueError.
    """

    cert = _write(tmp_path / "empty.pem", b"")
    store = FileSecrets(entries=[{"id": "t", "type": "tls", "cert_file": str(cert)}])
    assert store.get("t").cert_pem == b""


def test_file_tsig_reads_stripped_secret_and_extras(tmp_path):
    """Brief: TSIG reads stripped secret text and collects extra fields.

    Inputs:
      - secret_file with surrounding whitespace; algorithm/allow_names set.
    Outputs:
      - Stripped secret, defaults applied, extra dict populated.
    """

    sec = _write(tmp_path / "tsig.secret", "  mysecret\n")
    store = FileSecrets(
        entries=[
            {
                "id": "k",
                "type": "tsig",
                "secret_file": str(sec),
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


def test_file_tsig_missing_secret_file_raises(tmp_path):
    """Brief: TSIG without a readable secret_file raises ValueError.

    Inputs:
      - Entry with no secret_file and one with a missing path.
    Outputs:
      - ValueError 'type=tsig requires readable secret_file' in both cases.
    """

    for entry in (
        {"id": "k", "type": "tsig"},
        {"id": "k", "type": "tsig", "secret_file": str(tmp_path / "gone")},
    ):
        with pytest.raises(ValueError, match="type=tsig requires readable secret_file"):
            FileSecrets(entries=[entry])


def test_file_token_field_precedence(tmp_path):
    """Brief: Token prefers value_file, then token_file, then secret_file.

    Inputs:
      - Three entries combining the file fields in different ways.
    Outputs:
      - Token read from the highest-precedence existing field.
    """

    v = _write(tmp_path / "v", "V")
    t = _write(tmp_path / "t", "T")
    s = _write(tmp_path / "s", "S")
    store = FileSecrets(
        entries=[
            {
                "id": "a",
                "type": "token",
                "value_file": str(v),
                "token_file": str(t),
                "secret_file": str(s),
            },
            {"id": "b", "type": "token", "token_file": str(t), "secret_file": str(s)},
            {"id": "c", "type": "token", "secret_file": str(s)},
        ]
    )
    assert store.get("a").token == "V"
    assert store.get("b").token == "T"
    assert store.get("c").token == "S"


def test_file_token_missing_and_empty(tmp_path):
    """Brief: Token without readable file raises; empty file reads as ''.

    Inputs:
      - Entry with no value field, and one whose file is empty.
    Outputs:
      - ValueError for the missing file; empty-string token for the empty file.
    """

    with pytest.raises(ValueError, match="type=token requires readable"):
        FileSecrets(entries=[{"id": "a", "type": "token"}])

    v = _write(tmp_path / "v", b"")
    store = FileSecrets(entries=[{"id": "b", "type": "token", "value_file": str(v)}])
    assert store.get("b").token == ""


def test_file_dnssec_reads_key_and_normalizes(tmp_path):
    """Brief: DNSSEC normalizes zone/key_type and reads the key file bytes.

    Inputs:
      - Entry with mixed-case zone, ' ZSK ' key_type, and a key file.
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
                "key_file": str(k),
            }
        ]
    )
    rec = store.get("z")
    assert rec.zone == "example.com"
    assert rec.key_type == "zsk"
    assert rec.algorithm == "ECDSAP256SHA256"
    assert rec.private_key_pem == b"KEY"


def test_file_dnssec_missing_key_raises(tmp_path):
    """Brief: DNSSEC without a readable key file raises ValueError.

    Inputs:
      - Entry with no key_file and one with a missing private_key_file.
    Outputs:
      - ValueError 'type=dnssec requires readable' in both cases.
    """

    for entry in (
        {"id": "z", "type": "dnssec"},
        {
            "id": "z",
            "type": "dnssec",
            "private_key_file": str(tmp_path / "gone.key"),
        },
    ):
        with pytest.raises(ValueError, match="type=dnssec requires readable"):
            FileSecrets(entries=[entry])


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
    assert store2.get("u2").meta == {"id": "u2", "type": "mystery", "foo": "bar"}


def test_file_keys_dir_explicit_zones_primary_wins(tmp_path):
    """Brief: Explicit zones index primary keys first, legacy as fallback.

    Inputs:
      - keys_dir with primary+legacy KSK and legacy-only ZSK; zones list with
        one zone plus blank entries.
    Outputs:
      - Primary KSK wins; legacy ZSK used; blank zones ignored.
    """

    keys = tmp_path / "keys"
    _write(keys / "domainkey_example_com.ksk.key", b"PRIMARY-KSK")
    _write(keys / "Kexample_com.ksk.key", b"LEGACY-KSK")
    _write(keys / "Kexample_com.zsk.key", b"LEGACY-ZSK")

    store = FileSecrets(keys_dir=str(keys), zones=["Example.COM.", "", "   "])
    ksk = store.get("example.com-ksk")
    assert ksk.private_key_pem == b"PRIMARY-KSK"
    assert ksk.zone == "example.com"
    assert ksk.key_type == "ksk"
    assert store.get("example.com-zsk").private_key_pem == b"LEGACY-ZSK"

    # A non-list zones value falls back to scanning the directory.
    scanned = FileSecrets(keys_dir=str(keys), zones="not-a-list")
    assert {r.id for r in scanned.list()} == {"example.com-ksk", "example.com-zsk"}
    absent = FileSecrets(keys_dir=str(keys), zones=["missing.org."])
    assert absent.list() == []


def test_file_keys_dir_scan_skips_bad_names(tmp_path, caplog):
    """Brief: Scan indexes domainkey_/K keys and skips everything else.

    Inputs:
      - keys_dir with valid keys, lowercase-k/other-prefixed/wrong-suffix
        files, and a directory named like a key (read failure).
    Outputs:
      - Only valid records indexed; read-failure warning logged.
    """

    keys = tmp_path / "keys"
    _write(keys / "domainkey_scan_org.ksk.key", b"SCAN-KSK")
    _write(keys / "Klegacy_org.zsk.key", b"SCAN-ZSK")
    _write(keys / "lower_org.ksk.key", b"NO")
    _write(keys / "other_org.ksk.key", b"NO")
    _write(keys / "notes.txt.key", b"NO")
    (keys / "domainkey_bad.ksk.key").mkdir()

    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.file"):
        store = FileSecrets(keys_dir=str(keys))
    assert "Failed reading DNSSEC key" in caplog.text
    assert {r.id for r in store.list()} == {"scan.org-ksk", "legacy.org-zsk"}


def test_file_keys_dir_duplicate_sid_entry_wins(tmp_path):
    """Brief: An existing entry id shadows a keys_dir record with same sid.

    Inputs:
      - gnupg entry whose id matches the keys_dir zone-key id.
    Outputs:
      - The entry record is kept; the keys_dir file is not indexed.
    """

    keys = tmp_path / "keys"
    _write(keys / "domainkey_dup_org.ksk.key", b"KEYSDIR")
    store = FileSecrets(
        keys_dir=str(keys),
        entries=[{"id": "dup.org-ksk", "type": "gnupg"}],
    )
    rec = store.get("dup.org-ksk")
    assert rec.type == "gnupg"
    assert rec.private_key_pem is None


def test_file_keys_dir_not_a_directory_warns(tmp_path, caplog):
    """Brief: keys_dir pointing at a file logs a warning and indexes nothing.

    Inputs:
      - keys_dir set to an existing regular file path.
    Outputs:
      - 'is not a directory' warning; empty catalog.
    """

    a_file = _write(tmp_path / "notdir", b"x")
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.file"):
        store = FileSecrets(keys_dir=str(a_file))
    assert "is not a directory" in caplog.text
    assert store.list() == []


def test_file_validate_connection_tolerates_missing_keys_dir(tmp_path, caplog):
    """Brief: validate_connection returns True and debug-logs a missing keys_dir.

    Inputs:
      - Store whose keys_dir does not exist yet.
    Outputs:
      - True; debug message 'does not exist yet'.
    """

    store = FileSecrets(keys_dir=str(tmp_path / "missing"))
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

    v = _write(tmp_path / "v", b"")
    store = FileSecrets(entries=[{"id": "s1", "type": "token", "value_file": str(v)}])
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
            {"id": "b", "type": "tsig", "secret_file": str(v)},
            {"id": "a", "type": "token", "value_file": str(v)},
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
      - Store with a not-yet-existing keys_dir; complete dnssec record.
    Outputs:
      - File created under keys_dir with PEM bytes and 0o600 permissions.
    """

    keys = tmp_path / "keys"
    store = FileSecrets(keys_dir=str(keys))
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


def test_file_put_dnssec_chmod_failure_warns(tmp_path, monkeypatch, caplog):
    """Brief: chmod failure while writing a dnssec key logs a warning.

    Inputs:
      - Path.chmod patched to raise; put() with a dnssec record.
    Outputs:
      - Key file still written; 'Failed to chmod' warning logged.
    """

    keys = tmp_path / "keys"
    keys.mkdir()
    store = FileSecrets(keys_dir=str(keys))

    def _boom(self: Path, *args: object, **kwargs: object) -> None:
        raise OSError("chmod denied")

    monkeypatch.setattr(Path, "chmod", _boom)
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.secrets.file"):
        store.put(
            SecretRecord(
                id="c.org-ksk",
                type="dnssec",
                zone="c.org",
                key_type="ksk",
                private_key_pem=b"K",
            )
        )
    assert "Failed to chmod" in caplog.text
    assert (keys / "domainkey_c_org.ksk.key").read_bytes() == b"K"


def test_file_put_dnssec_without_keys_dir_or_fields_no_write(tmp_path):
    """Brief: dnssec put without keys_dir or incomplete fields skips writing.

    Inputs:
      - Store without keys_dir; record missing key_type/pem entirely.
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
    """Brief: reload() re-reads config entries and keys_dir, dropping puts.

    Inputs:
      - Store over root+keys_dir; files modified on disk; a put() record added.
    Outputs:
      - After reload: put() record gone, entry and keys re-read from disk.
    """

    root = tmp_path / "root"
    _write(root / "cert.pem", b"CERT1")
    keys = tmp_path / "keys"
    _write(keys / "domainkey_r_org.ksk.key", b"K1")

    store = FileSecrets(
        root=str(root),
        keys_dir=str(keys),
        entries=[{"id": "t", "type": "tls", "cert_file": "cert.pem"}],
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
