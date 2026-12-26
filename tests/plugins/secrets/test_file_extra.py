"""Tests for FileSecrets atomic key writes (audit #11), fail-closed
secret-content checks (audit #48), and the credentials two-file exception.

Inputs:
  - None (tmp_path filesystem fixtures; no network).

Outputs:
  - None; assertions cover atomic 0600 key writes, temp-file cleanup on
    failure, non-empty secret/token file enforcement, and legacy-field
    rejection on the renamed single-``path`` entries.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from foghorn.plugins.secrets.base import SecretRecord
from foghorn.plugins.secrets.file import FileSecrets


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


def _dnssec_record(zone: str) -> SecretRecord:
    """Brief: Build a complete dnssec SecretRecord for put() tests.

    Inputs:
      - zone: Zone apex text.

    Outputs:
      - SecretRecord with a KSK private key PEM.
    """

    return SecretRecord(
        id=f"{zone}-ksk",
        type="dnssec",
        zone=zone,
        key_type="ksk",
        private_key_pem=b"KEYPEM",
    )


def test_file_put_dnssec_atomic_write_leaves_no_temp_files(tmp_path):
    """Brief: put() atomically renames into place leaving no temp residue (#11).

    Inputs:
      - Store with an on-demand keys dir (entry path not existing yet); one
        dnssec put().

    Outputs:
      - Asserts only the final domainkey file exists, at 0600 with PEM bytes.
    """

    keys = tmp_path / "keys"
    store = FileSecrets(entries=[{"id": "keys", "type": "dnssec", "path": str(keys)}])
    store.put(_dnssec_record("a.org"))
    written = keys / "domainkey_a_org.ksk.key"
    assert sorted(p.name for p in keys.iterdir()) == ["domainkey_a_org.ksk.key"]
    assert written.read_bytes() == b"KEYPEM"
    assert written.stat().st_mode & 0o777 == 0o600


def test_file_put_dnssec_replace_failure_leaves_no_partial_key(tmp_path, monkeypatch):
    """Brief: A failed rename leaves neither a key file nor a temp file (#11).

    Inputs:
      - Store over an existing keys dir; os.replace patched to raise; put()
        with a dnssec record.

    Outputs:
      - Asserts put() raises and the keys dir is left empty.
    """

    keys = tmp_path / "keys"
    keys.mkdir()
    store = FileSecrets(entries=[{"id": "keys", "type": "dnssec", "path": str(keys)}])

    def _boom(src: str, dst: str) -> None:
        raise OSError("rename denied")

    monkeypatch.setattr(os, "replace", _boom)
    with pytest.raises(OSError, match="rename denied"):
        store.put(_dnssec_record("b.org"))
    assert list(keys.iterdir()) == []


def test_file_put_dnssec_chmod_failure_raises_and_cleans_temp(tmp_path, monkeypatch):
    """Brief: chmod failure is fatal and no temp file is left behind (#11).

    Inputs:
      - Store over an existing keys dir; os.chmod patched to raise (mkstemp-
        level failure); put() with dnssec.

    Outputs:
      - Asserts put() raises and the keys dir holds no files at all.
    """

    keys = tmp_path / "keys"
    keys.mkdir()
    store = FileSecrets(entries=[{"id": "keys", "type": "dnssec", "path": str(keys)}])

    def _boom(path: str, mode: int) -> None:
        raise OSError("chmod denied")

    monkeypatch.setattr(os, "chmod", _boom)
    with pytest.raises(OSError):
        store.put(_dnssec_record("c.org"))
    assert list(keys.iterdir()) == []


def test_file_tsig_path_empty_or_whitespace_raises(tmp_path):
    """Brief: tsig path with empty/whitespace content fails closed (#48).

    Inputs:
      - tsig entries whose path is empty or whitespace-only.

    Outputs:
      - Asserts ValueError naming the entry id and the path field.
    """

    empty = _write(tmp_path / "empty", b"")
    ws = _write(tmp_path / "ws", b"   \n\t  ")
    for secret_path in (empty, ws):
        with pytest.raises(ValueError, match=r"entry 'ts' type=tsig path"):
            FileSecrets(entries=[{"id": "ts", "type": "tsig", "path": str(secret_path)}])


def test_file_token_path_empty_or_whitespace_raises(tmp_path):
    """Brief: token path with empty/whitespace content fails closed (#48).

    Inputs:
      - Token entries whose path is empty or whitespace-only.

    Outputs:
      - Asserts ValueError naming the entry id and the path field.
    """

    empty = _write(tmp_path / "empty", b"")
    ws = _write(tmp_path / "ws", b" \n\t ")
    for token_path in (empty, ws):
        with pytest.raises(ValueError, match=r"entry 'tk' type=token path"):
            FileSecrets(entries=[{"id": "tk", "type": "token", "path": str(token_path)}])


def test_file_tsig_and_token_non_empty_content_accepted(tmp_path):
    """Brief: Non-empty tsig path and token files still load (happy path).

    Inputs:
      - tsig and token entries with real file contents.

    Outputs:
      - Asserts records carry the stripped secret/token values.
    """

    sec = _write(tmp_path / "sec", b"tsig-secret\n")
    tok = _write(tmp_path / "tok", b"token-value\n")
    store = FileSecrets(
        entries=[
            {"id": "ts", "type": "tsig", "path": str(sec)},
            {"id": "tk", "type": "token", "path": str(tok)},
        ]
    )
    assert store.get("ts").secret == "tsig-secret"
    assert store.get("tk").token == "token-value"


def test_file_legacy_kind_entry_rejected(tmp_path):
    """Brief: kind-only entries raise; type wins over a stale kind key.

    Inputs:
      - A kind-only entry and a kind+type entry sharing a valid token file.

    Outputs:
      - kind-only construction raises ValueError naming the legacy key;
        the kind+type entry loads with the type from the type key.
    """

    tok = _write(tmp_path / "tok", b"token-value\n")
    with pytest.raises(ValueError, match="legacy 'kind'"):
        FileSecrets(entries=[{"id": "a", "kind": "token", "path": str(tok)}])

    store = FileSecrets(
        entries=[{"id": "b", "kind": "gnupg", "type": "token", "path": str(tok)}]
    )
    assert store.get("b").type == "token"


def test_file_credentials_keeps_username_password_file_fields(tmp_path):
    """Brief: credentials is the sole exception keeping *_file entry fields.

    Inputs:
      - credentials entry with username_file/password_file.

    Outputs:
      - Record carries username and password from the two files.
    """

    user = _write(tmp_path / "user", b"alice\n")
    pw = _write(tmp_path / "pw", b"s3cret\n")
    store = FileSecrets(
        entries=[
            {
                "id": "c",
                "type": "credentials",
                "username_file": str(user),
                "password_file": str(pw),
            }
        ]
    )
    rec = store.get("c")
    assert rec.username == "alice"
    assert rec.password == "s3cret"


def test_file_credentials_missing_files_raise(tmp_path):
    """Brief: credentials entries fail closed when either file is missing.

    Inputs:
      - Entry with no username_file; entry with a missing password_file.

    Outputs:
      - ValueError naming the required file fields.
    """

    with pytest.raises(ValueError, match="username_file"):
        FileSecrets(entries=[{"id": "c", "type": "credentials"}])

    user = _write(tmp_path / "user", b"alice\n")
    with pytest.raises(ValueError, match="password_file"):
        FileSecrets(
            entries=[
                {
                    "id": "c",
                    "type": "credentials",
                    "username_file": str(user),
                    "password_file": str(tmp_path / "gone"),
                }
            ]
        )
