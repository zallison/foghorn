"""Brief: Unit tests for secrets resolve helpers (token/TLS materialization).

Inputs:
  - None (fake SecretsStore instances; tmp_path for filesystem writes).

Outputs:
  - None; assertions cover string/token resolution, TLS PEM selection,
    path materialization (staging dir and temp files) and record lookup.
"""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path
from typing import Any

import pytest

from foghorn.plugins.secrets import resolve as resolve_mod
from foghorn.plugins.secrets.base import SecretRecord, SecretsStore
from foghorn.plugins.secrets.resolve import (
    _router,
    materialize_tls_paths,
    resolve_secret_record,
    resolve_secret_string,
    resolve_tls_material,
    resolve_token_value,
)
from foghorn.plugins.secrets.router import (
    SecretsRouter,
    set_active_secrets_router,
)


class FakeStore(SecretsStore):
    """Brief: In-memory SecretsStore returning canned records.

    Inputs:
      - records: Optional mapping of secret id to SecretRecord.

    Outputs:
      - SecretsStore subclass usable for resolver unit tests.
    """

    def __init__(self, records: dict[str, SecretRecord] | None = None) -> None:
        """Brief: Initialize fake state.

        Inputs:
          - records: Optional record mapping.

        Outputs:
          - None.
        """

        super().__init__()
        self._records: dict[str, SecretRecord] = dict(records or {})

    def validate_connection(self) -> bool:
        """Brief: Always usable.

        Inputs:
          - None.

        Outputs:
          - True.
        """

        return True

    def get(self, secret_id: str) -> SecretRecord | None:
        """Brief: Look up a record by id.

        Inputs:
          - secret_id: Secret id.

        Outputs:
          - SecretRecord or None.
        """

        return self._records.get(secret_id)

    def list(self, type: str | None = None) -> list[SecretRecord]:
        """Brief: Return canned records.

        Inputs:
          - type: Optional unused type filter.

        Outputs:
          - list[SecretRecord].
        """

        return list(self._records.values())


class ExplodingRouter(SecretsRouter):
    """Brief: Router whose resolve_ref always raises.

    Inputs:
      - None.

    Outputs:
      - SecretsRouter subclass for failure-path tests.
    """

    def resolve_ref(self, ref: object, *, require: bool = False) -> SecretRecord | None:
        """Brief: Raise to simulate backend failures.

        Inputs:
          - ref / require: Ignored.

        Outputs:
          - None (never returns; always raises).

        Raises:
          - RuntimeError: Always.
        """

        raise RuntimeError("backend exploded")


@pytest.fixture
def router_with_tls() -> SecretsRouter:
    """Brief: Router with token, TLS and non-TLS-type records.

    Inputs:
      - None.

    Outputs:
      - (SecretsRouter, FakeStore) pair.
    """

    store = FakeStore(
        records={
            "tok": SecretRecord(id="tok", type="token", token="tok-value"),
            "secret-rec": SecretRecord(id="secret-rec", type="token", secret="shh"),
            "empty-tok": SecretRecord(id="empty-tok", type="token", token="   "),
            "tls1": SecretRecord(
                id="tls1",
                type="tls",
                cert_pem=b"CERT",
                key_pem=b"KEY",
                ca_pem=b"CA",
            ),
            "pem-only": SecretRecord(id="pem-only", type="token", cert_pem=b"PEMTEXT"),
            "weird-type": SecretRecord(
                id="weird-type", type="custom", cert_pem=b"CERT2"
            ),
            "bad-pem": SecretRecord(
                id="bad-pem", type="token", cert_pem=bytes([0xFF, 0xFE])
            ),
        }
    )
    return SecretsRouter({"b1": store}), store


@pytest.fixture(autouse=True)
def _reset_active_router():
    """Brief: Ensure the process-wide router is cleared around each test.

    Inputs:
      - None.

    Outputs:
      - None.
    """

    set_active_secrets_router(None)
    yield
    set_active_secrets_router(None)


# ---------------------------------------------------------------------------
# _router
# ---------------------------------------------------------------------------


def test_router_prefers_explicit_over_active(router_with_tls):
    """Brief: _router returns the explicit router when provided.

    Inputs:
      - router_with_tls fixture; active router installed separately.

    Outputs:
      - Asserts explicit router wins over the process-wide one.
    """

    rt, _store = router_with_tls
    other = SecretsRouter()
    set_active_secrets_router(other)
    assert _router(rt) is rt
    assert _router(None) is other


def test_router_returns_none_when_no_active():
    """Brief: _router(None) is None when no active router is installed.

    Inputs:
      - None.

    Outputs:
      - Asserts None.
    """

    assert _router(None) is None


# ---------------------------------------------------------------------------
# resolve_secret_string
# ---------------------------------------------------------------------------


def test_resolve_secret_string_plain_values(router_with_tls):
    """Brief: Plain strings pass through stripped; blanks become None.

    Inputs:
      - None (no router needed for plain strings).

    Outputs:
      - Asserts strip semantics and None for empty/blank input.
    """

    assert resolve_secret_string("  hello  ") == "hello"
    assert resolve_secret_string("") is None
    assert resolve_secret_string("   ") is None
    assert resolve_secret_string(None) is None


def test_resolve_secret_string_non_string_non_dict(router_with_tls):
    """Brief: Non-string, non-dict values resolve to None.

    Inputs:
      - None.

    Outputs:
      - Asserts None for ints/lists.
    """

    assert resolve_secret_string(42) is None
    assert resolve_secret_string(["x"]) is None


def test_resolve_secret_string_ref_without_router(caplog):
    """Brief: A secrets ref with no configured backends warns and returns None.

    Inputs:
      - caplog captures warnings.

    Outputs:
      - Asserts None and warning text.
    """

    with caplog.at_level(logging.WARNING, logger=resolve_mod.logger.name):
        assert resolve_secret_string({"id": "b1", "key": "tok"}) is None
    assert "no secrets backends" in caplog.text


def test_resolve_secret_string_ref_resolves_preferred_fields(router_with_tls):
    """Brief: Refs resolve through the ordered prefer fields.

    Inputs:
      - router_with_tls fixture.

    Outputs:
      - Asserts token/secret selection and blank-token fallthrough.
    """

    rt, _store = router_with_tls
    assert resolve_secret_string({"id": "b1", "key": "tok"}, router=rt) == "tok-value"
    assert resolve_secret_string({"id": "b1", "key": "secret-rec"}, router=rt) == "shh"
    # token field is blank/whitespace; skipped in favor of later fields, then
    # PEM/None fallthrough yields None since no other field carries text.
    assert resolve_secret_string({"id": "b1", "key": "empty-tok"}, router=rt) is None


def test_resolve_secret_string_password_field_skipped(router_with_tls):
    """Brief: password is not a SecretRecord field and never yields a value.

    Inputs:
      - router_with_tls fixture.

    Outputs:
      - Asserts None when password is the only prefer entry.
    """

    rt, _store = router_with_tls
    assert (
        resolve_secret_string(
            {"id": "b1", "key": "tok"}, router=rt, prefer=("password",)
        )
        is None
    )


def test_resolve_secret_string_pem_decode(router_with_tls):
    """Brief: TLS PEM bytes decode for rare string consumers.

    Inputs:
      - router_with_tls fixture.

    Outputs:
      - Asserts decoded PEM text and None on undecodable bytes.
    """

    rt, _store = router_with_tls
    assert (
        resolve_secret_string({"id": "b1", "key": "pem-only"}, router=rt) == "PEMTEXT"
    )
    assert resolve_secret_string({"id": "b1", "key": "bad-pem"}, router=rt) is None


def test_resolve_secret_string_ref_resolution_failures(router_with_tls, caplog):
    """Brief: Ref errors and misses return None without raising.

    Inputs:
      - router_with_tls fixture; caplog captures warnings.

    Outputs:
      - Asserts None for missing keys and for exploding routers.
    """

    rt, _store = router_with_tls
    assert resolve_secret_string({"id": "b1", "key": "absent"}, router=rt) is None
    boom = ExplodingRouter()
    with caplog.at_level(logging.WARNING, logger=resolve_mod.logger.name):
        assert resolve_secret_string({"id": "b1", "key": "tok"}, router=boom) is None
    assert "Failed resolving secrets ref" in caplog.text


# ---------------------------------------------------------------------------
# resolve_token_value
# ---------------------------------------------------------------------------


def test_resolve_token_value_invalid_config():
    """Brief: Non-mapping auth config yields None.

    Inputs:
      - None.

    Outputs:
      - Asserts None for None/str inputs.
    """

    assert resolve_token_value(None) is None
    assert resolve_token_value("token") is None


def test_resolve_token_value_inline_wins(router_with_tls):
    """Brief: Inline non-empty token short-circuits secret ref lookup.

    Inputs:
      - router_with_tls fixture.

    Outputs:
      - Asserts stripped inline token is returned.
    """

    assert resolve_token_value({"token": "  inline  "}) == "inline"


def test_resolve_token_value_falls_back_to_ref(router_with_tls):
    """Brief: Empty/missing token falls back to the token_secret ref.

    Inputs:
      - router_with_tls fixture.

    Outputs:
      - Asserts ref-resolved token and None when unresolvable.
    """

    rt, _store = router_with_tls
    assert (
        resolve_token_value(
            {"token": "", "token_secret": {"id": "b1", "key": "tok"}}, router=rt
        )
        == "tok-value"
    )
    assert (
        resolve_token_value({"token_secret": {"id": "b1", "key": "absent"}}, router=rt)
        is None
    )


def test_resolve_token_value_no_ref_returns_none():
    """Brief: Config without token or token_secret yields None.

    Inputs:
      - None.

    Outputs:
      - Asserts None.
    """

    assert resolve_token_value({}) is None
    assert resolve_token_value({"token_secret": None}) is None


# ---------------------------------------------------------------------------
# resolve_tls_material
# ---------------------------------------------------------------------------


def test_resolve_tls_material_none_inputs(router_with_tls):
    """Brief: Missing ref or missing router yields None.

    Inputs:
      - router_with_tls fixture.

    Outputs:
      - Asserts None for ref=None and no active router.
    """

    rt, _store = router_with_tls
    assert resolve_tls_material(None, router=rt) is None
    assert resolve_tls_material({"id": "b1", "key": "tls1"}) is None


def test_resolve_tls_material_field_selection(router_with_tls):
    """Brief: field selects cert/key/ca PEM with aliases and normalization.

    Inputs:
      - router_with_tls fixture.

    Outputs:
      - Asserts each field alias returns the matching PEM; unknown field None.
    """

    rt, _store = router_with_tls
    ref = {"id": "b1", "key": "tls1"}
    assert resolve_tls_material(ref, router=rt) == b"CERT"
    assert resolve_tls_material(ref, router=rt, field="CERTIFICATE") == b"CERT"
    assert resolve_tls_material(ref, router=rt, field=" cert_pem ") == b"CERT"
    assert resolve_tls_material(ref, router=rt, field="key") == b"KEY"
    assert resolve_tls_material(ref, router=rt, field="private_key") == b"KEY"
    assert resolve_tls_material(ref, router=rt, field="ca") == b"CA"
    assert resolve_tls_material(ref, router=rt, field="chain") == b"CA"
    assert resolve_tls_material(ref, router=rt, field="bogus") is None


def test_resolve_tls_material_type_agnostic_and_resolution_failure(
    router_with_tls, caplog
):
    """Brief: PEM fields are returned even for non-TLS types; failures yield None.

    Inputs:
      - router_with_tls fixture; caplog captures warnings.

    Outputs:
      - Asserts type-agnostic PEM access, None for missing ref, and None on
        router errors.
    """

    rt, _store = router_with_tls
    assert (
        resolve_tls_material({"id": "b1", "key": "weird-type"}, router=rt) == b"CERT2"
    )
    assert resolve_tls_material({"id": "b1", "key": "absent"}, router=rt) is None
    boom = ExplodingRouter()
    with caplog.at_level(logging.WARNING, logger=resolve_mod.logger.name):
        assert resolve_tls_material({"id": "b1", "key": "tls1"}, router=boom) is None
    assert "Failed resolving TLS secret ref" in caplog.text


# ---------------------------------------------------------------------------
# materialize_tls_paths
# ---------------------------------------------------------------------------


def test_materialize_tls_paths_non_dict_and_no_router():
    """Brief: Non-mapping cfg returns {}; no router returns an unchanged copy.

    Inputs:
      - None.

    Outputs:
      - Asserts empty dict and shallow-copy passthrough.
    """

    assert materialize_tls_paths("nope") == {}
    cfg = {"cert_file": "/x.pem"}
    out = materialize_tls_paths(cfg)
    assert out == cfg
    assert out is not cfg


def test_materialize_explicit_paths_win(router_with_tls, tmp_path):
    """Brief: Existing cert_file/key_file/ca_file are never overwritten.

    Inputs:
      - router_with_tls fixture; tmp_path unused explicit paths.

    Outputs:
      - Asserts original paths survive alongside unresolved refs.
    """

    rt, _store = router_with_tls
    cfg = {
        "cert_file": "/existing/cert.pem",
        "cert_secret": {"id": "b1", "key": "tls1"},
    }
    out = materialize_tls_paths(cfg, router=rt)
    assert out["cert_file"] == "/existing/cert.pem"
    assert "key_file" not in out


def test_materialize_file_backed_secret_prefers_source_path(router_with_tls, tmp_path):
    """Brief: File-backed secrets reuse the original path without copying.

    Inputs:
      - tmp_path cert file; FakeStore record carrying cert_path.

    Outputs:
      - Asserts out points at the original file.
    """

    cert = tmp_path / "orig-cert.pem"
    cert.write_bytes(b"ORIG")
    store = FakeStore(
        records={
            "file-tls": SecretRecord(
                id="file-tls", type="tls", cert_pem=b"PEM", cert_path=str(cert)
            )
        }
    )
    rt = SecretsRouter({"fb": store})
    out = materialize_tls_paths(
        {"cert_secret": {"id": "fb", "key": "file-tls"}}, router=rt
    )
    assert out["cert_file"] == str(cert)


def test_materialize_writes_temp_pem(router_with_tls, tmp_path, monkeypatch):
    """Brief: Inline PEMs are written to process temp files with 0600 mode.

    Inputs:
      - router_with_tls fixture; tmp_path as cwd for mkstemp isolation.

    Outputs:
      - Asserts written PEM content and restricted permissions.
    """

    rt, _store = router_with_tls
    monkeypatch.chdir(tmp_path)
    out = materialize_tls_paths({"cert_secret": {"id": "b1", "key": "tls1"}}, router=rt)
    path = Path(out["cert_file"])
    assert path.read_bytes() == b"CERT"
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.name.startswith("foghorn-tls-cert-")


def test_materialize_staging_dir_under_config_keys(router_with_tls, tmp_path):
    """Brief: config_path stages PEMs under <config_dir>/keys/.foghorn-secrets-tls.

    Inputs:
      - tmp_path config file location; router_with_tls fixture.

    Outputs:
      - Asserts staged file location, content and 0600/0700 permissions.
    """

    rt, _store = router_with_tls
    config_path = tmp_path / "conf" / "foghorn.yaml"
    out = materialize_tls_paths(
        {"cert_secret": {"id": "b1", "key": "tls1"}},
        router=rt,
        prefix="fh",
        config_path=str(config_path),
    )
    staged = Path(out["cert_file"])
    assert staged == (
        tmp_path / "conf" / "keys" / ".foghorn-secrets-tls" / "fh-cert.pem"
    )
    assert staged.read_bytes() == b"CERT"
    assert staged.stat().st_mode & 0o777 == 0o600
    assert staged.parent.stat().st_mode & 0o777 == 0o700


def test_materialize_unresolvable_config_path_falls_back_to_temp(
    router_with_tls, tmp_path, monkeypatch
):
    """Brief: A config_path that cannot be resolved falls back to temp files.

    Inputs:
      - router_with_tls fixture; config_path containing a NUL character so
        Path.resolve raises.

    Outputs:
      - Asserts the PEM is still written, outside any keys staging directory.
    """

    rt, _store = router_with_tls
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    out = materialize_tls_paths(
        {"cert_secret": {"id": "b1", "key": "tls1"}},
        router=rt,
        config_path=str(tmp_path / "bad\x00path.yaml"),
    )
    written = Path(out["cert_file"])
    assert written.read_bytes() == b"CERT"
    assert "keys" not in written.parent.name


def test_materialize_staging_chmod_failures_are_logged(
    router_with_tls, tmp_path, monkeypatch, caplog
):
    """Brief: chmod failures while staging PEMs are logged, not swallowed (#12).

    Inputs:
      - router_with_tls fixture; Path.chmod patched to raise OSError.

    Outputs:
      - Asserts the PEM is still written at 0600 (mkstemp-from-creation) and
        both staging-dir and final-file chmod failures are logged.
    """

    rt, _store = router_with_tls

    def _boom(self, mode: int) -> None:
        raise OSError("chmod denied")

    monkeypatch.setattr(Path, "chmod", _boom)
    config_path = tmp_path / "conf" / "foghorn.yaml"
    with caplog.at_level(logging.WARNING, logger=resolve_mod.logger.name):
        out = materialize_tls_paths(
            {"cert_secret": {"id": "b1", "key": "tls1"}},
            router=rt,
            prefix="fh",
            config_path=str(config_path),
        )
    staged = Path(out["cert_file"])
    assert staged.read_bytes() == b"CERT"
    assert staged.stat().st_mode & 0o777 == 0o600
    assert "Failed to chmod TLS staging dir" in caplog.text
    assert "Failed to chmod" in caplog.text


def test_materialize_staging_leaves_no_temp_files(router_with_tls, tmp_path):
    """Brief: Staged PEM writes rename atomically leaving no temp residue (#12).

    Inputs:
      - router_with_tls fixture; config_path forcing the staging branch.

    Outputs:
      - Asserts the staging dir holds only the final PEM.
    """

    rt, _store = router_with_tls
    config_path = tmp_path / "conf" / "foghorn.yaml"
    out = materialize_tls_paths(
        {"cert_secret": {"id": "b1", "key": "tls1"}},
        router=rt,
        prefix="fh",
        config_path=str(config_path),
    )
    staging = tmp_path / "conf" / "keys" / ".foghorn-secrets-tls"
    assert sorted(p.name for p in staging.iterdir()) == ["fh-cert.pem"]
    assert Path(out["cert_file"]).read_bytes() == b"CERT"


def test_materialize_staging_write_failure_is_caught(
    router_with_tls, tmp_path, monkeypatch, caplog
):
    """Brief: A staging rename failure is logged and skipped, not propagated.

    Inputs:
      - router_with_tls fixture; os.replace patched to raise OSError.

    Outputs:
      - Asserts no cert_file key added, warning logged, no temp residue.
    """

    rt, _store = router_with_tls
    config_path = tmp_path / "conf" / "foghorn.yaml"

    def _boom(src: str, dst: str) -> None:
        raise OSError("rename denied")

    monkeypatch.setattr(resolve_mod.os, "replace", _boom)
    with caplog.at_level(logging.WARNING, logger=resolve_mod.logger.name):
        out = materialize_tls_paths(
            {"cert_secret": {"id": "b1", "key": "tls1"}},
            router=rt,
            prefix="fh",
            config_path=str(config_path),
        )
    assert "cert_file" not in out
    assert "Failed materializing TLS cert path" in caplog.text
    staging = tmp_path / "conf" / "keys" / ".foghorn-secrets-tls"
    assert not any(p.name.endswith(".tmp") for p in staging.iterdir())


def test_materialize_blank_config_path_uses_temp_dir(router_with_tls, tmp_path):
    """Brief: Blank config_path falls back to the process temp dir.

    Inputs:
      - router_with_tls fixture; tmp_path as cwd for mkstemp isolation.

    Outputs:
      - Asserts the file is not staged under a keys directory.
    """

    rt, _store = router_with_tls
    monkeypatch_cwd = tmp_path
    import os

    old_cwd = os.getcwd()
    os.chdir(monkeypatch_cwd)
    try:
        out = materialize_tls_paths(
            {"cert_secret": {"id": "b1", "key": "tls1"}},
            router=rt,
            config_path="   ",
        )
    finally:
        os.chdir(old_cwd)
    assert "keys" not in Path(out["cert_file"]).parent.name


def test_materialize_ref_failures_continue(router_with_tls, caplog):
    """Brief: Ref errors, misses and PEM-less records are skipped with warnings.

    Inputs:
      - router_with_tls fixture; caplog captures warnings.

    Outputs:
      - Asserts cfg passes through with no *_file keys added.
    """

    rt, _store = router_with_tls
    with caplog.at_level(logging.WARNING, logger=resolve_mod.logger.name):
        out = materialize_tls_paths(
            {
                "cert_secret": {"id": "b1", "key": "absent"},
                "key_secret": {"id": "b1", "key": "tok"},  # token type: no PEM
            },
            router=rt,
        )
    assert "cert_file" not in out
    assert "key_file" not in out
    assert "did not resolve PEM material" in caplog.text


def test_materialize_exploding_router_warns_and_continues(caplog):
    """Brief: A router that raises per-ref is logged and skipped.

    Inputs:
      - caplog captures warnings.

    Outputs:
      - Asserts unchanged output and warning text.
    """

    boom = ExplodingRouter()
    with caplog.at_level(logging.WARNING, logger=resolve_mod.logger.name):
        out = materialize_tls_paths(
            {"cert_secret": {"id": "b1", "key": "tls1"}}, router=boom
        )
    assert "cert_file" not in out
    assert "resolve failed" in caplog.text


def test_materialize_write_failure_is_caught(router_with_tls, caplog, monkeypatch):
    """Brief: Temp-file write errors are logged instead of propagating.

    Inputs:
      - router_with_tls fixture; monkeypatched failing mkstemp; caplog
        captures warnings.

    Outputs:
      - Asserts warning log and no cert_file key added.
    """

    rt, _store = router_with_tls

    def _boom(*args: Any, **kwargs: Any) -> Any:
        raise OSError("disk full")

    monkeypatch.setattr(resolve_mod.tempfile, "mkstemp", _boom)
    with caplog.at_level(logging.WARNING, logger=resolve_mod.logger.name):
        out = materialize_tls_paths(
            {"cert_secret": {"id": "b1", "key": "tls1"}}, router=rt
        )
    assert "cert_file" not in out
    assert "Failed materializing TLS cert path" in caplog.text


# ---------------------------------------------------------------------------
# resolve_secret_record
# ---------------------------------------------------------------------------


def test_resolve_secret_record_no_router(caplog):
    """Brief: Without backends, non-required returns None and required raises.

    Inputs:
      - caplog unused; require flag exercised in both modes.

    Outputs:
      - Asserts None for require=False and RuntimeError for require=True.
    """

    assert resolve_secret_record({"id": "b1", "key": "tok"}) is None
    with pytest.raises(RuntimeError, match="no secrets backends configured"):
        resolve_secret_record({"id": "b1", "key": "tok"}, require=True)


def test_resolve_secret_record_delegates(router_with_tls):
    """Brief: With a router, resolution delegates to resolve_ref semantics.

    Inputs:
      - router_with_tls fixture.

    Outputs:
      - Asserts record return, None miss, and required KeyError propagation.
    """

    rt, _store = router_with_tls
    rec = resolve_secret_record({"id": "b1", "key": "tok"}, router=rt)
    assert rec is not None and rec.token == "tok-value"
    assert resolve_secret_record({"id": "b1", "key": "absent"}, router=rt) is None
    with pytest.raises(KeyError, match="not found in backend"):
        resolve_secret_record({"id": "b1", "key": "absent"}, router=rt, require=True)


# ---------------------------------------------------------------------------
# resolve_tls_material PEM-slot fallback (single-path file entries)
# ---------------------------------------------------------------------------


def test_resolve_tls_material_falls_back_across_pem_slots():
    """Brief: A populated PEM slot satisfies any requested field.

    Inputs:
      - Records storing the PEM only in cert (single-path file entries),
        only in key, and empty everywhere.

    Outputs:
      - cert-only record resolves for field=key/ca; key-only for field=ca;
        an empty record resolves to None; a populated requested slot wins.
    """

    cert_only = FakeStore(
        records={"t": SecretRecord(id="t", type="tls", cert_pem=b"ONLY-CERT")}
    )
    key_only = FakeStore(
        records={"t": SecretRecord(id="t", type="tls", key_pem=b"ONLY-KEY")}
    )
    empty = FakeStore(records={"t": SecretRecord(id="t", type="tls")})

    rt_cert = SecretsRouter({"b1": cert_only})
    assert resolve_tls_material({"id": "b1", "key": "t"}, router=rt_cert, field="cert") == b"ONLY-CERT"
    assert resolve_tls_material({"id": "b1", "key": "t"}, router=rt_cert, field="key") == b"ONLY-CERT"
    assert resolve_tls_material({"id": "b1", "key": "t"}, router=rt_cert, field="ca") == b"ONLY-CERT"

    rt_key = SecretsRouter({"b1": key_only})
    assert resolve_tls_material({"id": "b1", "key": "t"}, router=rt_key, field="ca") == b"ONLY-KEY"

    rt_empty = SecretsRouter({"b1": empty})
    assert resolve_tls_material({"id": "b1", "key": "t"}, router=rt_empty, field="key") is None

    # The requested slot wins over the fallback when both are populated.
    rt_both = SecretsRouter(
        {"b1": FakeStore(records={"t": SecretRecord(
            id="t", type="tls", cert_pem=b"C", key_pem=b"K"
        )})}
    )
    assert resolve_tls_material({"id": "b1", "key": "t"}, router=rt_both, field="key") == b"K"


def test_materialize_stages_under_data_root(router_with_tls, tmp_path):
    """Brief: data_root staging wins over config-dir staging.

    Inputs:
      - server.data_root set to a contained dir; config_path elsewhere;
        router_with_tls fixture with an inline PEM record.

    Outputs:
      - Asserts the PEM lands under <data_root>/keys/.foghorn-secrets-tls at
        0600/0700, and no config-dir keys staging dir is created.
    """

    from foghorn.utils.safe_paths import set_data_root

    rt, _store = router_with_tls
    root = tmp_path / "data"
    root.mkdir()
    config_path = tmp_path / "conf" / "foghorn.yaml"

    set_data_root(str(root))
    try:
        out = materialize_tls_paths(
            {"cert_secret": {"id": "b1", "key": "tls1"}},
            router=rt,
            prefix="fh",
            config_path=str(config_path),
        )
    finally:
        set_data_root(None)

    staged = Path(out["cert_file"])
    assert staged == (root / "keys" / ".foghorn-secrets-tls" / "fh-cert.pem")
    assert staged.read_bytes() == b"CERT"
    assert staged.stat().st_mode & 0o777 == 0o600
    assert staged.parent.stat().st_mode & 0o777 == 0o700
    assert not (tmp_path / "conf" / "keys").exists()


def test_materialize_without_data_root_uses_config_dir_staging(
    router_with_tls, tmp_path
):
    """Brief: With data_root unset, staging stays under the config dir.

    Inputs:
      - data_root unset (process default); config_path under tmp_path.

    Outputs:
      - Asserts the staged PEM is under <config_dir>/keys/.foghorn-secrets-tls.
    """

    rt, _store = router_with_tls
    config_path = tmp_path / "conf" / "foghorn.yaml"
    out = materialize_tls_paths(
        {"cert_secret": {"id": "b1", "key": "tls1"}},
        router=rt,
        prefix="fh",
        config_path=str(config_path),
    )
    staged = Path(out["cert_file"])
    assert staged == (
        tmp_path / "conf" / "keys" / ".foghorn-secrets-tls" / "fh-cert.pem"
    )
    assert staged.read_bytes() == b"CERT"
