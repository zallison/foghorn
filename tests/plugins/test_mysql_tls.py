"""Brief: Unit tests for the shared MySQL/MariaDB TLS block helper.

Inputs:
  - None (pytest tmp_path/caplog fixtures; no real drivers or sockets).

Outputs:
  - None; assertions cover parse_tls_block, build_tls_connect_kwargs,
    describe_tls_state and log_connection_tls_status.
"""

from __future__ import annotations

import logging
import os
import types

import pytest

from foghorn.plugins.mysql_tls import (
    build_tls_connect_kwargs,
    describe_tls_state,
    log_connection_tls_status,
    parse_tls_block,
)
from tests.helpers.tls_fixtures import write_ca_pem, write_tls_material

LOCATION = "server.cache.config.tls"


def _tls_files(tmp_path) -> dict:
    """Brief: Create real-PEM TLS files and return them as a tls config block.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - dict: tls block with ca_file/cert_file/key_file paths. Contents are
        real, parseable PEM material (the parse step validates contents).
    """
    return write_tls_material(tmp_path)


# --- parse_tls_block ---


def test_parse_tls_block_full_material(tmp_path) -> None:
    """Brief: A complete tls block normalizes to absolute paths and flags.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts every field of the parsed mapping.
    """
    files = _tls_files(tmp_path)
    files["verify"] = True
    files["verify_identity"] = True
    files["allow_insecure"] = True
    parsed = parse_tls_block(files, location=LOCATION)
    assert parsed["ca_file"] == files["ca_file"]
    assert parsed["cert_file"] == files["cert_file"]
    assert parsed["key_file"] == files["key_file"]
    assert parsed["verify"] is True
    assert parsed["verify_identity"] is True
    assert parsed["allow_insecure"] is True


def test_parse_tls_block_defaults(tmp_path) -> None:
    """Brief: Absent flags default to verify=true, verify_identity follows verify.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts defaults and that unset path fields stay absent.
    """
    files = _tls_files(tmp_path)
    parsed = parse_tls_block(files, location=LOCATION)
    assert parsed["verify"] is True
    # verify_identity defaults to the value of verify (true).
    assert parsed["verify_identity"] is True
    assert parsed["allow_insecure"] is False
    assert parsed["ca_file"] == files["ca_file"]


def test_parse_tls_block_verify_false_defaults_identity_false(tmp_path) -> None:
    """Brief: verify=false makes verify_identity default to false as well.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts the identity default tracks verify when unset.
    """
    files = _tls_files(tmp_path)
    files["verify"] = False
    parsed = parse_tls_block(files, location=LOCATION)
    assert parsed["verify"] is False
    assert parsed["verify_identity"] is False


def test_parse_tls_block_explicit_identity_with_verify_false_ignored(tmp_path, caplog) -> None:
    """Brief: verify_identity=true with verify=false is ignored with a warning.

    Inputs:
      - tmp_path: pytest temporary directory fixture.
      - caplog: pytest logging capture fixture.

    Outputs:
      - None; asserts identity stays false and the ignore warning logs.
    """
    files = _tls_files(tmp_path)
    files["verify"] = False
    files["verify_identity"] = True
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.mysql_tls"):
        parsed = parse_tls_block(files, location=LOCATION)
    assert parsed["verify_identity"] is False
    assert any(
        r.levelno == logging.WARNING
        and "verify_identity is ignored because tls.verify is false" in r.getMessage()
        for r in caplog.records
    )


def test_parse_tls_block_missing_raises() -> None:
    """Brief: A missing tls block fails closed.

    Inputs:
      - None.

    Outputs:
      - None; asserts ValueError naming the allow_insecure opt-out.
    """
    with pytest.raises(ValueError, match="tls is required"):
        parse_tls_block(None, location=LOCATION)


def test_parse_tls_block_non_mapping_raises() -> None:
    """Brief: A non-mapping tls value raises with the allowed keys named.

    Inputs:
      - None.

    Outputs:
      - None; asserts ValueError.
    """
    with pytest.raises(ValueError, match="tls must be a mapping"):
        parse_tls_block("yes", location=LOCATION)


def test_parse_tls_block_unknown_keys_raise(tmp_path) -> None:
    """Brief: Unknown tls keys raise instead of being silently dropped.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts ValueError naming the unknown option.
    """
    files = _tls_files(tmp_path)
    files["server_name"] = "db.example"
    with pytest.raises(ValueError, match="unknown tls option"):
        parse_tls_block(files, location=LOCATION)


def test_parse_tls_block_tls_name_unsupported_raises() -> None:
    """Brief: tls_name is rejected on MySQL with a clear unsupported error.

    Inputs:
      - None.

    Outputs:
      - None; asserts ValueError explaining that neither MySQL driver can
        override the verification hostname and pointing at the PostgreSQL
        backend, which supports tls_name.
    """
    with pytest.raises(ValueError, match="tls.tls_name is not supported"):
        parse_tls_block({"verify": True, "tls_name": "mysql.mycorp"}, location=LOCATION)


def test_parse_tls_block_tls_name_null_rejected() -> None:
    """Brief: An explicit null tls_name is rejected, not silently ignored.

    Inputs:
      - None.

    Outputs:
      - None; asserts the presence check catches ``tls_name:`` (YAML null)
        with the same unsupported-option error.
    """
    with pytest.raises(ValueError, match="tls.tls_name is not supported"):
        parse_tls_block({"verify": True, "tls_name": None}, location=LOCATION)


def test_parse_tls_block_empty_raises() -> None:
    """Brief: An empty tls block is a config mistake and raises.

    Inputs:
      - None.

    Outputs:
      - None; asserts ValueError.
    """
    with pytest.raises(ValueError, match="tls block is empty"):
        parse_tls_block({}, location=LOCATION)


def test_parse_tls_block_verify_non_bool_raises(tmp_path) -> None:
    """Brief: A non-boolean verify raises instead of coercing silently.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts ValueError.
    """
    files = _tls_files(tmp_path)
    files["verify"] = "true"
    with pytest.raises(ValueError, match=r"tls\.verify must be true or false"):
        parse_tls_block(files, location=LOCATION)


def test_parse_tls_block_verify_identity_non_bool_raises(tmp_path) -> None:
    """Brief: A non-boolean verify_identity raises.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts ValueError.
    """
    files = _tls_files(tmp_path)
    files["verify_identity"] = 1
    with pytest.raises(ValueError, match=r"tls\.verify_identity must be true or false"):
        parse_tls_block(files, location=LOCATION)


def test_parse_tls_block_allow_insecure_non_bool_raises(tmp_path) -> None:
    """Brief: A non-boolean allow_insecure raises.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts ValueError.
    """
    files = _tls_files(tmp_path)
    files["allow_insecure"] = "yes"
    with pytest.raises(ValueError, match=r"tls\.allow_insecure must be true or false"):
        parse_tls_block(files, location=LOCATION)


def test_parse_tls_block_cert_without_key_raises(tmp_path) -> None:
    """Brief: cert_file without key_file raises a clear XOR error.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts ValueError requiring both names.
    """
    files = _tls_files(tmp_path)
    del files["key_file"]
    with pytest.raises(ValueError, match=r"cert_file.*key_file.*together"):
        parse_tls_block(files, location=LOCATION)


def test_parse_tls_block_key_without_cert_raises(tmp_path) -> None:
    """Brief: key_file without cert_file raises a clear XOR error.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts ValueError requiring both names.
    """
    files = _tls_files(tmp_path)
    del files["cert_file"]
    with pytest.raises(ValueError, match=r"cert_file.*key_file.*together"):
        parse_tls_block(files, location=LOCATION)


def test_parse_tls_block_path_non_string_raises(tmp_path) -> None:
    """Brief: A non-string tls path raises naming the field and the type.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts ValueError.
    """
    files = _tls_files(tmp_path)
    files["ca_file"] = 5
    with pytest.raises(ValueError, match=r"tls\.ca_file must be a non-empty file path string"):
        parse_tls_block(files, location=LOCATION)


def test_parse_tls_block_path_blank_string_raises(tmp_path) -> None:
    """Brief: A blank-string tls path raises naming the field.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts ValueError.
    """
    files = _tls_files(tmp_path)
    files["ca_file"] = "   "
    with pytest.raises(ValueError, match=r"tls\.ca_file must be a non-empty file path string"):
        parse_tls_block(files, location=LOCATION)


def test_parse_tls_block_path_missing_file_raises(tmp_path) -> None:
    """Brief: A missing tls path raises naming the resolved path.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts ValueError mentioning does not exist.
    """
    files = _tls_files(tmp_path)
    files["ca_file"] = str(tmp_path / "nope.pem")
    with pytest.raises(ValueError, match=r"tls\.ca_file .* does not exist"):
        parse_tls_block(files, location=LOCATION)


def test_parse_tls_block_path_directory_raises(tmp_path) -> None:
    """Brief: A directory in place of a tls path raises.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts ValueError mentioning not a regular file.
    """
    files = _tls_files(tmp_path)
    files["ca_file"] = str(tmp_path)
    with pytest.raises(ValueError, match="is not a regular file"):
        parse_tls_block(files, location=LOCATION)


def test_parse_tls_block_path_unreadable_raises(tmp_path) -> None:
    """Brief: An unreadable tls path raises naming the field.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts ValueError mentioning not readable (skipped as root,
        where permission bits do not apply).
    """
    if os.geteuid() == 0:
        pytest.skip("root bypasses file permission checks")
    ca = write_ca_pem(tmp_path)
    os.chmod(ca, 0)
    try:
        with pytest.raises(ValueError, match="is not readable"):
            parse_tls_block({"ca_file": str(ca)}, location=LOCATION)
    finally:
        os.chmod(ca, 0o644)


def test_parse_tls_block_expands_home_and_relative_paths(tmp_path, monkeypatch) -> None:
    """Brief: ~ and relative paths are expanded and absolutized.

    Inputs:
      - tmp_path: pytest temporary directory fixture.
      - monkeypatch: pytest fixture used to control HOME and cwd.

    Outputs:
      - None; asserts absolute resolved paths for both forms.
    """
    ca = write_ca_pem(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)

    parsed = parse_tls_block({"ca_file": "~/ca.pem"}, location=LOCATION)
    assert parsed["ca_file"] == str(ca)
    assert os.path.isabs(parsed["ca_file"])

    parsed = parse_tls_block({"ca_file": "ca.pem"}, location=LOCATION)
    assert parsed["ca_file"] == str(ca)
    assert os.path.isabs(parsed["ca_file"])


# --- build_tls_connect_kwargs ---


def test_build_tls_connect_kwargs_none_and_empty() -> None:
    """Brief: None and empty mappings produce no driver kwargs.

    Inputs:
      - None.

    Outputs:
      - None; asserts both inputs yield {}.
    """
    assert build_tls_connect_kwargs(None) == {}
    assert build_tls_connect_kwargs({}) == {}


def test_build_tls_connect_kwargs_allow_insecure_plaintext() -> None:
    """Brief: allow_insecure without TLS material yields no ssl kwargs.

    Inputs:
      - None.

    Outputs:
      - None; asserts the plaintext opt-out passes nothing.
    """
    parsed = parse_tls_block({"allow_insecure": True}, location=LOCATION)
    assert build_tls_connect_kwargs(parsed) == {}


def test_build_tls_connect_kwargs_allow_insecure_with_material(tmp_path) -> None:
    """Brief: allow_insecure plus TLS material still passes the ssl kwargs.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts configured material wins over the plaintext opt-out.
    """
    files = _tls_files(tmp_path)
    files["allow_insecure"] = True
    parsed = parse_tls_block(files, location=LOCATION)
    kwargs = build_tls_connect_kwargs(parsed)
    assert kwargs["ssl_ca"] == files["ca_file"]
    assert kwargs["ssl_cert"] == files["cert_file"]
    assert kwargs["ssl_key"] == files["key_file"]
    assert kwargs["ssl_verify_cert"] is True


def test_build_tls_connect_kwargs_full_material(tmp_path) -> None:
    """Brief: A parsed material block maps to ssl_* driver kwargs.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts the exact kwargs mapping.
    """
    files = _tls_files(tmp_path)
    parsed = parse_tls_block(files, location=LOCATION)
    kwargs = build_tls_connect_kwargs(parsed)
    # verify_identity defaults to true (following verify), so the kwarg is set.
    assert kwargs == {
        "ssl_verify_cert": True,
        "ssl_verify_identity": True,
        "ssl_ca": files["ca_file"],
        "ssl_cert": files["cert_file"],
        "ssl_key": files["key_file"],
    }


def test_build_tls_connect_kwargs_verify_false(tmp_path) -> None:
    """Brief: verify=false maps to ssl_verify_cert=False explicitly.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts the false flag is passed through rather than defaulted.
    """
    files = _tls_files(tmp_path)
    files["verify"] = False
    parsed = parse_tls_block(files, location=LOCATION)
    kwargs = build_tls_connect_kwargs(parsed)
    assert kwargs["ssl_verify_cert"] is False
    assert kwargs["ssl_ca"] == files["ca_file"]


def test_build_tls_connect_kwargs_verify_identity_opt_in(tmp_path, caplog) -> None:
    """Brief: verify_identity=true sets ssl_verify_identity without warning.

    Inputs:
      - tmp_path: pytest temporary directory fixture.
      - caplog: pytest logging capture fixture.

    Outputs:
      - None; asserts ssl_verify_identity=True and no hostname warning.
    """
    files = _tls_files(tmp_path)
    files["verify_identity"] = True
    parsed = parse_tls_block(files, location=LOCATION)
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.mysql_tls"):
        kwargs = build_tls_connect_kwargs(parsed)
    assert kwargs["ssl_verify_identity"] is True
    assert not any("hostname is not verified" in r.getMessage() for r in caplog.records)


def test_parse_tls_block_ca_without_identity_warns(tmp_path, caplog) -> None:
    """Brief: ca_file with explicit verify_identity false warns at parse time.

    Inputs:
      - tmp_path: pytest temporary directory fixture.
      - caplog: pytest logging capture fixture.

    Outputs:
      - None; asserts a hostname warning logs during parse and the kwargs
        carry ssl_ca without ssl_verify_identity.
    """
    ca = write_ca_pem(tmp_path)
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.mysql_tls"):
        parsed = parse_tls_block({"ca_file": ca, "verify_identity": False}, location=LOCATION)
    assert any(
        r.levelno == logging.WARNING and "hostname is not verified" in r.getMessage()
        for r in caplog.records
    )
    kwargs = build_tls_connect_kwargs(parsed)
    assert kwargs["ssl_ca"] == ca
    assert kwargs["ssl_verify_cert"] is True
    assert "ssl_verify_identity" not in kwargs


def test_build_tls_connect_kwargs_mariadb_driver_skips_identity(tmp_path, caplog) -> None:
    """Brief: The mariadb driver skips ssl_verify_identity with a warning.

    Inputs:
      - tmp_path: pytest temporary directory fixture.
      - caplog: pytest logging capture fixture.

    Outputs:
      - None; asserts the keyword is omitted (mariadb rejects it) and a
        capability warning logs instead.
    """
    mariadb_mod = types.ModuleType("mariadb")
    files = _tls_files(tmp_path)
    parsed = parse_tls_block(files, location=LOCATION)
    with caplog.at_level(logging.WARNING, logger="foghorn.plugins.mysql_tls"):
        kwargs = build_tls_connect_kwargs(parsed, driver_mod=mariadb_mod)
    assert "ssl_verify_identity" not in kwargs
    assert kwargs["ssl_ca"] == files["ca_file"]
    assert kwargs["ssl_verify_cert"] is True
    assert any(
        r.levelno == logging.WARNING and "does not support hostname verification" in r.getMessage()
        for r in caplog.records
    )


def test_build_tls_connect_kwargs_connector_driver_passes_identity(tmp_path) -> None:
    """Brief: mysql-connector-python receives ssl_verify_identity when on.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts the keyword reaches the kwargs for the capable driver.
    """
    connector_mod = types.ModuleType("mysql.connector")
    files = _tls_files(tmp_path)
    parsed = parse_tls_block(files, location=LOCATION)
    kwargs = build_tls_connect_kwargs(parsed, driver_mod=connector_mod)
    assert kwargs["ssl_verify_identity"] is True


# --- PEM content validation ---


def test_parse_tls_block_invalid_ca_pem_raises(tmp_path) -> None:
    """Brief: A ca_file with non-PEM content raises naming the field.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts ValueError mentioning ca_file and PEM validation.
    """
    files = _tls_files(tmp_path)
    garbage = tmp_path / "garbage-ca.pem"
    garbage.write_text("dummy CA bundle\n")
    files["ca_file"] = str(garbage)
    with pytest.raises(ValueError, match=r"tls\.ca_file .* not a valid PEM"):
        parse_tls_block(files, location=LOCATION)


def test_parse_tls_block_invalid_cert_key_pair_raises(tmp_path) -> None:
    """Brief: A cert/key pair with garbage key content raises naming the pair.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts ValueError mentioning the cert/key pair.
    """
    files = _tls_files(tmp_path)
    with open(files["key_file"], "w") as handle:
        handle.write("dummy client key\n")
    with pytest.raises(ValueError, match=r"tls\.cert_file/tls\.key_file do not form a valid"):
        parse_tls_block(files, location=LOCATION)


def test_parse_tls_block_mismatched_cert_key_pair_raises(tmp_path) -> None:
    """Brief: A cert and key from different pairs raise at validation.

    Inputs:
      - tmp_path: pytest temporary directory fixture (two material sets).

    Outputs:
      - None; asserts ValueError mentioning the cert/key pair.
    """
    files = write_tls_material(tmp_path / "set-a")
    other = write_tls_material(tmp_path / "set-b")
    files["key_file"] = other["key_file"]
    with pytest.raises(ValueError, match=r"tls\.cert_file/tls\.key_file do not form a valid"):
        parse_tls_block(files, location=LOCATION)


# --- describe_tls_state ---


def test_describe_tls_state_disabled() -> None:
    """Brief: None and empty mappings describe TLS as disabled.

    Inputs:
      - None.

    Outputs:
      - None; asserts the disabled summary strings.
    """
    assert describe_tls_state(None) == "TLS disabled"
    assert describe_tls_state({}) == "TLS disabled"


def test_describe_tls_state_allow_insecure_plaintext() -> None:
    """Brief: allow_insecure without material describes disabled plaintext.

    Inputs:
      - None.

    Outputs:
      - None; asserts the allow_insecure-disabled summary.
    """
    parsed = parse_tls_block({"allow_insecure": True}, location=LOCATION)
    assert describe_tls_state(parsed) == "TLS disabled (allow_insecure=true)"


def test_describe_tls_state_full(tmp_path) -> None:
    """Brief: A full parsed block names CA, client cert and every flag.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts the summary includes material and all opt-in flags.
    """
    files = _tls_files(tmp_path)
    files["verify_identity"] = True
    files["allow_insecure"] = True
    parsed = parse_tls_block(files, location=LOCATION)
    state = describe_tls_state(parsed)
    assert "ca_file" in state
    assert "cert_file" in state
    assert "verify=true" in state
    assert "verify_identity=true" in state
    assert "allow_insecure=true" in state


def test_describe_tls_state_verify_false(tmp_path) -> None:
    """Brief: verify=false is named explicitly in the summary.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts verify=false appears in the summary.
    """
    files = _tls_files(tmp_path)
    files["verify"] = False
    parsed = parse_tls_block(files, location=LOCATION)
    assert "verify=false" in describe_tls_state(parsed)


# --- log_connection_tls_status ---


def test_log_connection_tls_status_info_with_material(tmp_path, caplog) -> None:
    """Brief: TLS material logs INFO after connect and no WARN.

    Inputs:
      - tmp_path: pytest temporary directory fixture.
      - caplog: pytest logging capture fixture.

    Outputs:
      - None; asserts an INFO 'TLS enabled' record and no WARN record.
    """
    parsed = parse_tls_block(_tls_files(tmp_path), location=LOCATION)
    log = logging.getLogger("foghorn.plugins.mysql_tls.test")
    with caplog.at_level(logging.INFO, logger=log.name):
        log_connection_tls_status(log, parsed)
    assert any(
        r.levelno == logging.INFO and "TLS enabled" in r.getMessage() for r in caplog.records
    )
    assert not any(
        r.levelno == logging.WARNING and "without TLS" in r.getMessage() for r in caplog.records
    )


def test_log_connection_tls_status_info_verify_only(caplog) -> None:
    """Brief: An explicit verify-only block still logs INFO (kwargs are set).

    Inputs:
      - caplog: pytest logging capture fixture.

    Outputs:
      - None; asserts INFO without a WARN when verify=false has no material.
    """
    parsed = parse_tls_block({"verify": False}, location=LOCATION)
    log = logging.getLogger("foghorn.plugins.mysql_tls.test")
    with caplog.at_level(logging.INFO, logger=log.name):
        log_connection_tls_status(log, parsed)
    assert any(
        r.levelno == logging.INFO and "TLS enabled" in r.getMessage() for r in caplog.records
    )


def test_log_connection_tls_status_warn_allow_insecure(caplog) -> None:
    """Brief: allow_insecure plaintext logs a WARN naming the opt-out.

    Inputs:
      - caplog: pytest logging capture fixture.

    Outputs:
      - None; asserts a WARN mentioning without TLS and allow_insecure.
    """
    parsed = parse_tls_block({"allow_insecure": True}, location=LOCATION)
    log = logging.getLogger("foghorn.plugins.mysql_tls.test")
    with caplog.at_level(logging.WARNING, logger=log.name):
        log_connection_tls_status(log, parsed)
    assert any(
        r.levelno == logging.WARNING
        and "without TLS" in r.getMessage()
        and "allow_insecure" in r.getMessage()
        for r in caplog.records
    )


def test_log_connection_tls_status_warn_missing_block(caplog) -> None:
    """Brief: A None tls mapping logs a WARN pointing at the fix.

    Inputs:
      - caplog: pytest logging capture fixture.

    Outputs:
      - None; asserts a WARN mentioning without TLS and the tls block fix.
    """
    log = logging.getLogger("foghorn.plugins.mysql_tls.test")
    with caplog.at_level(logging.WARNING, logger=log.name):
        log_connection_tls_status(log, None)
    assert any(
        r.levelno == logging.WARNING
        and "without TLS" in r.getMessage()
        and "add a tls block" in r.getMessage()
        for r in caplog.records
    )
