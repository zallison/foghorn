"""Brief: Unit tests for MySqlSecrets backend (mocked driver).

Inputs:
  - None (pytest fixtures mock the MySQL driver/connection).

Outputs:
  - None; assertions cover schema, CRUD SQL shape, and helpers.
"""

from __future__ import annotations

import json
import logging
from unittest.mock import MagicMock, patch

import pytest

from foghorn.plugins.secrets.base import SecretRecord
from foghorn.plugins.secrets.mysql_mariadb import MySqlSecrets


@pytest.fixture
def mock_driver_info():
    """Brief: Fake (driver, param_style) tuple.

    Inputs:
      - None.
    Outputs:
      - (MagicMock, "format").
    """

    return MagicMock(), "format"


@pytest.fixture
def mock_conn():
    """Brief: Fake DB connection + cursor pair.

    Inputs:
      - None.
    Outputs:
      - (conn, cursor) MagicMocks.
    """

    conn = MagicMock()
    cursor = MagicMock()
    conn.cursor.return_value = cursor
    return conn, cursor


@pytest.fixture
def mysql_secrets(mock_driver_info, mock_conn):
    """Brief: Construct MySqlSecrets against mocked driver.connect.

    Inputs:
      - mock_driver_info / mock_conn fixtures.
    Outputs:
      - (secrets, conn, cursor, driver).
    """

    driver, param_style = mock_driver_info
    conn, cursor = mock_conn

    with patch(
        "foghorn.plugins.secrets.mysql_mariadb.import_mysql_driver",
        return_value=(driver, param_style),
    ):
        driver.connect.return_value = conn
        config = {
            "host": "localhost",
            "user": "testuser",
            "password": "testpassword",
            "database": "testdb",
            "table": "test_secrets",
            "tls": {"allow_insecure": True},
        }
        secrets = MySqlSecrets(**config)
        # Reset call history from __init__/_ensure_schema so per-test asserts are clean.
        cursor.execute.reset_mock()
        cursor.fetchone.reset_mock()
        cursor.fetchall.reset_mock()
        conn.commit.reset_mock()
        conn.close.reset_mock()
        return secrets, conn, cursor, driver


def _sample_row(
    *,
    sid: str = "sec1",
    secret_type: str = "tsig",
    name: str = "my-tsig",
    algorithm: str = "hmac-sha256",
    secret=None,
    token=None,
    cert_pem=None,
    key_pem=None,
    ca_pem=None,
    zone=None,
    key_type=None,
    private_key_pem=None,
    extra=None,
    meta=None,
    updated_at: float = 123456789.0,
):
    """Brief: Build a 15-tuple matching SELECT column order.

    Inputs:
      - Field overrides for the row tuple (the second slot is the DB 'type'
        column).
    Outputs:
      - tuple suitable for cursor.fetchone/fetchall.
    """

    extra_json = json.dumps(extra) if extra is not None else None
    meta_json = json.dumps(meta) if meta is not None else None
    return (
        sid,
        secret_type,
        name,
        algorithm,
        secret,
        token,
        cert_pem,
        key_pem,
        ca_pem,
        zone,
        key_type,
        private_key_pem,
        extra_json,
        meta_json,
        updated_at,
    )


def _make_secrets(mock_driver_info, mock_conn, **overrides):
    """Brief: Build MySqlSecrets over mocks with extra config overrides.

    Inputs:
      - mock_driver_info / mock_conn fixtures plus config overrides.
    Outputs:
      - (secrets, conn, cursor, driver).
    """

    driver, param_style = mock_driver_info
    conn, cursor = mock_conn
    config = {
        "host": "localhost",
        "user": "testuser",
        "password": "testpassword",
        "database": "testdb",
        "table": "test_secrets",
        "tls": {"allow_insecure": True},
    }
    config.update(overrides)
    with patch(
        "foghorn.plugins.secrets.mysql_mariadb.import_mysql_driver",
        return_value=(driver, param_style),
    ):
        driver.connect.return_value = conn
        secrets = MySqlSecrets(**config)
    return secrets, conn, cursor, driver


def test_mysql_secrets_init_creates_schema(mock_driver_info, mock_conn):
    """Brief: __init__ connects and runs CREATE TABLE / index SQL.

    Inputs:
      - mock fixtures.
    Outputs:
      - None.
    """

    driver, param_style = mock_driver_info
    conn, cursor = mock_conn
    with patch(
        "foghorn.plugins.secrets.mysql_mariadb.import_mysql_driver",
        return_value=(driver, param_style),
    ):
        driver.connect.return_value = conn
        secrets = MySqlSecrets(
            host="localhost",
            user="u",
            password="p",
            database="db",
            table="test_secrets",
            tls={"allow_insecure": True},
        )

    assert secrets._table == "test_secrets"
    driver.connect.assert_called_once()
    connect_kwargs = driver.connect.call_args.kwargs
    assert connect_kwargs["host"] == "localhost"
    assert connect_kwargs["database"] == "db"
    assert connect_kwargs["user"] == "u"
    assert connect_kwargs["password"] == "p"

    executed_sql = [str(c.args[0]) for c in cursor.execute.call_args_list]
    assert any("CREATE TABLE IF NOT EXISTS test_secrets" in s for s in executed_sql)
    assert any("type VARCHAR(32) NOT NULL" in s for s in executed_sql)
    assert any("test_secrets_type_idx" in s for s in executed_sql)
    assert any("test_secrets_zone_idx" in s for s in executed_sql)
    assert conn.commit.called


def test_mysql_secrets_init_defaults_and_connect_kwargs(mock_driver_info, mock_conn):
    """Brief: Missing host/user/database fall back; connect_kwargs merge.

    Inputs:
      - Minimal config plus connect_kwargs dict.
    Outputs:
      - None.
    """

    driver, _ = mock_driver_info
    conn, _ = mock_conn
    secrets, _, _, _ = _make_secrets(
        mock_driver_info,
        mock_conn,
        host=None,
        user=None,
        password=None,
        database=None,
        table=None,
        namespace="ns_secrets",
        port="not-an-int",
        connect_kwargs={"unix_socket": "/tmp/mysql.sock", "port": 3307},
    )
    # namespace used as table name when 'table' is absent.
    assert secrets._table == "ns_secrets"
    kwargs = driver.connect.call_args.kwargs
    assert kwargs["host"] == "127.0.0.1"
    assert kwargs["database"] == "foghorn_secrets"
    assert "user" not in kwargs
    assert "password" not in kwargs
    # connect_kwargs applied last, overriding the bad port and default 3306.
    assert kwargs["port"] == 3307
    assert kwargs["unix_socket"] == "/tmp/mysql.sock"


def test_mysql_secrets_schema_index_retry_and_give_up(mock_driver_info, mock_conn):
    """Brief: Index creation retries without IF NOT EXISTS, then gives up.

    Inputs:
      - cursor.execute raising for every CREATE INDEX statement.
    Outputs:
      - None; both index variants attempted for type and zone indexes.
    """

    driver, _ = mock_driver_info
    conn, cursor = mock_conn

    def _execute(sql, *args, **kwargs):
        if "CREATE INDEX" in str(sql):
            raise Exception("index not supported")
        return None

    cursor.execute.side_effect = _execute
    _make_secrets(mock_driver_info, mock_conn, table="t_idx")

    sqls = [str(c.args[0]) for c in cursor.execute.call_args_list]
    assert "CREATE INDEX t_idx_type_idx ON t_idx (type)" in sqls
    assert "CREATE INDEX t_idx_zone_idx ON t_idx (zone, key_type)" in sqls


def test_mysql_secrets_init_legacy_kind_column_raises(mock_driver_info, mock_conn):
    """Brief: Legacy 'kind'-only schema aborts with rename guidance.

    Inputs:
      - information_schema reports id/kind/updated_at but no 'type' column.
    Outputs:
      - None; RuntimeError names the legacy 'kind' column and 'type' rename.
    """

    driver, param_style = mock_driver_info
    conn, cursor = mock_conn
    cursor.fetchall.return_value = [("id",), ("kind",), ("updated_at",)]
    with patch(
        "foghorn.plugins.secrets.mysql_mariadb.import_mysql_driver",
        return_value=(driver, param_style),
    ):
        driver.connect.return_value = conn
        with pytest.raises(RuntimeError, match="legacy 'kind' column"):
            MySqlSecrets(
                host="localhost",
                user="u",
                password="p",
                database="db",
                table="test_secrets",
                tls={"allow_insecure": True},
            )


def test_mysql_secrets_init_both_kind_and_type_warns(
    mock_driver_info, mock_conn, caplog
):
    """Brief: Kind+type columns coexist with a warning; 'type' wins.

    Inputs:
      - information_schema reports id/kind/type/updated_at.
    Outputs:
      - None; construction succeeds and a warning is logged.
    """

    driver, param_style = mock_driver_info
    conn, cursor = mock_conn
    cursor.fetchall.return_value = [("id",), ("kind",), ("type",), ("updated_at",)]
    with caplog.at_level(logging.WARNING):
        with patch(
            "foghorn.plugins.secrets.mysql_mariadb.import_mysql_driver",
            return_value=(driver, param_style),
        ):
            driver.connect.return_value = conn
            secrets = MySqlSecrets(
                host="localhost",
                user="u",
                password="p",
                database="db",
                table="test_secrets",
                tls={"allow_insecure": True},
            )

    assert secrets._table == "test_secrets"
    assert "both 'kind' and 'type'" in caplog.text


def test_mysql_secrets_init_migrated_schema_is_quiet(
    mock_driver_info, mock_conn, caplog
):
    """Brief: Migrated schema (type only) constructs without warnings.

    Inputs:
      - information_schema reports id/type/updated_at.
    Outputs:
      - None; no warning logged about legacy columns.
    """

    driver, param_style = mock_driver_info
    conn, cursor = mock_conn
    cursor.fetchall.return_value = [("id",), ("type",), ("updated_at",)]
    with caplog.at_level(logging.WARNING):
        with patch(
            "foghorn.plugins.secrets.mysql_mariadb.import_mysql_driver",
            return_value=(driver, param_style),
        ):
            driver.connect.return_value = conn
            secrets = MySqlSecrets(
                host="localhost",
                user="u",
                password="p",
                database="db",
                table="test_secrets",
                tls={"allow_insecure": True},
            )

    assert secrets._table == "test_secrets"
    assert "both 'kind' and 'type'" not in caplog.text


def test_mysql_secrets_validate_connection_success(mysql_secrets):
    """Brief: validate_connection returns True on SELECT 1.

    Inputs:
      - mysql_secrets fixture.
    Outputs:
      - None.
    """

    secrets, conn, cursor, driver = mysql_secrets
    cursor.fetchone.return_value = (1,)
    assert secrets.validate_connection() is True
    cursor.execute.assert_called_with("SELECT 1")


def test_mysql_secrets_validate_connection_failure(mysql_secrets):
    """Brief: validate_connection returns False when execute raises.

    Inputs:
      - mysql_secrets fixture.
    Outputs:
      - None.
    """

    secrets, conn, cursor, driver = mysql_secrets
    cursor.execute.side_effect = Exception("Connection failed")
    assert secrets.validate_connection() is False


def test_mysql_secrets_get_success(mysql_secrets):
    """Brief: get maps row fields including JSON extra/meta and blobs.

    Inputs:
      - mysql_secrets fixture.
    Outputs:
      - None.
    """

    secrets, conn, cursor, driver = mysql_secrets
    row = _sample_row(
        secret=b"sekrit",
        token=b"tok",
        cert_pem=b"CERT",
        key_pem=b"KEY",
        ca_pem=b"CA",
        zone="example.com.",
        key_type="zsk",
        private_key_pem=b"PRIV",
        extra={"foo": "bar"},
        meta={"meta": "data"},
    )
    cursor.fetchone.return_value = row

    record = secrets.get("sec1")

    assert record is not None
    assert record.id == "sec1"
    assert record.type == "tsig"
    assert record.name == "my-tsig"
    assert record.algorithm == "hmac-sha256"
    assert record.secret == "sekrit"
    assert record.token == "tok"
    assert record.cert_pem == b"CERT"
    assert record.key_pem == b"KEY"
    assert record.ca_pem == b"CA"
    assert record.zone == "example.com."
    assert record.key_type == "zsk"
    assert record.private_key_pem == b"PRIV"
    assert record.extra == {"foo": "bar"}
    assert record.meta == {"meta": "data"}

    sql, params = cursor.execute.call_args.args
    assert "FROM test_secrets WHERE id =" in sql
    assert "%s" in sql
    assert params == ("sec1",)


def test_mysql_secrets_get_empty_id_short_circuits(mysql_secrets):
    """Brief: get("") returns None without querying.

    Inputs:
      - mysql_secrets fixture.
    Outputs:
      - None.
    """

    secrets, conn, cursor, driver = mysql_secrets
    assert secrets.get("") is None
    assert secrets.get("   ") is None
    cursor.execute.assert_not_called()


def test_mysql_secrets_get_not_found(mysql_secrets):
    """Brief: get returns None when fetchone is None.

    Inputs:
      - mysql_secrets fixture.
    Outputs:
      - None.
    """

    secrets, conn, cursor, driver = mysql_secrets
    cursor.fetchone.return_value = None
    assert secrets.get("nonexistent") is None


def test_mysql_secrets_get_malformed_json_yields_empty_dicts(mysql_secrets):
    """Brief: bad extra/meta JSON becomes empty dicts, not errors.

    Inputs:
      - mysql_secrets fixture.
    Outputs:
      - None.
    """

    secrets, conn, cursor, driver = mysql_secrets
    row = _sample_row()
    # Force malformed JSON into the tuple slots.
    row = list(row)
    row[12] = "{not-json"
    row[13] = b"{also-not-json"
    cursor.fetchone.return_value = tuple(row)

    record = secrets.get("sec1")
    assert record is not None
    assert record.extra == {}
    assert record.meta == {}

    # Valid JSON that is not a dict also yields empty dicts.
    row = list(_sample_row())
    row[12] = b"[1,2,3]"
    row[13] = '"a string"'
    cursor.fetchone.return_value = tuple(row)
    record = secrets.get("sec1")
    assert record.extra == {}
    assert record.meta == {}


def test_mysql_secrets_get_bytes_json_columns(mysql_secrets):
    """Brief: bytes extra_json/meta_json decode via the bytes branch.

    Inputs:
      - Row whose JSON columns are bytes rather than str.
    Outputs:
      - None.
    """

    secrets, conn, cursor, driver = mysql_secrets
    row = list(_sample_row(extra={"a": 1}, meta={"b": 2}))
    row[12] = b'{"a": 1}'
    row[13] = b'{"b": 2}'
    cursor.fetchone.return_value = tuple(row)

    record = secrets.get("sec1")
    assert record.extra == {"a": 1}
    assert record.meta == {"b": 2}


def test_mysql_secrets_list_all(mysql_secrets):
    """Brief: list() SELECTs all rows ORDER BY id.

    Inputs:
      - mysql_secrets fixture.
    Outputs:
      - None.
    """

    secrets, conn, cursor, driver = mysql_secrets
    cursor.fetchall.return_value = [
        _sample_row(sid="a"),
        _sample_row(sid="b", secret_type="token", name=None, algorithm=None),
    ]

    records = secrets.list()

    assert [r.id for r in records] == ["a", "b"]
    sql = cursor.execute.call_args.args[0]
    assert "FROM test_secrets ORDER BY id" in sql
    assert "WHERE" not in sql.split("FROM test_secrets", 1)[1]


def test_mysql_secrets_list_by_type(mysql_secrets):
    """Brief: list(type=...) filters and lowercases the param (type column).

    Inputs:
      - mysql_secrets fixture.
    Outputs:
      - None.
    """

    secrets, conn, cursor, driver = mysql_secrets
    cursor.fetchall.return_value = [_sample_row()]

    records = secrets.list(type=" TSIG ")

    assert len(records) == 1
    assert records[0].type == "tsig"
    sql, params = cursor.execute.call_args.args
    assert "WHERE type =" in sql
    assert "ORDER BY id" in sql
    assert params == ("tsig",)


def test_mysql_secrets_put_success_payload_shape(mysql_secrets):
    """Brief: put issues REPLACE INTO with blob/json params and commits.

    Inputs:
      - mysql_secrets fixture.
    Outputs:
      - None.
    """

    secrets, conn, cursor, driver = mysql_secrets
    record = SecretRecord(
        id="sec1",
        type="TSIG",
        name="my-tsig",
        algorithm="hmac-sha256",
        secret="my-secret",
        token="tok",
        cert_pem=b"CERT",
        key_pem=b"KEY",
        ca_pem=b"CA",
        zone="example.com.",
        key_type="zsk",
        private_key_pem=b"PRIV",
        extra={"foo": "bar"},
        meta={"m": 1},
    )

    secrets.put(record)

    assert cursor.execute.called
    assert conn.commit.called
    sql, params = cursor.execute.call_args.args
    assert sql.startswith("REPLACE INTO test_secrets (")
    assert "VALUES (" in sql
    assert sql.count("%s") == 15

    assert params[0] == "sec1"
    assert params[1] == "tsig"  # lowercased
    assert params[2] == "my-tsig"
    assert params[3] == "hmac-sha256"
    assert params[4] == b"my-secret"
    assert params[5] == b"tok"
    assert params[6] == b"CERT"
    assert params[7] == b"KEY"
    assert params[8] == b"CA"
    assert params[9] == "example.com."
    assert params[10] == "zsk"
    assert params[11] == b"PRIV"
    assert json.loads(params[12]) == {"foo": "bar"}
    assert json.loads(params[13]) == {"m": 1}
    assert isinstance(params[14], float)


def test_mysql_secrets_put_invalid_id(mysql_secrets):
    """Brief: put raises when id is empty.

    Inputs:
      - mysql_secrets fixture.
    Outputs:
      - None.
    """

    secrets, conn, cursor, driver = mysql_secrets
    record = SecretRecord(id="", type="tsig")
    with pytest.raises(ValueError, match="SecretRecord.id is required for put()"):
        secrets.put(record)
    # No write after the schema-reset fixture state.
    cursor.execute.assert_not_called()
    conn.commit.assert_not_called()


def test_mysql_secrets_close(mysql_secrets):
    """Brief: close() closes the underlying connection.

    Inputs:
      - mysql_secrets fixture.
    Outputs:
      - None.
    """

    secrets, conn, cursor, driver = mysql_secrets
    secrets.close()
    assert conn.close.called


def test_mysql_secrets_close_swallows_errors(mysql_secrets):
    """Brief: close() does not raise when the connection close fails.

    Inputs:
      - conn.close raising.
    Outputs:
      - None.
    """

    secrets, conn, cursor, driver = mysql_secrets
    conn.close.side_effect = Exception("already gone")
    secrets.close()  # must not raise


def test_mysql_secrets_blob_methods():
    """Brief: _blob / _text_from_blob coerce None/str/bytes.

    Inputs:
      - None.
    Outputs:
      - None.
    """

    assert MySqlSecrets._blob("hello") == b"hello"
    assert MySqlSecrets._blob(b"hello") == b"hello"
    assert MySqlSecrets._blob(bytearray(b"bye")) == b"bye"
    assert MySqlSecrets._blob(memoryview(b"mv")) == b"mv"
    assert MySqlSecrets._blob(None) is None

    assert MySqlSecrets._text_from_blob(b"hello") == "hello"
    assert MySqlSecrets._text_from_blob("hello") == "hello"
    assert MySqlSecrets._text_from_blob(bytearray(b"bye")) == "bye"
    assert MySqlSecrets._text_from_blob(memoryview(b"mv")) == "mv"
    assert MySqlSecrets._text_from_blob(None) is None
    # Invalid UTF-8 falls back to replace rather than raising.
    assert MySqlSecrets._text_from_blob(bytes([0xFF])) == "\ufffd"


def test_mysql_secrets_ph_helper(mysql_secrets):
    """Brief: _ph builds placeholder lists with a floor of one.

    Inputs:
      - n = 0, 1 and 3 on a format-style store.
    Outputs:
      - None.
    """

    secrets, conn, cursor, driver = mysql_secrets
    assert secrets._ph(0) == "%s"
    assert secrets._ph(1) == "%s"
    assert secrets._ph(3) == "%s, %s, %s"


# --- TLS block tests (foghorn.plugins.mysql_tls integration) ---


def _init_with_tls_config(monkeypatch, *, tls=None, connect_kwargs=None):
    """Brief: Build MySqlSecrets against a fake driver, capturing connect kwargs.

    Inputs:
      - monkeypatch: pytest fixture used to patch the driver import.
      - tls: Optional tls config block passed through to the backend.
      - connect_kwargs: Optional additional connect kwargs.

    Outputs:
      - (secrets, driver, conn): store instance and fake driver/connection.
    """

    conn = MagicMock()
    cursor = MagicMock()
    conn.cursor.return_value = cursor
    driver = MagicMock()
    driver.connect.return_value = conn
    monkeypatch.setattr(
        "foghorn.plugins.secrets.mysql_mariadb.import_mysql_driver",
        lambda **_kwargs: (driver, "format"),
    )
    config: dict = {
        "host": "localhost",
        "user": "testuser",
        "password": "testpassword",
        "database": "testdb",
        "table": "test_secrets",
        # Default to explicit plaintext opt-out for unit tests without PEM fixtures.
        "tls": {"allow_insecure": True},
    }
    if connect_kwargs is not None:
        config["connect_kwargs"] = connect_kwargs
    if tls is not None:
        config["tls"] = tls
    secrets = MySqlSecrets(**config)
    return secrets, driver, conn


def _tls_files(tmp_path) -> dict:
    """Brief: Create dummy TLS files and return them as a tls config block.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - dict: tls block with ca_file/cert_file/key_file paths (inert content;
        the backend only checks existence/readability).
    """

    ca = tmp_path / "ca.pem"
    ca.write_text("dummy CA bundle\n")
    cert = tmp_path / "client.pem"
    cert.write_text("dummy client certificate\n")
    key = tmp_path / "client-key.pem"
    key.write_text("dummy client key\n")
    return {"ca_file": str(ca), "cert_file": str(cert), "key_file": str(key)}


def test_mysql_secrets_tls_passes_driver_kwargs(monkeypatch, tmp_path) -> None:
    """Brief: A tls block translates to ssl_* driver connect kwargs.

    Inputs:
      - tls block with ca_file/cert_file/key_file.

    Outputs:
      - None; asserts driver.connect received ssl_ca/ssl_cert/ssl_key and
        ssl_verify_cert=True.
    """

    files = _tls_files(tmp_path)
    _secrets, driver, _conn = _init_with_tls_config(monkeypatch, tls=files)
    kwargs = driver.connect.call_args.kwargs
    assert kwargs["ssl_ca"] == files["ca_file"]
    assert kwargs["ssl_cert"] == files["cert_file"]
    assert kwargs["ssl_key"] == files["key_file"]
    assert kwargs["ssl_verify_cert"] is True


def test_mysql_secrets_tls_verify_false(monkeypatch, tmp_path) -> None:
    """Brief: tls.verify=false disables certificate verification.

    Inputs:
      - tls block with verify=False.

    Outputs:
      - None; asserts ssl_verify_cert=False reached the driver.
    """

    files = _tls_files(tmp_path)
    files["verify"] = False
    _secrets, driver, _conn = _init_with_tls_config(monkeypatch, tls=files)
    assert driver.connect.call_args.kwargs["ssl_verify_cert"] is False


def test_mysql_secrets_warn_without_tls(monkeypatch, caplog) -> None:
    """Brief: WARN is logged when tls.allow_insecure permits plaintext.

    Inputs:
      - tls.allow_insecure true (default helper path).

    Outputs:
      - None; asserts a WARNING record mentioning 'without TLS'.
    """

    with caplog.at_level(
        logging.WARNING, logger="foghorn.plugins.secrets.mysql_mariadb"
    ):
        _init_with_tls_config(monkeypatch, tls={"allow_insecure": True})

    assert any(
        r.levelno == logging.WARNING
        and "without TLS" in r.getMessage()
        and "allow_insecure" in r.getMessage()
        for r in caplog.records
    )


def test_mysql_secrets_missing_tls_raises(monkeypatch) -> None:
    """Brief: Missing tls block fails closed.

    Inputs:
      - Explicit tls=None after helper default removed.

    Outputs:
      - None; asserts ValueError.
    """

    with pytest.raises(ValueError, match="tls is required"):
        # Bypass helper default by constructing config without tls.
        conn = MagicMock()
        cursor = MagicMock()
        conn.cursor.return_value = cursor
        driver = MagicMock()
        driver.connect.return_value = conn
        monkeypatch.setattr(
            "foghorn.plugins.secrets.mysql_mariadb.import_mysql_driver",
            lambda **_kwargs: (driver, "format"),
        )
        MySqlSecrets(
            host="localhost",
            user="u",
            password="p",
            database="db",
            table="t",
        )


def test_mysql_secrets_info_with_tls(monkeypatch, tmp_path, caplog) -> None:
    """Brief: INFO is logged after connect when TLS is enabled; no WARN.

    Inputs:
      - tls block with CA and client cert/key.

    Outputs:
      - None; asserts an INFO 'TLS enabled' record and no 'without TLS' WARN.
    """

    files = _tls_files(tmp_path)
    with caplog.at_level(
        logging.INFO, logger="foghorn.plugins.secrets.mysql_mariadb"
    ):
        _init_with_tls_config(monkeypatch, tls=files)

    assert any(
        r.levelno == logging.INFO and "TLS enabled" in r.getMessage()
        for r in caplog.records
    )
    assert not any(
        r.levelno == logging.WARNING and "without TLS" in r.getMessage()
        for r in caplog.records
    )


def test_mysql_secrets_tls_cert_without_key_raises(monkeypatch, tmp_path) -> None:
    """Brief: cert_file without key_file raises with both names in the error.

    Inputs:
      - tls block missing key_file.

    Outputs:
      - None; asserts ValueError.
    """

    files = _tls_files(tmp_path)
    files.pop("key_file")
    with pytest.raises(ValueError, match=r"cert_file.*key_file"):
        _init_with_tls_config(monkeypatch, tls=files)


def test_mysql_secrets_tls_unknown_option_raises(monkeypatch, tmp_path) -> None:
    """Brief: Unknown tls keys raise instead of being silently dropped.

    Inputs:
      - tls block with an extra key.

    Outputs:
      - None; asserts ValueError.
    """

    files = _tls_files(tmp_path)
    files["server_name"] = "db.example"
    with pytest.raises(ValueError, match="unknown tls option"):
        _init_with_tls_config(monkeypatch, tls=files)


def test_mysql_secrets_tls_empty_block_raises(monkeypatch) -> None:
    """Brief: An empty tls block is a config mistake and raises.

    Inputs:
      - Empty tls mapping.

    Outputs:
      - None; asserts ValueError.
    """

    with pytest.raises(ValueError, match="tls block is empty"):
        _init_with_tls_config(monkeypatch, tls={})


def test_mysql_secrets_tls_non_mapping_raises(monkeypatch) -> None:
    """Brief: A non-mapping tls value raises with the allowed keys named.

    Inputs:
      - tls set to a string.

    Outputs:
      - None; asserts ValueError.
    """

    with pytest.raises(ValueError, match="tls must be a mapping"):
        _init_with_tls_config(monkeypatch, tls="yes")


def test_mysql_secrets_tls_precedence_over_connect_kwargs(
    monkeypatch, tmp_path
) -> None:
    """Brief: Explicit tls fields win over conflicting connect_kwargs entries.

    Inputs:
      - connect_kwargs with ssl_ca plus a tls block with its own ca_file.

    Outputs:
      - None; asserts the tls ca_file overrode connect_kwargs and unrelated
        connect_kwargs survive.
    """

    files = _tls_files(tmp_path)
    _secrets, driver, _conn = _init_with_tls_config(
        monkeypatch,
        connect_kwargs={"ssl_ca": "ignored.pem", "autocommit": True},
        tls=files,
    )
    kwargs = driver.connect.call_args.kwargs
    assert kwargs["ssl_ca"] == files["ca_file"]
    assert kwargs["autocommit"] is True


def test_mysql_secrets_connection_security():
    """Brief: connection_security reflects the configured tls block.

    Inputs:
      - Config with and without a tls block.

    Outputs:
      - None; asserts "encrypted" with a tls block, "plaintext" without.
    """

    assert MySqlSecrets.connection_security({"tls": {"verify": True}}) == "encrypted"
    assert MySqlSecrets.connection_security({}) == "plaintext"


def test_mysql_secrets_tls_verify_identity_opt_in(monkeypatch, tmp_path) -> None:
    """Brief: verify_identity=true maps to ssl_verify_identity when opted in.

    Inputs:
      - tls block with verify_identity true.

    Outputs:
      - None; asserts ssl_verify_identity=True reached the driver.
    """

    files = _tls_files(tmp_path)
    files["verify_identity"] = True
    _secrets, driver, _conn = _init_with_tls_config(monkeypatch, tls=files)
    kwargs = driver.connect.call_args.kwargs
    assert kwargs["ssl_verify_identity"] is True
    assert kwargs["ssl_verify_cert"] is True


def test_mysql_secrets_tls_allow_insecure_with_material_keeps_ssl_kwargs(
    monkeypatch, tmp_path
) -> None:
    """Brief: allow_insecure alongside TLS material still passes ssl kwargs.

    Inputs:
      - tls block with allow_insecure true and CA/cert material.

    Outputs:
      - None; asserts configured material wins over the plaintext opt-out.
    """

    files = _tls_files(tmp_path)
    files["allow_insecure"] = True
    _secrets, driver, _conn = _init_with_tls_config(monkeypatch, tls=files)
    kwargs = driver.connect.call_args.kwargs
    assert kwargs["ssl_ca"] == files["ca_file"]
    assert kwargs["ssl_cert"] == files["cert_file"]
    assert kwargs["ssl_key"] == files["key_file"]
    assert kwargs["ssl_verify_cert"] is True


def test_mysql_secrets_tls_allow_insecure_non_bool_raises(
    monkeypatch, tmp_path
) -> None:
    """Brief: A non-boolean allow_insecure raises instead of coercing.

    Inputs:
      - tls block with allow_insecure set to a string.

    Outputs:
      - None; asserts ValueError.
    """

    files = _tls_files(tmp_path)
    files["allow_insecure"] = "yes"
    with pytest.raises(ValueError, match=r"tls\.allow_insecure must be true or false"):
        _init_with_tls_config(monkeypatch, tls=files)


def test_mysql_secrets_tls_verify_identity_non_bool_raises(
    monkeypatch, tmp_path
) -> None:
    """Brief: A non-boolean verify_identity raises instead of coercing.

    Inputs:
      - tls block with verify_identity set to an int.

    Outputs:
      - None; asserts ValueError.
    """

    files = _tls_files(tmp_path)
    files["verify_identity"] = 1
    with pytest.raises(ValueError, match=r"tls\.verify_identity must be true or false"):
        _init_with_tls_config(monkeypatch, tls=files)
