"""Brief: Additional coverage tests for the API request audit logger.

Inputs:
  - None; SQLite temp databases and monkeypatched helpers.

Outputs:
  - None; assertions on redaction, config parsing, schema upgrade,
    retention pruning and log_event guard paths.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from foghorn.servers.webserver import api_request_audit as audit


def _insert_row(conn: sqlite3.Connection, created_at_ts: float) -> None:
    """Brief: Insert one raw audit row bypassing log_event.

    Inputs:
      - conn: Open SQLite connection with the audit schema.
      - created_at_ts: Epoch timestamp for the row.

    Outputs:
      - None; the row is inserted but not committed.
    """

    conn.execute(
        """
        INSERT INTO api_request_audit (
          created_at, created_at_ts, method, path, query_json,
          headers_json, body_json, status_code, duration_ms, client_ip,
          error_text
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "2026-01-01T00:00:00+00:00",
            created_at_ts,
            "GET",
            "/api/x",
            "{}",
            "{}",
            None,
            200,
            1.0,
            "127.0.0.1",
            None,
        ),
    )


def _row_count(conn: sqlite3.Connection) -> int:
    """Brief: Count rows in the audit table.

    Inputs:
      - conn: Open SQLite connection.

    Outputs:
      - int row count.
    """

    return int(conn.execute("SELECT COUNT(*) FROM api_request_audit").fetchone()[0])


def test_redact_sensitive_list_and_tuple() -> None:
    """Brief: Lists and tuples under non-sensitive keys are recursed into.

    Inputs:
      - None; nested dict/list/tuple payload.

    Outputs:
      - None; asserts inner secrets redacted and tuple flattened.
    """

    out = audit.redact_sensitive({"data": [{"password": "s3cret"}, ("token", "ok")]})
    assert out["data"][0]["password"].startswith("[REDACTED:sha256:")
    assert out["data"][1] == ["token", "ok"]


def test_resolve_db_path_relative_variants(tmp_path: Path) -> None:
    """Brief: Relative db_path resolves against config dir or CWD.

    Inputs:
      - tmp_path: Fixture dir used as the config file directory.

    Outputs:
      - None; asserts both resolution branches.
    """

    web_cfg = {"api_request_audit": {"db_path": "rel/audit.sqlite3"}}
    p = audit._resolve_db_path(web_cfg, str(tmp_path / "foghorn.yaml"))
    assert p == (tmp_path / "rel" / "audit.sqlite3").resolve()

    p2 = audit._resolve_db_path(web_cfg, None)
    assert p2 == (Path.cwd() / "rel" / "audit.sqlite3").resolve()


def test_from_web_cfg_disabled() -> None:
    """Brief: A disabled audit section yields an inert logger.

    Inputs:
      - None; web config with enabled=False.

    Outputs:
      - None; asserts disabled flag and absent db_path.
    """

    lg = audit.ApiRequestAuditLogger.from_web_cfg({"api_request_audit": {"enabled": False}})
    assert lg.enabled is False
    assert lg.db_path is None


def test_from_web_cfg_bad_retention_values(tmp_path: Path) -> None:
    """Brief: Unparseable retention options fall back to defaults.

    Inputs:
      - tmp_path: Fixture dir for an explicit db_path.

    Outputs:
      - None; asserts defaults survive every failed parse.
    """

    cfg = {
        "api_request_audit": {
            "db_path": str(tmp_path / "audit.sqlite3"),
            "retention_max_records": "abc",
            "retention_max_age_seconds": "xyz",
            "retention_max_db_bytes": "bad",
            "retention_prune_every_n_inserts": "oops",
        }
    }
    lg = audit.ApiRequestAuditLogger.from_web_cfg(cfg, config_path=str(tmp_path / "foghorn.yaml"))
    assert lg.retention_max_records == audit._DEFAULT_AUDIT_RETENTION_MAX_RECORDS
    assert lg.retention_max_age_seconds is None
    assert lg.retention_max_db_bytes == audit._DEFAULT_AUDIT_RETENTION_MAX_DB_BYTES
    assert (
        lg.retention_prune_every_n_inserts == audit._DEFAULT_AUDIT_RETENTION_PRUNE_EVERY_N_INSERTS
    )


def test_ensure_schema_upgrades_legacy_control_table(tmp_path: Path) -> None:
    """Brief: A control table without created_at gains the column.

    Inputs:
      - tmp_path: Fixture dir for the SQLite database.

    Outputs:
      - None; asserts created_at exists after schema setup.
    """

    db = tmp_path / "audit.sqlite3"
    conn = sqlite3.connect(str(db))
    try:
        conn.execute(
            "CREATE TABLE api_request_audit_control "
            "(key TEXT PRIMARY KEY, value INTEGER NOT NULL)"
        )
        lg = audit.ApiRequestAuditLogger(enabled=True, db_path=db)
        lg._ensure_schema(conn)
        cols = {str(row[1]) for row in conn.execute("PRAGMA table_info(api_request_audit_control)")}
        assert "created_at" in cols
    finally:
        conn.close()


def test_audit_db_size_variants(tmp_path: Path) -> None:
    """Brief: Size probe handles a missing path and missing sidecars.

    Inputs:
      - tmp_path: Fixture dir with one plain database file.

    Outputs:
      - None; asserts zero for no path and the file size otherwise.
    """

    lg_none = audit.ApiRequestAuditLogger(enabled=True, db_path=None)
    assert lg_none._audit_db_size_bytes() == 0

    db = tmp_path / "audit.sqlite3"
    db.write_bytes(b"x" * 10)
    lg = audit.ApiRequestAuditLogger(enabled=True, db_path=db)
    assert lg._audit_db_size_bytes() == 10


def test_retention_prune_disabled_and_age(tmp_path: Path) -> None:
    """Brief: Prune no-ops without policy and deletes aged rows.

    Inputs:
      - tmp_path: Fixture dir for the SQLite database.

    Outputs:
      - None; asserts row counts before and after age pruning.
    """

    db = tmp_path / "audit.sqlite3"
    conn = sqlite3.connect(str(db))
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        lg_none = audit.ApiRequestAuditLogger(enabled=True, db_path=db)
        lg_none._ensure_schema(conn)
        _insert_row(conn, 100.0)
        conn.commit()
        lg_none._apply_retention_prune(conn, now_ts=1000.0)
        assert _row_count(conn) == 1

        lg_age = audit.ApiRequestAuditLogger(
            enabled=True, db_path=db, retention_max_age_seconds=500.0
        )
        _insert_row(conn, 1000.0)
        conn.commit()
        lg_age._apply_retention_prune(conn, now_ts=1000.0)
        assert _row_count(conn) == 1
    finally:
        conn.close()


def test_retention_prune_db_bytes_cap(tmp_path: Path) -> None:
    """Brief: The size-cap loop deletes rows until the table empties.

    Inputs:
      - tmp_path: Fixture dir for the SQLite database.

    Outputs:
      - None; asserts every row was pruned.
    """

    db = tmp_path / "audit.sqlite3"
    lg = audit.ApiRequestAuditLogger(
        enabled=True,
        db_path=db,
        retention_max_records=None,
        retention_max_age_seconds=None,
        retention_max_db_bytes=1,
    )
    conn = sqlite3.connect(str(db))
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        lg._ensure_schema(conn)
        _insert_row(conn, 100.0)
        _insert_row(conn, 200.0)
        conn.commit()
        lg._apply_retention_prune(conn, now_ts=1000.0)
        assert _row_count(conn) == 0
    finally:
        conn.close()


def test_retention_prune_checkpoint_failures(tmp_path: Path) -> None:
    """Brief: Failing WAL checkpoints are logged and pruning continues.

    Inputs:
      - tmp_path: Fixture dir for the SQLite database.

    Outputs:
      - None; asserts row-count pruning and byte-cap pruning both ran.
    """

    db = tmp_path / "audit.sqlite3"
    lg = audit.ApiRequestAuditLogger(
        enabled=True,
        db_path=db,
        retention_max_records=1,
        retention_max_age_seconds=None,
        retention_max_db_bytes=1,
    )
    conn = sqlite3.connect(str(db))
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        lg._ensure_schema(conn)
        _insert_row(conn, 100.0)
        _insert_row(conn, 200.0)
        conn.commit()

        class _CheckpointFailingConn:
            """Brief: Connection wrapper raising on wal_checkpoint statements.

            Inputs:
              - inner: Real SQLite connection.

            Outputs:
              - Connection-like object forwarding non-checkpoint SQL.
            """

            def __init__(self, inner: sqlite3.Connection) -> None:
                self._inner = inner

            def execute(self, sql: str, *args: object) -> object:
                """Brief: Run SQL, raising for WAL checkpoint statements.

                Inputs:
                  - sql: SQL statement text.
                  - *args: Statement parameters.

                Outputs:
                  - Cursor for real statements; raises for checkpoints.
                """

                if "wal_checkpoint" in sql:
                    raise sqlite3.OperationalError("checkpoint failed")
                return self._inner.execute(sql, *args)

            def commit(self) -> None:
                """Brief: Forward commit to the inner connection.

                Inputs:
                  - None.

                Outputs:
                  - None; the prune deletes are committed before checkpointing.
                """

                self._inner.commit()

        lg._apply_retention_prune(_CheckpointFailingConn(conn), now_ts=1000.0)
        assert _row_count(conn) == 0
    finally:
        conn.close()


def test_log_event_disabled_or_no_db(tmp_path: Path) -> None:
    """Brief: log_event returns early when disabled or without a db_path.

    Inputs:
      - tmp_path: Fixture dir (unused by the early returns).

    Outputs:
      - None; asserts no exception and no database file created.
    """

    lg = audit.ApiRequestAuditLogger(enabled=False, db_path=tmp_path / "a.sqlite3")
    lg.log_event(
        method="GET",
        path="/api/x",
        query=None,
        headers=None,
        body=None,
        status_code=200,
        duration_ms=1.0,
        client_ip=None,
    )
    lg2 = audit.ApiRequestAuditLogger(enabled=True, db_path=None)
    lg2.log_event(
        method="GET",
        path="/api/x",
        query=None,
        headers=None,
        body=None,
        status_code=200,
        duration_ms=1.0,
        client_ip=None,
    )
    assert not (tmp_path / "a.sqlite3").exists()


def test_log_event_mkdir_failure(tmp_path: Path) -> None:
    """Brief: A blocked parent directory skips the audit event.

    Inputs:
      - tmp_path: Fixture dir where the parent path is a plain file.

    Outputs:
      - None; asserts log_event swallows the mkdir failure.
    """

    blocker = tmp_path / "blocker"
    blocker.write_text("not a dir", encoding="utf-8")
    lg = audit.ApiRequestAuditLogger(enabled=True, db_path=blocker / "audit.sqlite3")
    lg.log_event(
        method="GET",
        path="/api/x",
        query=None,
        headers=None,
        body=None,
        status_code=200,
        duration_ms=1.0,
        client_ip=None,
    )


def test_log_event_skips_when_db_at_cap(tmp_path: Path) -> None:
    """Brief: A database already at the size cap skips the insert.

    Inputs:
      - tmp_path: Fixture dir for the SQLite database.

    Outputs:
      - None; asserts no row was inserted.
    """

    db = tmp_path / "audit.sqlite3"
    lg = audit.ApiRequestAuditLogger(
        enabled=True,
        db_path=db,
        retention_max_records=None,
        retention_max_age_seconds=None,
        retention_max_db_bytes=1,
    )
    lg.log_event(
        method="GET",
        path="/api/x",
        query=None,
        headers=None,
        body=None,
        status_code=200,
        duration_ms=1.0,
        client_ip="127.0.0.1",
    )
    conn = sqlite3.connect(str(db))
    try:
        assert _row_count(conn) == 0
    finally:
        conn.close()


def test_log_event_connect_failure(monkeypatch, tmp_path: Path) -> None:
    """Brief: A SQLite connect failure is logged and swallowed.

    Inputs:
      - monkeypatch: Makes sqlite3.connect raise.
      - tmp_path: Fixture dir for the database path.

    Outputs:
      - None; asserts log_event does not raise.
    """

    lg = audit.ApiRequestAuditLogger(enabled=True, db_path=tmp_path / "audit.sqlite3")

    def _boom(*args: object, **kwargs: object) -> object:
        raise sqlite3.OperationalError("no db")

    monkeypatch.setattr(audit.sqlite3, "connect", _boom)
    lg.log_event(
        method="GET",
        path="/api/x",
        query=None,
        headers=None,
        body=None,
        status_code=200,
        duration_ms=1.0,
        client_ip=None,
    )


def test_from_web_cfg_without_db_path_or_config_path_disables(caplog) -> None:
    """Brief: Enabled audit without db_path or config_path fails closed.

    Inputs:
      - caplog: Captures the disable warning.

    Outputs:
      - None; asserts a disabled logger and a warning naming the
        server.http.api_request_audit.db_path key.
    """

    with caplog.at_level("WARNING", logger="foghorn.webserver"):
        lg = audit.ApiRequestAuditLogger.from_web_cfg({})

    assert lg.enabled is False
    assert lg.db_path is None
    assert any(
        "server.http.api_request_audit.db_path" in rec.getMessage() for rec in caplog.records
    )


def test_from_web_cfg_default_db_path_sits_next_to_config(tmp_path: Path) -> None:
    """Brief: The default audit DB resolves next to the config file.

    Inputs:
      - tmp_path: Fixture dir standing in for the config directory.

    Outputs:
      - None; asserts the enabled logger's db_path is under tmp_path.
    """

    lg = audit.ApiRequestAuditLogger.from_web_cfg({}, config_path=str(tmp_path / "foghorn.yaml"))
    assert lg.enabled is True
    assert lg.db_path == (tmp_path / "api-request-audit.sqlite3").resolve()


def test_log_event_chmods_fresh_db_to_owner_only(tmp_path: Path) -> None:
    """Brief: A freshly created audit DB is restricted to owner-only mode.

    Inputs:
      - tmp_path: Fixture dir for the SQLite database.

    Outputs:
      - None; asserts the db file mode bits are 0600 after first write.
    """

    db = tmp_path / "audit.sqlite3"
    lg = audit.ApiRequestAuditLogger(enabled=True, db_path=db)
    lg.log_event(
        method="GET",
        path="/api/v1/health",
        query={},
        headers={},
        body=None,
        status_code=200,
        duration_ms=1.0,
        client_ip="127.0.0.1",
    )

    assert db.exists()
    assert db.stat().st_mode & 0o777 == 0o600


def test_log_event_leaves_existing_db_mode_untouched(tmp_path: Path) -> None:
    """Brief: Pre-existing audit DBs keep their permissions (no chmod churn).

    Inputs:
      - tmp_path: Fixture dir with a pre-created 0640 database file.

    Outputs:
      - None; asserts the mode stays 0640 after logging.
    """

    db = tmp_path / "audit.sqlite3"
    db.write_bytes(b"")
    db.chmod(0o640)
    lg = audit.ApiRequestAuditLogger(enabled=True, db_path=db)
    lg.log_event(
        method="GET",
        path="/api/v1/health",
        query={},
        headers={},
        body=None,
        status_code=200,
        duration_ms=1.0,
        client_ip="127.0.0.1",
    )

    assert db.stat().st_mode & 0o777 == 0o640


def test_log_event_redacts_raw_yaml_body_secrets(tmp_path: Path) -> None:
    """Brief: raw_yaml request bodies have sensitive YAML values redacted.

    Inputs:
      - tmp_path: Fixture dir for the SQLite database.

    Outputs:
      - None; asserts the secret token value never lands in body_json while
        non-sensitive YAML structure is preserved.
    """

    db = tmp_path / "audit.sqlite3"
    lg = audit.ApiRequestAuditLogger(enabled=True, db_path=db)
    lg.log_event(
        method="POST",
        path="/api/v1/config/save",
        query={},
        headers={},
        body={
            "raw_yaml": (
                "server:\n" "  http:\n" "    auth:\n" "      token: hunter2\n" "  listen: {}\n"
            )
        },
        status_code=200,
        duration_ms=1.0,
        client_ip="127.0.0.1",
    )

    conn = sqlite3.connect(str(db))
    try:
        body_json = conn.execute("SELECT body_json FROM api_request_audit").fetchone()[0]
    finally:
        conn.close()

    assert body_json is not None
    assert "hunter2" not in str(body_json)
    assert "[REDACTED:sha256:" in str(body_json)
    assert "listen: {}" in str(body_json)


def test_redact_yaml_text_block_scalar_and_list_items() -> None:
    """Brief: Block scalars under sensitive keys and list items are redacted.

    Inputs:
      - None; raw YAML text samples.

    Outputs:
      - None; asserts secrets are removed in both forms and non-sensitive
        lines keep their shape.
    """

    text = (
        "secrets:\n"
        "  private_key: |\n"
        "    -----BEGIN SECRET-----\n"
        "    topsecret\n"
        "keys:\n"
        "  - api_key: abc123\n"
        "  - name: ok\n"
    )
    out = audit._redact_yaml_text(text)

    assert "topsecret" not in out
    assert "abc123" not in out
    assert "[REDACTED:sha256:" in out
    assert "- name: ok" in out


def test_redact_sensitive_raw_yaml_key() -> None:
    """Brief: The raw_yaml key redacts its YAML text payload.

    Inputs:
      - None; dict body shaped like a config-save request.

    Outputs:
      - None; asserts the nested YAML secret is replaced by a digest marker
        while sibling lines survive.
    """

    out = audit.redact_sensitive({"raw_yaml": "token: hunter2\nother: keep\n"})
    assert "hunter2" not in out["raw_yaml"]
    assert "[REDACTED:sha256:" in out["raw_yaml"]
    assert "other: keep" in out["raw_yaml"]
