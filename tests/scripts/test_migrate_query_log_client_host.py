"""Brief: Tests for scripts/migrate_query_log_client_host.py.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import importlib.util
import sqlite3
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SCRIPT = _REPO_ROOT / "scripts" / "migrate_query_log_client_host.py"

_OLD_SCHEMA = """
    CREATE TABLE query_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts REAL NOT NULL, client_ip TEXT NOT NULL, name TEXT NOT NULL,
        qtype TEXT NOT NULL, upstream_id TEXT, rcode TEXT, status TEXT,
        error TEXT, first TEXT, result_json TEXT NOT NULL
    )
"""


def _load_script_module():
    """Brief: Load the migration script as a module.

    Inputs:
      - None

    Outputs:
      - Loaded module object exposing migrate().
    """

    spec = importlib.util.spec_from_file_location(
        "migrate_query_log_client_host", _SCRIPT
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_old_db(path: Path) -> None:
    """Brief: Create a pre-client_host query_log database with one row.

    Inputs:
      - path: Destination sqlite file path.

    Outputs:
      - None
    """

    conn = sqlite3.connect(path)
    try:
        conn.execute(_OLD_SCHEMA)
        conn.execute(
            "INSERT INTO query_log (ts, client_ip, name, qtype, result_json) "
            "VALUES (1.0, '192.168.88.30', 'lemur.zaa', 'A', '{}')"
        )
        conn.commit()
    finally:
        conn.close()


def _columns(path: Path) -> list:
    """Brief: Return query_log column names.

    Inputs:
      - path: sqlite database path.

    Outputs:
      - List of column name strings.
    """

    conn = sqlite3.connect(path)
    try:
        return [str(row[1]) for row in conn.execute("PRAGMA table_info(query_log)")]
    finally:
        conn.close()


def test_migrate_adds_missing_columns_and_preserves_rows(tmp_path: Path) -> None:
    """Brief: Migration adds all missing columns and keeps existing rows.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - Asserts exit 0, latency_ms/client_host/server_id/listener_id/protocol
        present, and the old row survives with NULLs.
    """

    mod = _load_script_module()
    db = tmp_path / "stats.db"
    _make_old_db(db)

    assert mod.migrate(str(db)) == 0
    cols = _columns(db)
    assert "latency_ms" in cols
    assert "client_host" in cols
    assert "server_id" in cols
    assert "listener_id" in cols
    assert "protocol" in cols

    conn = sqlite3.connect(db)
    try:
        row = conn.execute("SELECT client_ip, client_host FROM query_log").fetchone()
    finally:
        conn.close()
    assert row == ("192.168.88.30", None)


def test_migrate_is_idempotent(tmp_path: Path) -> None:
    """Brief: Re-running on a migrated database is a no-op success.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - Asserts a second run exits 0 without error.
    """

    mod = _load_script_module()
    db = tmp_path / "stats.db"
    _make_old_db(db)

    assert mod.migrate(str(db)) == 0
    assert mod.migrate(str(db)) == 0


def test_migrate_dry_run_does_not_modify(tmp_path: Path) -> None:
    """Brief: dry-run reports the change without touching the database.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - Asserts exit 0 and no columns are present afterwards.
    """

    mod = _load_script_module()
    db = tmp_path / "stats.db"
    _make_old_db(db)

    assert mod.migrate(str(db), dry_run=True) == 0
    cols = _columns(db)
    assert "latency_ms" not in cols
    assert "client_host" not in cols
    assert "server_id" not in cols
    assert "listener_id" not in cols
    assert "protocol" not in cols


def test_migrate_missing_file_fails(tmp_path: Path) -> None:
    """Brief: A missing database file exits 1.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - Asserts exit code 1 for a non-existent path.
    """

    mod = _load_script_module()
    assert mod.migrate(str(tmp_path / "nope.db")) == 1


def test_migrate_without_query_log_table_fails(tmp_path: Path) -> None:
    """Brief: A database without query_log exits 1.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - Asserts exit code 1 when the table is absent.
    """

    mod = _load_script_module()
    db = tmp_path / "empty.db"
    conn = sqlite3.connect(db)
    try:
        conn.execute("CREATE TABLE other (x INTEGER)")
        conn.commit()
    finally:
        conn.close()

    assert mod.migrate(str(db)) == 1
