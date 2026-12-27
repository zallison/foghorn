"""Brief: Tests for scripts/migrate_query_log_postgresql.py.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SCRIPT = _REPO_ROOT / "scripts" / "migrate_query_log_postgresql.py"

# Columns a pre-upgrade query_log table carries (no latency_ms/server_id).
_PRE_UPGRADE_COLUMNS = (
    "id",
    "ts",
    "client_ip",
    "name",
    "qtype",
    "upstream_id",
    "rcode",
    "status",
    "error",
    "first",
    "result_json",
)

# Columns the current query_log schema carries; mirrors the backend's
# CREATE TABLE in foghorn.plugins.querylog.postgresql.
_CURRENT_COLUMNS = _PRE_UPGRADE_COLUMNS + (
    "latency_ms",
    "server_id",
    "listener_id",
    "protocol",
)


def _load_script_module():
    """Brief: Load the migration script as a module.

    Inputs:
      - None

    Outputs:
      - Loaded module object exposing migrate_connection().
    """

    spec = importlib.util.spec_from_file_location(
        "migrate_query_log_postgresql", _SCRIPT
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _StubCursor:
    """Brief: Cursor answering the script's information_schema/ALTER subset.

    Inputs:
      - conn: owning _StubConn instance.

    Outputs:
      - Cursor with execute(), fetchone() and iteration over result rows.
    """

    def __init__(self, conn: "_StubConn") -> None:
        self._conn = conn
        self._rows: list[tuple[Any, ...]] = []

    def execute(self, sql: str, params: Any = None) -> None:
        """Brief: Route the statement to the matching fake handler.

        Inputs:
          - sql: SQL statement text.
          - params: ignored bind parameters.

        Outputs:
          - None; row buffer reflects table presence, columns or ALTERs.
        """

        s = " ".join(sql.split()).lower()
        self._rows = []
        if "information_schema.tables" in s:
            self._rows = [(1 if self._conn.table_exists else 0,)]
        elif "information_schema.columns" in s:
            self._rows = [(col,) for col in self._conn.columns]
        elif s.startswith("alter table"):
            # "alter table query_log add column <name> <decl...>"
            name = s.split("add column", 1)[1].split()[0]
            self._conn.columns.append(name)
            self._conn.alters.append(name)

    def fetchone(self) -> tuple[Any, ...] | None:
        """Brief: Return the first buffered row, if any.

        Inputs:
          - None

        Outputs:
          - First row tuple or None.
        """

        return self._rows[0] if self._rows else None

    def __iter__(self):
        """Iterate over buffered rows for ``for row in cursor`` usages."""

        return iter(self._rows)

    def close(self) -> None:
        """Brief: No-op cursor close.

        Inputs:
          - None

        Outputs:
          - None
        """


class _StubConn:
    """Brief: Connection stub recording ALTERs and commits.

    Inputs:
      - columns: live column list, mutated by ALTERs.
      - table_exists: whether information_schema lists query_log.

    Outputs:
      - Connection with cursor(), commit() and close() methods.
    """

    def __init__(self, columns: list[str], table_exists: bool = True) -> None:
        self.columns = columns
        self.table_exists = table_exists
        self.alters: list[str] = []
        self.commits = 0
        self.closed = False

    def cursor(self) -> _StubCursor:
        """Brief: Return a cursor bound to this connection.

        Inputs:
          - None

        Outputs:
          - _StubCursor instance.
        """

        return _StubCursor(self)

    def commit(self) -> None:
        """Brief: Count commits made by the migration.

        Inputs:
          - None

        Outputs:
          - None
        """

        self.commits += 1

    def close(self) -> None:
        """Brief: Record connection close.

        Inputs:
          - None

        Outputs:
          - None
        """

        self.closed = True


def test_migrate_adds_missing_columns() -> None:
    """Brief: Migration adds latency_ms, server_id, listener_id and protocol to a stale table.

    Inputs:
      - None

    Outputs:
      - None; asserts exit 0, all four ALTERs issued, columns added, one commit.
    """

    mod = _load_script_module()
    conn = _StubConn(list(_PRE_UPGRADE_COLUMNS))

    assert mod.migrate_connection(conn) == 0
    assert conn.alters == ["latency_ms", "server_id", "listener_id", "protocol"]
    assert "latency_ms" in conn.columns
    assert "server_id" in conn.columns
    assert "listener_id" in conn.columns
    assert "protocol" in conn.columns
    assert conn.commits == 1


def test_migrate_is_idempotent() -> None:
    """Brief: Re-running on a current schema is a no-op success.

    Inputs:
      - None

    Outputs:
      - None; asserts exit 0 without ALTERs on an already-current table.
    """

    mod = _load_script_module()
    conn = _StubConn(list(_CURRENT_COLUMNS))

    assert mod.migrate_connection(conn) == 0
    assert conn.alters == []
    assert conn.commits == 0


def test_migrate_dry_run_does_not_modify() -> None:
    """Brief: dry-run reports missing columns without ALTERing.

    Inputs:
      - None

    Outputs:
      - None; asserts exit 0, no ALTERs, columns unchanged.
    """

    mod = _load_script_module()
    conn = _StubConn(list(_PRE_UPGRADE_COLUMNS))

    assert mod.migrate_connection(conn, dry_run=True) == 0
    assert conn.alters == []
    assert conn.columns == list(_PRE_UPGRADE_COLUMNS)
    assert conn.commits == 0


def test_migrate_without_query_log_table_fails() -> None:
    """Brief: A database without query_log exits 1.

    Inputs:
      - None

    Outputs:
      - None; asserts exit code 1 when the table is absent.
    """

    mod = _load_script_module()
    conn = _StubConn([], table_exists=False)

    assert mod.migrate_connection(conn) == 1
