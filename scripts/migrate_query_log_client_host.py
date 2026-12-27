#!/usr/bin/env python3
"""Brief: Upgrade a foghorn stats SQLite query_log table to the current schema.

Idempotent offline schema upgrade for deployments whose stats database
predates the latency_ms, client_host, server_id, listener_id and protocol
query-log columns. Detects the live schema via sqlite_master / PRAGMA
table_info (sqlite's equivalent of information_schema) and only issues
ALTER TABLE for columns that are missing. Covers both the sqlite query-log
plugin backend (SqliteStatsStore) and the legacy StatsSQLiteStore, which
share the query_log table. Run with foghorn stopped; the backends fail
closed with a QueryLogSchemaError until this migration has run.

Usage:
    scripts/migrate_query_log_client_host.py --dry-run path/to/stats.db
    scripts/migrate_query_log_client_host.py path/to/stats.db
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import sys

# Columns the current query_log schema carries beyond the pre-upgrade
# baseline, in the order they are added. Mirrored by the backend validation
# in foghorn.plugins.querylog.sqlite and foghorn.stats.sqlite_store.
ADDED_COLUMNS: tuple[tuple[str, str], ...] = (
    ("latency_ms", "REAL"),
    ("client_host", "TEXT"),
    ("server_id", "TEXT"),
    ("listener_id", "TEXT"),
    ("protocol", "TEXT"),
)


def _query_log_tables(conn: sqlite3.Connection) -> set[str]:
    """Brief: Return the table names present in the database.

    Inputs:
      - conn: Open sqlite connection to the stats database.

    Outputs:
      - Set of table name strings.
    """

    return {
        str(row[0])
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }


def _query_log_columns(conn: sqlite3.Connection) -> set[str]:
    """Brief: Return the query_log column names.

    Inputs:
      - conn: Open sqlite connection to the stats database.

    Outputs:
      - Set of column name strings; empty when the table is absent.
    """

    return {
        str(row[1]) for row in conn.execute("PRAGMA table_info(query_log)").fetchall()
    }


def migrate(db_path: str, *, dry_run: bool = False) -> int:
    """Brief: Add missing query_log columns to a stats database.

    Inputs:
      - db_path: Path to the stats sqlite database (must already exist).
      - dry_run: When True, report what would change without modifying.

    Outputs:
      - Exit code: 0 on success/already-migrated/dry-run report, 1 on error.
    """

    if not os.path.isfile(db_path):
        print(f"error: no such database file: {db_path}", file=sys.stderr)
        return 1

    conn = sqlite3.connect(db_path)
    try:
        if "query_log" not in _query_log_tables(conn):
            print(f"error: no query_log table in {db_path}", file=sys.stderr)
            return 1

        cols = _query_log_columns(conn)
        missing = [(name, decl) for name, decl in ADDED_COLUMNS if name not in cols]
        if not missing:
            print(f"OK: query_log schema already current in {db_path}")
            return 0

        if dry_run:
            for name, decl in missing:
                print(f"would add: {name} {decl} to query_log in {db_path}")
            return 0

        for name, decl in missing:
            conn.execute(f"ALTER TABLE query_log ADD COLUMN {name} {decl}")
        conn.commit()
        for name, decl in missing:
            print(f"migrated: added {name} {decl} to query_log in {db_path}")
        return 0
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Upgrade the foghorn stats query_log table to the current schema "
            "(adds latency_ms, client_host, server_id, listener_id, protocol "
            "when missing; idempotent; run with foghorn stopped)."
        )
    )
    parser.add_argument("db_path", help="path to the stats sqlite database")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="report what would change without modifying the database",
    )
    args = parser.parse_args()
    return migrate(args.db_path, dry_run=bool(args.dry_run))


if __name__ == "__main__":
    raise SystemExit(main())
