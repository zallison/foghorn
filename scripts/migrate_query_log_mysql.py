#!/usr/bin/env python3
"""Brief: Upgrade a foghorn stats MySQL/MariaDB query_log table to the current schema.

Idempotent offline schema upgrade for deployments whose stats database
predates the latency_ms, server_id, listener_id and protocol query-log
columns. Detects the live schema via information_schema.COLUMNS and only
issues ALTER TABLE for columns that are missing. Run with foghorn stopped;
the backend fails closed with a QueryLogSchemaError until this migration
has run.

Usage:
    scripts/migrate_query_log_mysql.py --dry-run --database foghorn_stats
    scripts/migrate_query_log_mysql.py --host db.example.com --database foghorn_stats
"""

from __future__ import annotations

import argparse
import sys

from foghorn.plugins.db_drivers import import_mysql_driver

# Columns the current query_log schema carries beyond the pre-upgrade
# baseline, in the order they are added. Mirrored by the backend validation
# in foghorn.plugins.querylog.mysql_mariadb (client_host is accepted for
# signature parity but not persisted by this backend, so it is not added).
ADDED_COLUMNS: tuple[tuple[str, str], ...] = (
    ("latency_ms", "DOUBLE NULL"),
    ("server_id", "VARCHAR(64) NULL"),
    ("listener_id", "VARCHAR(128) NULL"),
    ("protocol", "VARCHAR(16) NULL"),
)


def _table_exists(cur: object) -> bool:
    """Brief: Report whether the query_log table exists.

    Inputs:
      - cur: DB-API cursor on the stats database connection.

    Outputs:
      - bool: True when information_schema lists a query_log table.
    """

    cur.execute(
        "SELECT COUNT(*) FROM information_schema.TABLES "
        "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'query_log'"
    )
    row = cur.fetchone()
    return bool(row) and int(row[0]) > 0


def _query_log_columns(cur: object) -> set[str]:
    """Brief: Return the query_log column names.

    Inputs:
      - cur: DB-API cursor on the stats database connection.

    Outputs:
      - Set of column name strings.
    """

    cur.execute(
        "SELECT COLUMN_NAME FROM information_schema.COLUMNS "
        "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'query_log'"
    )
    return {str(row[0]) for row in cur}


def migrate_connection(conn: object, *, dry_run: bool = False) -> int:
    """Brief: Add missing query_log columns over an open connection.

    Inputs:
      - conn: DB-API connection to the stats database.
      - dry_run: When True, report what would change without modifying.

    Outputs:
      - Exit code: 0 on success/already-migrated/dry-run report, 1 on error.
    """

    cur = conn.cursor()
    try:
        if not _table_exists(cur):
            print(
                "error: no query_log table; nothing to migrate "
                "(fresh installs create the current schema)",
                file=sys.stderr,
            )
            return 1

        cols = _query_log_columns(cur)
        missing = [(name, decl) for name, decl in ADDED_COLUMNS if name not in cols]
        if not missing:
            print("OK: query_log schema already current")
            return 0

        if dry_run:
            for name, decl in missing:
                print(f"would add: {name} {decl} to query_log")
            return 0

        for name, decl in missing:
            cur.execute(f"ALTER TABLE query_log ADD COLUMN {name} {decl}")
        conn.commit()
        for name, decl in missing:
            print(f"migrated: added {name} {decl} to query_log")
        return 0
    finally:
        cur.close()


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Upgrade the foghorn stats MySQL/MariaDB query_log table to the "
            "current schema (adds latency_ms, server_id, listener_id, protocol "
            "when missing; idempotent; run with foghorn stopped)."
        )
    )
    parser.add_argument("--host", default="127.0.0.1", help="database host")
    parser.add_argument("--port", type=int, default=3306, help="database port")
    parser.add_argument("--user", default=None, help="database user")
    parser.add_argument("--password", default=None, help="database password")
    parser.add_argument("--database", default="foghorn_stats", help="database name")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="report what would change without modifying the database",
    )
    args = parser.parse_args()

    try:
        driver_mod, _param_style = import_mysql_driver(
            consumer_name="migrate_query_log_mysql"
        )
        kwargs = {
            "host": args.host,
            "port": int(args.port),
            "database": args.database,
        }
        if args.user is not None:
            kwargs["user"] = args.user
        if args.password is not None:
            kwargs["password"] = args.password
        conn = driver_mod.connect(**kwargs)
    except Exception as exc:
        print(f"error: could not connect to MySQL/MariaDB: {exc}", file=sys.stderr)
        return 1

    try:
        return migrate_connection(conn, dry_run=bool(args.dry_run))
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
