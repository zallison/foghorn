"""Brief: Regression tests for the query-log upstream filter.

Inputs:
  - None (builder tests, in-memory sqlite, mocked cursors, stub stores).

Outputs:
  - None (pytest assertions).

Covers the ``upstream`` filter added to select_query_log across backends:
the SQL builder predicate (case-insensitive LOWER comparison, bound params,
length cap), the sqlite functional path (stored upstream_id values match
mixed-case input), PG/MySQL/Mongo pass-through wiring, and MultiStatsStore
forwarding to the primary backend.
"""

from __future__ import annotations

import json
import time
from typing import Any, List, Tuple
from unittest.mock import MagicMock

import pytest

from foghorn.plugins.querylog import MultiStatsStore
from foghorn.plugins.querylog.base import BaseStatsStore
from foghorn.plugins.querylog.sqlite import SqliteStatsStore
from foghorn.plugins.sql_safety import (
    MAX_QUERY_LOG_FILTER_LENGTH,
    build_query_log_select_where,
)

INJECTION = "1; DROP TABLE query_log--'"


# ---------------------------------------------------------------------------
# Builder-level tests
# ---------------------------------------------------------------------------


def test_builder_adds_upstream_predicate_bound_lowercased() -> None:
    """Brief: upstream filter binds a lowercased value via the LOWER predicate.

    Inputs:
      - upstream="MyUp" (mixed case) against placeholder "?".

    Outputs:
      - None; WHERE SQL contains the upstream_id_eq_lower clause and the
        bound param is lowercased so mixed-case input cannot silently miss.
    """

    where_sql, params = build_query_log_select_where(
        placeholder="?",
        qname_mode="exact",
        upstream="MyUp",
    )
    assert "LOWER(COALESCE(upstream_id, ''))" in where_sql
    assert "MyUp" in params or "myup" in params
    assert "myup" in params
    # The raw mixed-case text must never be embedded in SQL.
    assert "MyUp" not in where_sql


def test_builder_upstream_injection_stays_in_params() -> None:
    """Brief: Injection payloads in upstream are bound, never embedded in SQL.

    Inputs:
      - upstream containing a DROP TABLE payload.

    Outputs:
      - None; SQL lacks the payload text; params carry it (lowercased).
    """

    where_sql, params = build_query_log_select_where(
        placeholder="?",
        qname_mode="exact",
        upstream=INJECTION,
    )
    assert "DROP TABLE" not in where_sql
    assert INJECTION not in where_sql
    joined = " ".join(str(p) for p in params)
    assert INJECTION.lower() in joined


def test_builder_upstream_length_cap() -> None:
    """Brief: Over-length upstream filters raise; the cap boundary passes.

    Inputs:
      - upstream of MAX_QUERY_LOG_FILTER_LENGTH + 1 and + 0 chars.

    Outputs:
      - None; pytest.raises beyond the cap, no raise at the boundary.
    """

    with pytest.raises(ValueError, match="upstream filter must be"):
        build_query_log_select_where(
            placeholder="?",
            qname_mode="exact",
            upstream="u" * (MAX_QUERY_LOG_FILTER_LENGTH + 1),
        )
    build_query_log_select_where(
        placeholder="?",
        qname_mode="exact",
        upstream="u" * MAX_QUERY_LOG_FILTER_LENGTH,
    )


def test_builder_upstream_none_omits_clause() -> None:
    """Brief: No upstream filter means no upstream clause in the WHERE.

    Inputs:
      - upstream=None with a different filter present as a control.

    Outputs:
      - None; WHERE contains client_ip clause but not the upstream predicate.
    """

    where_sql, _ = build_query_log_select_where(
        placeholder="?",
        qname_mode="exact",
        client_ip="10.0.0.1",
        upstream=None,
    )
    assert "client_ip" in where_sql
    assert "upstream_id" not in where_sql


def test_normalize_args_strips_and_nulls_blank_upstream() -> None:
    """Brief: The shared normalizer strips upstream and nulls blank input.

    Inputs:
      - upstream="  Up-1  " and upstream="   ".

    Outputs:
      - None; normalized values are "Up-1" and None respectively.
    """

    base_kwargs: dict[str, Any] = {
        "client_ip": None,
        "qtype": None,
        "qname": None,
        "rcode": None,
        "status": None,
        "source": None,
        "ede_code": None,
        "start_ts": None,
        "end_ts": None,
        "page": 1,
        "page_size": 10,
        "qname_normalizer": lambda s: s,
    }
    stripped = BaseStatsStore._normalize_query_log_select_args(
        **base_kwargs, upstream="  Up-1  "
    )
    assert stripped["upstream"] == "Up-1"
    blank = BaseStatsStore._normalize_query_log_select_args(
        **base_kwargs, upstream="   "
    )
    assert blank["upstream"] is None


# ---------------------------------------------------------------------------
# Sqlite functional tests (real in-memory DB)
# ---------------------------------------------------------------------------


def _insert_query_row(store: SqliteStatsStore, *, upstream_id: Any) -> None:
    """Insert one query_log row with the given upstream_id."""

    store._conn.execute(
        "INSERT INTO query_log (ts, client_ip, name, qtype, upstream_id, rcode, "
        "status, result_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            time.time(),
            "10.0.0.1",
            "example.com.",
            "A",
            upstream_id,
            "NOERROR",
            "resolved",
            json.dumps({"source": "upstream"}),
        ),
    )
    store._conn.commit()


def test_sqlite_select_filters_by_upstream_case_insensitive() -> None:
    """Brief: Sqlite select_query_log matches upstream case-insensitively.

    Inputs:
      - Rows stored with upstream_id "Up-1", "up-2" and NULL; filter
        "UP-1" (mixed case).

    Outputs:
      - None; only the "Up-1" row is returned.
    """

    store = SqliteStatsStore(":memory:")
    _insert_query_row(store, upstream_id="Up-1")
    _insert_query_row(store, upstream_id="up-2")
    _insert_query_row(store, upstream_id=None)

    result = store.select_query_log(upstream="UP-1", page=1, page_size=50)
    assert result.total == 1
    assert len(result.items) == 1
    assert result.items[0]["upstream_id"] == "Up-1"

    # No filter returns everything.
    all_rows = store.select_query_log(page=1, page_size=50)
    assert all_rows.total == 3


def test_sqlite_select_upstream_null_rows_never_match() -> None:
    """Brief: Rows with NULL upstream_id never match an upstream filter.

    Inputs:
      - One NULL row and one "ns1" row; filter "ns1".

    Outputs:
      - None; only the ns1 row is returned.
    """

    store = SqliteStatsStore(":memory:")
    _insert_query_row(store, upstream_id=None)
    _insert_query_row(store, upstream_id="ns1")

    result = store.select_query_log(upstream="ns1", page=1, page_size=50)
    assert result.total == 1
    assert result.items[0]["upstream_id"] == "ns1"


def test_sqlite_select_upstream_injection_param_only() -> None:
    """Brief: Sqlite upstream injection stays bound; no SQL corruption.

    Inputs:
      - upstream with an injection payload against a populated store.

    Outputs:
      - None; zero rows returned, table still queryable afterwards.
    """

    store = SqliteStatsStore(":memory:")
    _insert_query_row(store, upstream_id="ns1")

    result = store.select_query_log(upstream=INJECTION, page=1, page_size=10)
    assert result.total == 0

    # The table is intact and still filterable by the real upstream id.
    after = store.select_query_log(upstream="ns1", page=1, page_size=10)
    assert after.total == 1


# ---------------------------------------------------------------------------
# PG / MySQL pass-through (mocked cursors, no live DB)
# ---------------------------------------------------------------------------


def test_pg_and_mysql_select_pass_upstream_to_builder() -> None:
    """Brief: PG/MySQL select paths forward upstream into the WHERE builder.

    Inputs:
      - Fake stores with mocked cursors; upstream="Up-1".

    Outputs:
      - None; captured SQL contains the LOWER upstream predicate and the
        lowercased value is bound as a param.
    """

    from foghorn.plugins.querylog import mysql_mariadb as mysql_mod
    from foghorn.plugins.querylog import postgresql as pg_mod

    def _run_select(store: Any) -> Tuple[str, List[Any]]:
        calls: List[Tuple[str, Tuple[Any, ...]]] = []

        class Cur:
            def execute(self, sql: str, params: Any = ()) -> None:
                calls.append((str(sql), tuple(params) if params is not None else ()))

            def fetchone(self) -> tuple[int]:
                return (0,)

            def __iter__(self):  # noqa: D401
                return iter(())

        class Conn:
            def cursor(self) -> Cur:
                return Cur()

        store._conn = Conn()
        store._flush_pending_writes = MagicMock()
        store.select_query_log(upstream="Up-1", page=1, page_size=5)
        assert calls
        # The first COUNT query carries the upstream predicate.
        sql, params = calls[0]
        assert "LOWER(COALESCE(upstream_id" in sql
        assert "Up-1" not in sql
        assert "up-1" in [str(p) for p in params]
        return sql, list(params)

    pg = pg_mod.PostgresStatsStore.__new__(pg_mod.PostgresStatsStore)
    _run_select(pg)
    my = mysql_mod.MySqlStatsStore.__new__(mysql_mod.MySqlStatsStore)
    _run_select(my)


# ---------------------------------------------------------------------------
# MultiStatsStore forwarding
# ---------------------------------------------------------------------------


def test_multi_stats_store_forwards_upstream_to_primary() -> None:
    """Brief: MultiStatsStore.select_query_log forwards upstream to primary.

    Inputs:
      - Stub primary backend recording kwargs; upstream="ns1".

    Outputs:
      - None; the primary received upstream="ns1" and its result is returned.
    """

    captured: dict[str, Any] = {}

    class _Primary:
        def select_query_log(self, **kwargs: Any) -> Any:
            captured.update(kwargs)
            return {"total": 0, "items": []}

    store = MultiStatsStore(backends=[_Primary()])
    out = store.select_query_log(upstream="ns1", page=1, page_size=10)
    assert captured.get("upstream") == "ns1"
    assert out == {"total": 0, "items": []}


def test_multi_stats_store_requires_at_least_one_backend() -> None:
    """Brief: MultiStatsStore rejects an empty backend list.

    Inputs:
      - backends=[] with an upstream filter set.

    Outputs:
      - None; pytest.raises(ValueError) at construction.
    """

    with pytest.raises(ValueError, match="at least one backend"):
        MultiStatsStore(backends=[])


# ---------------------------------------------------------------------------
# Request-model validation
# ---------------------------------------------------------------------------


def test_query_log_list_params_strips_and_nulls_upstream() -> None:
    """Brief: QueryLogListParams strips upstream and nulls blank input.

    Inputs:
      - upstream="  ns1.example  " and upstream="   ".

    Outputs:
      - None; stripped value and None respectively.
    """

    from foghorn.servers.webserver.request_models import QueryLogListParams

    stripped = QueryLogListParams(upstream="  ns1.example  ")
    assert stripped.upstream == "ns1.example"
    blank = QueryLogListParams(upstream="   ")
    assert blank.upstream is None


def test_query_log_list_params_upstream_max_length() -> None:
    """Brief: QueryLogListParams rejects over-length upstream values.

    Inputs:
      - upstream of 129 characters (max_length=128).

    Outputs:
      - None; pydantic ValidationError.
    """

    from pydantic import ValidationError

    from foghorn.servers.webserver.request_models import QueryLogListParams

    with pytest.raises(ValidationError):
        QueryLogListParams(upstream="u" * 129)
