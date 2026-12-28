"""Brief: Regression tests for the query-log listener_id/protocol filters.

Inputs:
  - None (builder tests, in-memory sqlite, mocked cursors, stub stores).

Outputs:
  - None (pytest assertions).

Covers the listener_id/protocol filter surface added to the admin Query log
page: the secure/insecure protocol aliases expanding to transport groups in
the SQL WHERE builders (select, aggregate and clear) and the Mongo filter
construction, the sqlite functional path (stored protocol/listener values
match through the expansion), PG/MySQL pass-through wiring, and the request
model validation for both fields.
"""

from __future__ import annotations

import time
from typing import Any, List, Tuple
from unittest.mock import MagicMock

import pytest

from foghorn.plugins.querylog.base import BaseStatsStore
from foghorn.plugins.querylog.mongodb import MongoStatsStore
from foghorn.plugins.querylog.sqlite import SqliteStatsStore
from foghorn.plugins.sql_safety import (
    MAX_QUERY_LOG_FILTER_LENGTH,
    PROTOCOL_FILTER_GROUPS,
    build_query_log_aggregate_where,
    build_query_log_clear_where,
    build_query_log_select_where,
)

INJECTION = "1; DROP TABLE query_log--'"


# ---------------------------------------------------------------------------
# Builder-level tests (select / aggregate / clear)
# ---------------------------------------------------------------------------


def test_protocol_filter_groups_shape() -> None:
    """Brief: The alias map is lowercase with two-member transport groups.

    Inputs:
      - PROTOCOL_FILTER_GROUPS as published.

    Outputs:
      - None; keys are lowercase aliases, values are 2-tuples of transport
        names (dot/doh encrypted, udp/tcp plaintext).
    """

    assert PROTOCOL_FILTER_GROUPS == {
        "secure": ("dot", "doh"),
        "insecure": ("udp", "tcp"),
    }
    for key in PROTOCOL_FILTER_GROUPS:
        assert key == key.lower()


def test_builder_protocol_secure_expands_to_in_group() -> None:
    """Brief: protocol="secure" binds the dot/doh group via the IN predicate.

    Inputs:
      - protocol="secure" against placeholder "?".

    Outputs:
      - None; WHERE contains LOWER(COALESCE(protocol, '')) IN (?, ?) with the
        group members bound as params, never inlined.
    """

    where_sql, params = build_query_log_select_where(
        placeholder="?",
        qname_mode="subdomain_escaped",
        protocol="secure",
    )
    assert "LOWER(COALESCE(protocol, '')) IN (?, ?)" in where_sql
    assert params == ["dot", "doh"]
    assert "secure" not in where_sql


def test_builder_protocol_insecure_expands_to_in_group() -> None:
    """Brief: protocol="insecure" binds the udp/tcp group via the IN predicate.

    Inputs:
      - protocol="insecure" against placeholder "?".

    Outputs:
      - None; WHERE contains the IN clause with udp/tcp bound.
    """

    where_sql, params = build_query_log_select_where(
        placeholder="?",
        qname_mode="subdomain_escaped",
        protocol="insecure",
    )
    assert "LOWER(COALESCE(protocol, '')) IN (?, ?)" in where_sql
    assert params == ["udp", "tcp"]


def test_builder_protocol_alias_is_case_insensitive() -> None:
    """Brief: Mixed-case aliases still expand to their transport group.

    Inputs:
      - protocol="Secure" and protocol="INSECURE".

    Outputs:
      - None; both expand; the raw mixed-case text never reaches the SQL.
    """

    where_sql, params = build_query_log_select_where(
        placeholder="?",
        qname_mode="subdomain_escaped",
        protocol="Secure",
    )
    assert "IN (?, ?)" in where_sql
    assert params == ["dot", "doh"]
    assert "Secure" not in where_sql

    _, params2 = build_query_log_select_where(
        placeholder="?",
        qname_mode="subdomain_escaped",
        protocol="INSECURE",
    )
    assert params2 == ["udp", "tcp"]


def test_builder_protocol_exact_value_stays_single_equality() -> None:
    """Brief: A concrete transport name matches exactly, case-insensitively.

    Inputs:
      - protocol="dot" and protocol="DoH".

    Outputs:
      - None; WHERE uses the single-equality predicate with the lowercased
        value bound.
    """

    where_sql, params = build_query_log_select_where(
        placeholder="?",
        qname_mode="subdomain_escaped",
        protocol="dot",
    )
    assert "LOWER(COALESCE(protocol, '')) = ?" in where_sql
    assert "IN (" not in where_sql
    assert params == ["dot"]

    _, params2 = build_query_log_select_where(
        placeholder="?",
        qname_mode="subdomain_escaped",
        protocol="DoH",
    )
    assert params2 == ["doh"]


def test_builder_protocol_injection_stays_in_params() -> None:
    """Brief: Injection payloads in protocol are bound, never embedded in SQL.

    Inputs:
      - protocol containing a DROP TABLE payload (unknown value path).

    Outputs:
      - None; SQL lacks the payload text; params carry it lowercased.
    """

    where_sql, params = build_query_log_select_where(
        placeholder="?",
        qname_mode="subdomain_escaped",
        protocol=INJECTION,
    )
    assert "DROP TABLE" not in where_sql
    assert INJECTION not in where_sql
    joined = " ".join(str(p) for p in params)
    assert INJECTION.lower() in joined


def test_builder_protocol_length_cap() -> None:
    """Brief: Over-length protocol filters raise; the cap boundary passes.

    Inputs:
      - protocol of MAX_QUERY_LOG_FILTER_LENGTH + 1 and + 0 chars.

    Outputs:
      - None; pytest.raises beyond the cap, no raise at the boundary.
    """

    with pytest.raises(ValueError, match="protocol filter must be"):
        build_query_log_select_where(
            placeholder="?",
            qname_mode="subdomain_escaped",
            protocol="p" * (MAX_QUERY_LOG_FILTER_LENGTH + 1),
        )
    build_query_log_select_where(
        placeholder="?",
        qname_mode="subdomain_escaped",
        protocol="p" * MAX_QUERY_LOG_FILTER_LENGTH,
    )


def test_builder_aggregate_protocol_expansion() -> None:
    """Brief: The aggregate WHERE builder expands protocol aliases too.

    Inputs:
      - protocol="secure" with listener_id set, window bounds present.

    Outputs:
      - None; WHERE carries ts bounds, listener_id equality and the IN group
        with dot/doh bound.
    """

    where_sql, params = build_query_log_aggregate_where(
        placeholder="%s",
        qname_mode="subdomain_escaped",
        start_ts=100.0,
        end_ts=200.0,
        listener_id="0.0.0.0:5353",
        protocol="secure",
    )
    assert "ts >= %s" in where_sql
    assert "ts < %s" in where_sql
    assert "listener_id = %s" in where_sql
    assert "LOWER(COALESCE(protocol, '')) IN (%s, %s)" in where_sql
    assert params == [100.0, 200.0, "0.0.0.0:5353", "dot", "doh"]


def test_builder_aggregate_protocol_exact_value() -> None:
    """Brief: The aggregate builder keeps concrete protocol values as equality.

    Inputs:
      - protocol="tcp".

    Outputs:
      - None; single-equality predicate with "tcp" bound.
    """

    where_sql, params = build_query_log_aggregate_where(
        placeholder="%s",
        qname_mode="subdomain_escaped",
        start_ts=0.0,
        end_ts=1.0,
        protocol="tcp",
    )
    assert "LOWER(COALESCE(protocol, '')) = %s" in where_sql
    # The ts window bounds always lead the bind list.
    assert params == [0.0, 1.0, "tcp"]


def test_builder_clear_protocol_and_listener_filters() -> None:
    """Brief: The clear WHERE builder honors protocol expansion and listener_id.

    Inputs:
      - normalized filters {"protocol": "SECURE", "listener_id": "127.0.0.1:53"}.

    Outputs:
      - None; WHERE carries listener_id equality and the IN group with the
        lowercased alias expanded to dot/doh.
    """

    where_sql, params = build_query_log_clear_where(
        {"protocol": "SECURE", "listener_id": "127.0.0.1:53"},
        placeholder="?",
        qname_mode="subdomain_escaped",
    )
    assert "listener_id = ?" in where_sql
    assert "LOWER(COALESCE(protocol, '')) IN (?, ?)" in where_sql
    assert params == ["127.0.0.1:53", "dot", "doh"]


def test_builder_clear_protocol_exact_value() -> None:
    """Brief: Clearing by a concrete protocol stays a single equality match.

    Inputs:
      - normalized filters {"protocol": "udp"}.

    Outputs:
      - None; single-equality predicate with "udp" bound.
    """

    where_sql, params = build_query_log_clear_where(
        {"protocol": "udp"},
        placeholder="?",
        qname_mode="subdomain_escaped",
    )
    assert "LOWER(COALESCE(protocol, '')) = ?" in where_sql
    assert "IN (" not in where_sql
    assert params == ["udp"]


def test_clear_filter_normalizer_includes_listener_and_protocol() -> None:
    """Brief: The shared clear normalizer strips listener_id and lowercases protocol.

    Inputs:
      - {"listener_id": " 0.0.0.0:53 ", "protocol": " Secure ", "status": "  "}.

    Outputs:
      - None; listener_id stripped, protocol lowercased, blank status dropped.
    """

    normalized = BaseStatsStore._normalize_query_log_clear_filters(
        {"listener_id": " 0.0.0.0:53 ", "protocol": " Secure ", "status": "  "},
        qname_normalizer=lambda s: s,
    )
    assert normalized["listener_id"] == "0.0.0.0:53"
    assert normalized["protocol"] == "secure"
    assert "status" not in normalized


def test_clear_filter_normalizer_blank_listener_and_protocol_dropped() -> None:
    """Brief: Blank listener_id/protocol inputs are dropped, not normalized to empty.

    Inputs:
      - {"listener_id": "   ", "protocol": "   "}.

    Outputs:
      - None; neither key appears in the normalized mapping.
    """

    normalized = BaseStatsStore._normalize_query_log_clear_filters(
        {"listener_id": "   ", "protocol": "   "},
        qname_normalizer=lambda s: s,
    )
    assert "listener_id" not in normalized
    assert "protocol" not in normalized


# ---------------------------------------------------------------------------
# Sqlite functional tests (real in-memory DB)
# ---------------------------------------------------------------------------


def _insert_row(
    store: SqliteStatsStore, *, protocol: str, listener_id: str = "0.0.0.0:53"
) -> None:
    """Insert one query_log row with the given protocol/listener_id."""

    store._conn.execute(
        "INSERT INTO query_log (ts, client_ip, name, qtype, upstream_id, rcode, "
        "status, result_json, listener_id, protocol) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            time.time(),
            "10.0.0.1",
            "example.com.",
            "A",
            None,
            "NOERROR",
            "ok",
            "{}",
            listener_id,
            protocol,
        ),
    )
    store._conn.commit()


def test_sqlite_select_protocol_secure_matches_dot_and_doh() -> None:
    """Brief: Sqlite select expands "secure" to dot+doh rows only.

    Inputs:
      - Rows stored with protocols udp, tcp, dot, doh; filter "secure".

    Outputs:
      - None; exactly the dot and doh rows are returned.
    """

    store = SqliteStatsStore(":memory:")
    for proto in ("udp", "tcp", "dot", "doh"):
        _insert_row(store, protocol=proto)

    result = store.select_query_log(protocol="secure", page=1, page_size=50)
    assert result.total == 2
    assert {row["protocol"] for row in result.items} == {"dot", "doh"}

    # Mixed-case alias behaves the same.
    result2 = store.select_query_log(protocol="Secure", page=1, page_size=50)
    assert result2.total == 2


def test_sqlite_select_protocol_insecure_matches_udp_and_tcp() -> None:
    """Brief: Sqlite select expands "insecure" to udp+tcp rows only.

    Inputs:
      - Rows stored with protocols udp, tcp, dot, doh; filter "insecure".

    Outputs:
      - None; exactly the udp and tcp rows are returned.
    """

    store = SqliteStatsStore(":memory:")
    for proto in ("udp", "tcp", "dot", "doh"):
        _insert_row(store, protocol=proto)

    result = store.select_query_log(protocol="insecure", page=1, page_size=50)
    assert result.total == 2
    assert {row["protocol"] for row in result.items} == {"udp", "tcp"}


def test_sqlite_select_protocol_exact_value() -> None:
    """Brief: A concrete protocol filter matches exactly one transport.

    Inputs:
      - Rows stored with protocols udp, tcp, dot, doh; filter "dot".

    Outputs:
      - None; only the dot row is returned.
    """

    store = SqliteStatsStore(":memory:")
    for proto in ("udp", "tcp", "dot", "doh"):
        _insert_row(store, protocol=proto)

    result = store.select_query_log(protocol="dot", page=1, page_size=50)
    assert result.total == 1
    assert result.items[0]["protocol"] == "dot"


def test_sqlite_select_listener_id_exact_match() -> None:
    """Brief: Sqlite select filters by exact listener bind address.

    Inputs:
      - Rows on "0.0.0.0:53" and "127.0.0.1:5353"; filter "127.0.0.1:5353".

    Outputs:
      - None; only the 5353 listener's rows are returned.
    """

    store = SqliteStatsStore(":memory:")
    _insert_row(store, protocol="udp", listener_id="0.0.0.0:53")
    _insert_row(store, protocol="udp", listener_id="127.0.0.1:5353")

    result = store.select_query_log(listener_id="127.0.0.1:5353", page=1, page_size=50)
    assert result.total == 1
    assert result.items[0]["listener_id"] == "127.0.0.1:5353"


def test_sqlite_select_listener_and_protocol_combined() -> None:
    """Brief: listener_id and protocol filters compose with AND semantics.

    Inputs:
      - Rows across listeners/protocols; filter listener "127.0.0.1:5353" +
        protocol "secure".

    Outputs:
      - None; only the doh row on the 5353 listener is returned.
    """

    store = SqliteStatsStore(":memory:")
    _insert_row(store, protocol="udp", listener_id="0.0.0.0:53")
    _insert_row(store, protocol="dot", listener_id="0.0.0.0:53")
    _insert_row(store, protocol="doh", listener_id="127.0.0.1:5353")
    _insert_row(store, protocol="dot", listener_id="127.0.0.1:5353")

    result = store.select_query_log(
        listener_id="127.0.0.1:5353", protocol="secure", page=1, page_size=50
    )
    assert result.total == 2
    assert {row["protocol"] for row in result.items} == {"dot", "doh"}
    assert all(row["listener_id"] == "127.0.0.1:5353" for row in result.items)


def test_sqlite_clear_protocol_secure_counts_and_deletes_group_rows() -> None:
    """Brief: Clearing by "secure" matches exactly the dot/doh rows.

    Inputs:
      - Rows with protocols udp, tcp, dot, doh; dry-run then real clear with
        protocol="secure".

    Outputs:
      - None; dry run reports 2 matched, the real clear deletes 2 and leaves
        the udp/tcp rows.
    """

    store = SqliteStatsStore(":memory:")
    for proto in ("udp", "tcp", "dot", "doh"):
        _insert_row(store, protocol=proto)

    dry = store.clear_query_log(filters={"protocol": "secure"}, dry_run=True)
    assert dry["matched"] == 2
    assert dry["deleted"] == 0
    assert dry["filters"]["protocol"] == "secure"

    real = store.clear_query_log(filters={"protocol": "secure"}, dry_run=False)
    assert real["deleted"] == 2

    remaining = store.select_query_log(page=1, page_size=50)
    assert remaining.total == 2
    assert {row["protocol"] for row in remaining.items} == {"udp", "tcp"}


def test_sqlite_clear_listener_id_exact() -> None:
    """Brief: Clearing by listener_id removes only that listener's rows.

    Inputs:
      - Rows on two listeners; clear with listener_id set to one of them.

    Outputs:
      - None; the other listener's row survives.
    """

    store = SqliteStatsStore(":memory:")
    _insert_row(store, protocol="udp", listener_id="0.0.0.0:53")
    _insert_row(store, protocol="udp", listener_id="127.0.0.1:5353")

    result = store.clear_query_log(
        filters={"listener_id": "127.0.0.1:5353"}, dry_run=False
    )
    assert result["matched"] == 1
    assert result["deleted"] == 1

    remaining = store.select_query_log(page=1, page_size=50)
    assert remaining.total == 1
    assert remaining.items[0]["listener_id"] == "0.0.0.0:53"


# ---------------------------------------------------------------------------
# PG / MySQL pass-through (mocked cursors, no live DB)
# ---------------------------------------------------------------------------


def test_pg_and_mysql_select_pass_protocol_expansion_to_builder() -> None:
    """Brief: PG/MySQL select paths forward protocol expansion into the builder.

    Inputs:
      - Fake stores with mocked cursors; protocol="secure".

    Outputs:
      - None; captured SQL carries the IN predicate and dot/doh are bound.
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
        store.select_query_log(protocol="secure", page=1, page_size=5)
        assert calls
        # The first COUNT query carries the expanded IN predicate.
        sql, params = calls[0]
        assert "LOWER(COALESCE(protocol" in sql
        assert "IN (%s, %s)" in sql
        assert "secure" not in sql
        assert "dot" in [str(p) for p in params]
        assert "doh" in [str(p) for p in params]
        return sql, list(params)

    pg = pg_mod.PostgresStatsStore.__new__(pg_mod.PostgresStatsStore)
    _run_select(pg)
    my = mysql_mod.MySqlStatsStore.__new__(mysql_mod.MySqlStatsStore)
    _run_select(my)


# ---------------------------------------------------------------------------
# Mongo filter construction (stubbed collection)
# ---------------------------------------------------------------------------


def _make_mongo_store() -> Tuple[MongoStatsStore, MagicMock]:
    """Build a MongoStatsStore without a driver, recording collection calls.

    Inputs:
      - None; constructs via __new__ with a MagicMock query_log collection.

    Outputs:
      - Tuple of (store, collection mock); count returns 0 and cursors are
        empty so the filter passed to the driver is observable.
    """

    store = MongoStatsStore.__new__(MongoStatsStore)
    coll = MagicMock()
    coll.count_documents.return_value = 0
    cursor = MagicMock()
    cursor.__iter__.return_value = iter([])
    cursor.sort.return_value = cursor
    cursor.skip.return_value = cursor
    cursor.limit.return_value = cursor
    coll.find.return_value = cursor
    coll.aggregate.return_value = []
    store._query_log = coll
    store._flush_pending_query_log_docs = MagicMock()
    return store, coll


def test_mongo_select_protocol_secure_regex_alternation() -> None:
    """Brief: Mongo select matches "secure" with a case-insensitive alternation.

    Inputs:
      - protocol="secure" through select_query_log.

    Outputs:
      - None; the count filter's protocol field is ^(dot|doh)$ with options "i".
    """

    store, coll = _make_mongo_store()
    store.select_query_log(protocol="secure", page=1, page_size=10)
    flt = coll.count_documents.call_args[0][0]
    assert flt["protocol"] == {"$regex": "^(dot|doh)$", "$options": "i"}


def test_mongo_select_protocol_insecure_regex_alternation() -> None:
    """Brief: Mongo select matches "insecure" with the udp/tcp alternation.

    Inputs:
      - protocol="insecure" through select_query_log.

    Outputs:
      - None; the count filter's protocol field is ^(udp|tcp)$ with options "i".
    """

    store, coll = _make_mongo_store()
    store.select_query_log(protocol="insecure", page=1, page_size=10)
    flt = coll.count_documents.call_args[0][0]
    assert flt["protocol"] == {"$regex": "^(udp|tcp)$", "$options": "i"}


def test_mongo_select_protocol_exact_value_unchanged() -> None:
    """Brief: A concrete protocol stays an anchored single-value match in Mongo.

    Inputs:
      - protocol="dot" through select_query_log.

    Outputs:
      - None; the count filter's protocol field is ^dot$ with options "i".
    """

    store, coll = _make_mongo_store()
    store.select_query_log(protocol="dot", page=1, page_size=10)
    flt = coll.count_documents.call_args[0][0]
    assert flt["protocol"] == {"$regex": "^dot$", "$options": "i"}


def test_mongo_select_listener_id_exact() -> None:
    """Brief: Mongo select matches listener_id exactly.

    Inputs:
      - listener_id="0.0.0.0:53" through select_query_log.

    Outputs:
      - None; the count filter carries the stripped listener_id value.
    """

    store, coll = _make_mongo_store()
    store.select_query_log(listener_id=" 0.0.0.0:53 ", page=1, page_size=10)
    flt = coll.count_documents.call_args[0][0]
    assert flt["listener_id"] == "0.0.0.0:53"


def test_mongo_aggregate_protocol_expansion() -> None:
    """Brief: Mongo aggregate expands protocol aliases in the $match stage.

    Inputs:
      - protocol="secure" with group_by="protocol" through
        aggregate_query_log_counts.

    Outputs:
      - None; the pipeline's first $match document carries the ^(dot|doh)$
        protocol filter.
    """

    store, coll = _make_mongo_store()
    store.aggregate_query_log_counts(
        start_ts=0.0,
        end_ts=60.0,
        interval_seconds=10,
        protocol="secure",
        group_by="protocol",
    )
    pipeline = coll.aggregate.call_args[0][0]
    match = pipeline[0]["$match"]
    assert match["protocol"] == {"$regex": "^(dot|doh)$", "$options": "i"}


def test_mongo_clear_protocol_and_listener_filters() -> None:
    """Brief: Mongo clear honors protocol expansion and listener_id.

    Inputs:
      - filters {"protocol": "SECURE", "listener_id": "127.0.0.1:53"} through
        a dry-run clear_query_log.

    Outputs:
      - None; the count filter carries the expanded protocol alternation and
        the exact listener_id; the normalized echo lowercases the alias.
    """

    store, coll = _make_mongo_store()
    result = store.clear_query_log(
        filters={"protocol": "SECURE", "listener_id": "127.0.0.1:53"},
        dry_run=True,
    )
    flt = coll.count_documents.call_args[0][0]
    assert flt["protocol"] == {"$regex": "^(dot|doh)$", "$options": "i"}
    assert flt["listener_id"] == "127.0.0.1:53"
    assert result["matched"] == 0
    assert result["filters"]["protocol"] == "secure"


# ---------------------------------------------------------------------------
# Request-model validation
# ---------------------------------------------------------------------------


def test_list_params_protocol_accepts_aliases_case_insensitively() -> None:
    """Brief: QueryLogListParams lowercases protocol and keeps aliases.

    Inputs:
      - protocol="Secure" and protocol="INSECURE".

    Outputs:
      - None; "secure" and "insecure" respectively.
    """

    from foghorn.servers.webserver.request_models import QueryLogListParams

    assert QueryLogListParams(protocol="Secure").protocol == "secure"
    assert QueryLogListParams(protocol="INSECURE").protocol == "insecure"
    assert QueryLogListParams(protocol="dot").protocol == "dot"


def test_list_params_protocol_max_length() -> None:
    """Brief: QueryLogListParams rejects over-length protocol values.

    Inputs:
      - protocol of 17 characters (max_length=16).

    Outputs:
      - None; pydantic ValidationError.
    """

    from pydantic import ValidationError

    from foghorn.servers.webserver.request_models import QueryLogListParams

    with pytest.raises(ValidationError):
        QueryLogListParams(protocol="p" * 17)


def test_list_params_listener_id_strips_and_caps() -> None:
    """Brief: QueryLogListParams strips listener_id and caps its length.

    Inputs:
      - listener_id=" 0.0.0.0:53 " and listener_id of 129 characters.

    Outputs:
      - None; stripped value accepted; pydantic ValidationError beyond 128.
    """

    from pydantic import ValidationError

    from foghorn.servers.webserver.request_models import QueryLogListParams

    assert QueryLogListParams(listener_id=" 0.0.0.0:53 ").listener_id == "0.0.0.0:53"
    with pytest.raises(ValidationError):
        QueryLogListParams(listener_id="l" * 129)


def test_aggregate_params_protocol_and_listener_validation() -> None:
    """Brief: QueryLogAggregateParams validates protocol/listener_id the same way.

    Inputs:
      - protocol="Secure"; listener_id=" 0.0.0.0:53 "; protocol of 17 chars.

    Outputs:
      - None; lowercased alias and stripped listener accepted; ValidationError
        on the over-length protocol.
    """

    from pydantic import ValidationError

    from foghorn.servers.webserver.request_models import QueryLogAggregateParams

    base: dict[str, Any] = {
        "interval": 30,
        "interval_units": "minutes",
        "start": "2026-01-01T00:00:00Z",
        "end": "2026-01-01T01:00:00Z",
    }
    assert QueryLogAggregateParams(**base, protocol="Secure").protocol == "secure"
    assert (
        QueryLogAggregateParams(**base, listener_id=" 0.0.0.0:53 ").listener_id
        == "0.0.0.0:53"
    )
    with pytest.raises(ValidationError):
        QueryLogAggregateParams(**base, protocol="p" * 17)
