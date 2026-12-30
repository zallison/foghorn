"""SQL safety helpers for validated identifier and placeholder composition.

Inputs:
  - Called by SQL-backed plugin modules before composing SQL that must include
    identifiers (for example table names) or driver-specific placeholders.
  - Query-log backends build WHERE fragments via QueryLogWhereBuilder so clause
    text can only come from a closed predicate map.

Outputs:
  - Validated identifier strings and group-by column mappings safe to embed
    into SQL text after value parameters are still bound separately.
  - (where_sql, params) pairs whose SQL text contains only allowlisted clauses
    and validated placeholder tokens.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping, Sequence
from typing import Any, Literal

_SQL_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

DEFAULT_QUERY_LOG_GROUP_BY_COLUMNS: dict[str, str] = {
    "client_ip": "client_ip",
    "qtype": "qtype",
    "qname": "name",
    "rcode": "rcode",
    "status": "status",
    "server_id": "server_id",
    "listener_id": "listener_id",
    "protocol": "protocol",
}

# Driver placeholders accepted by query-log SQL backends.
ALLOWED_QUERY_LOG_PLACEHOLDERS: frozenset[str] = frozenset({"%s", "?"})

# SQL literal for the LIKE escape character used by dialects without a
# default escape character (SQLite, PostgreSQL): ESCAPE '\'. MySQL/MariaDB
# instead omit the clause entirely (like_escape_sql=None): backslash is the
# default LIKE escape character there, and the mariadb connector's
# client-side placeholder counter treats any quote adjacent to a backslash
# as escaped, so an explicit backslash literal (single or doubled form)
# swallows every placeholder that follows it.
LIKE_ESCAPE_SQL_STANDARD = "'\\'"
ALLOWED_LIKE_ESCAPE_SQL: frozenset[str] = frozenset({LIKE_ESCAPE_SQL_STANDARD})

# qname match modes for query-log filters (audit #17/#32):
#   - "subdomain_escaped": name = ? OR name LIKE ? where the pattern is
#     '%.<like_escape(name)>' — the name plus any of its subdomains, with
#     %/_/backslash in the name escaped so they match literally. Every
#     backend's select/aggregate/clear paths use this mode so the qname
#     filter matches what the top-list counts describe (registrable base
#     domains include subdomain traffic).
#   - "exact": name = ? — equality against the logged (normalized) name.
#     Retained for callers that need apex-only matching; no production
#     query-log path uses it since the semantics were unified.
# The former unescaped "subdomain" mode (raw '%.<name>' pattern) was removed:
# it let % and _ in a caller-supplied name act as LIKE wildcards.
QnameMode = Literal["exact", "subdomain_escaped"]

# Closed map: predicate id -> (SQL template with '{ph}'/'{esc}' slots,
# expected arity). Templates must never embed caller-controlled text; only
# {ph} (validated placeholder) and {esc} (validated escape suffix, possibly
# empty) are substituted.
_QUERY_LOG_PREDICATES: dict[str, tuple[str, int]] = {
    "client_ip_eq": ("client_ip = {ph}", 1),
    "qtype_eq": ("qtype = {ph}", 1),
    "rcode_eq": ("rcode = {ph}", 1),
    "name_eq": ("name = {ph}", 1),
    "name_eq_or_subdomain_esc": (
        "(name = {ph} OR name LIKE {ph}{esc})",
        2,
    ),
    "status_eq_lower": ("LOWER(COALESCE(status, '')) = {ph}", 1),
    "listener_id_eq": ("listener_id = {ph}", 1),
    "protocol_eq_lower": ("LOWER(COALESCE(protocol, '')) = {ph}", 1),
    "protocol_in_lower": ("LOWER(COALESCE(protocol, '')) IN ({ph}, {ph})", 2),
    "upstream_id_eq_lower": ("LOWER(COALESCE(upstream_id, '')) = {ph}", 1),
    "source_in_result_json": (
        "(LOWER(result_json) LIKE {ph}{esc} OR " "LOWER(result_json) LIKE {ph}{esc})",
        2,
    ),
    "ede_code_in_result_json": (
        "("
        "LOWER(result_json) LIKE {ph} OR "
        "LOWER(result_json) LIKE {ph} OR "
        "LOWER(result_json) LIKE {ph} OR "
        "LOWER(result_json) LIKE {ph} OR "
        "LOWER(result_json) LIKE {ph} OR "
        "LOWER(result_json) LIKE {ph}"
        ")",
        6,
    ),
    "never_match": ("1 = 0", 0),
    "latency_ms_ge": ("latency_ms >= {ph}", 1),
    "latency_ms_le": ("latency_ms <= {ph}", 1),
    "latency_ms_not_null": ("latency_ms IS NOT NULL", 0),
    "ts_ge": ("ts >= {ph}", 1),
    "ts_lt": ("ts < {ph}", 1),
}

# Protocol filter aliases shared by every query-log backend (SQL builders and
# the Mongo filter construction): "secure" covers the encrypted transports,
# "insecure" the plaintext ones. A protocol value outside this map matches a
# single stored protocol name case-insensitively. Lowercase keys only.
PROTOCOL_FILTER_GROUPS: dict[str, tuple[str, str]] = {
    "secure": ("dot", "doh"),
    "insecure": ("udp", "tcp"),
}

# Maximum length of a filter string accepted by the query-log WHERE builders
# (audit #26): cap at the SQL layer instead of trusting callers.
MAX_QUERY_LOG_FILTER_LENGTH = 255

# Maximum number of items in an add_status_in() IN-list (audit #25).
MAX_QUERY_LOG_STATUS_IN_SIZE = 64


def _validated_filter(value: object, field_name: str) -> str:
    """Brief: Length-cap a filter string used in query-log WHERE builders.

    Inputs:
      - value: Raw filter value from a caller.
      - field_name: Human-readable label used in ValueError messages.

    Outputs:
      - str: The value coerced to text.

    Raises:
      - ValueError: When longer than MAX_QUERY_LOG_FILTER_LENGTH (audit #26).
    """

    text = str(value)
    if len(text) > MAX_QUERY_LOG_FILTER_LENGTH:
        raise ValueError(
            f"{field_name} filter must be <= {MAX_QUERY_LOG_FILTER_LENGTH} "
            f"characters (got {len(text)})"
        )
    return text


def validate_sql_identifier(
    identifier: object,
    *,
    field_name: str = "identifier",
    max_length: int = 63,
) -> str:
    """Brief: Validate an SQL identifier used in interpolated SQL text.

    Inputs:
      - identifier: Candidate identifier value (must be a non-empty string).
      - field_name: Human-readable field label used in ValueError messages.
      - max_length: Maximum permitted identifier length.

    Outputs:
      - str: Trimmed identifier validated against /^[A-Za-z_][A-Za-z0-9_]*$/.
    """

    if not isinstance(identifier, str):
        raise ValueError(f"{field_name} must be a string")

    value = identifier.strip()
    if not value:
        raise ValueError(f"{field_name} must be a non-empty string")

    if len(value) > int(max_length):
        raise ValueError(f"{field_name} must be <= {int(max_length)} characters (got {len(value)})")

    if not _SQL_IDENTIFIER_PATTERN.fullmatch(value):
        raise ValueError(f"{field_name} must match ^[A-Za-z_][A-Za-z0-9_]*$; got {value!r}")

    return value


def validate_sql_placeholder(
    placeholder: object,
    *,
    allowed_placeholders: Collection[str],
) -> str:
    """Brief: Validate a driver placeholder token used in SQL templates.

    Inputs:
      - placeholder: Candidate placeholder token (for example '%s' or '?').
      - allowed_placeholders: Collection of permitted placeholder tokens.

    Outputs:
      - str: Validated placeholder token.
    """

    if not isinstance(placeholder, str):
        raise ValueError("placeholder must be a string")

    token = placeholder.strip()
    allowed = {str(item).strip() for item in allowed_placeholders if str(item).strip()}
    if token not in allowed:
        allowed_sorted = ", ".join(sorted(allowed))
        raise ValueError(f"placeholder must be one of [{allowed_sorted}]; got {token!r}")
    return token


def resolve_query_log_group_column(
    group_by: object,
    *,
    mapping: Mapping[str, str] | None = None,
) -> tuple[str | None, str | None]:
    """Brief: Resolve and validate an optional query-log aggregation group column.

    Inputs:
      - group_by: Requested grouping key from API input.
      - mapping: Optional key-to-column mapping override.

    Outputs:
      - tuple[str | None, str | None]:
          - Resolved SQL column name when group_by is allowlisted, else None.
          - Normalized group-by label when resolved, else None.
    """

    if group_by is None:
        return None, None

    requested = str(group_by).strip().lower()
    if not requested:
        return None, None

    lookup = mapping if mapping is not None else DEFAULT_QUERY_LOG_GROUP_BY_COLUMNS
    column = lookup.get(requested)
    if column is None:
        return None, None

    validated = validate_sql_identifier(
        column,
        field_name="group_by SQL column",
        max_length=63,
    )
    return validated, requested


def like_escape(value: str) -> str:
    """Brief: Escape LIKE metacharacters for use with ESCAPE '\\'.

    Inputs:
      - value: Raw string fragment to embed in a SQL LIKE pattern parameter.

    Outputs:
      - str: value with backslash, %, and _ escaped. Never used as SQL text.
    """

    return str(value).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _source_like_params(source: str) -> list[str]:
    """Brief: Bound-parameter patterns matching result_json source key forms.

    Module-private (audit #77): only the sql_safety.py builders call this.

    Inputs:
      - source: Normalized (usually lowercased) source filter text.

    Outputs:
      - list[str]: Two LIKE patterns (compact and spaced JSON forms).
    """

    src_esc = like_escape(str(source))
    return [
        f'%"source":"{src_esc}"%',
        f'%"source": "{src_esc}"%',
    ]


def _ede_code_like_params(ede_code: int) -> list[str]:
    """Brief: Bound-parameter patterns matching result_json ede_code forms.

    Module-private (audit #77): only the sql_safety.py builders call this.

    Inputs:
      - ede_code: Non-negative integer EDE info-code.

    Outputs:
      - list[str]: Six LIKE patterns covering numeric/string and spacing forms.

    Raises:
      - ValueError: When ede_code is negative (audit #19). Callers normalize
        negative codes to ede_code_invalid before building, so this is a
        fail-closed guard rather than a reachable path.
    """

    code_i = int(ede_code)
    if code_i < 0:
        raise ValueError(f"ede_code must be non-negative; got {code_i}")
    ede_code_txt = str(code_i)
    return [
        f'%"ede_code":{ede_code_txt},%',
        f'%"ede_code":{ede_code_txt}' + "}%",
        f'%"ede_code": {ede_code_txt},%',
        f'%"ede_code": {ede_code_txt}' + "}%",
        f'%"ede_code":"{ede_code_txt}"%',
        f'%"ede_code": "{ede_code_txt}"%',
    ]


def sql_concat(*parts: str) -> str:
    """Brief: Join fixed SQL string fragments without f-string formatting.

    Inputs:
      - *parts: SQL text fragments (literals and previously validated pieces).

    Outputs:
      - str: Concatenated SQL text.
    """

    return "".join(parts)


def sql_with_where(base: str, where_sql: str) -> str:
    """Brief: Append a builder-produced WHERE clause to a fixed SQL base.

    Inputs:
      - base: Fixed SQL prefix (for example 'SELECT COUNT(1) FROM query_log').
      - where_sql: Output of QueryLogWhereBuilder.as_where_sql() ('' or ' WHERE ...').

    Outputs:
      - str: base + where_sql.
    """

    return sql_concat(base, where_sql)


def embed_validated_identifier(prefix: str, identifier: str, suffix: str) -> str:
    """Brief: Embed a validated SQL identifier between fixed SQL fragments.

    Inputs:
      - prefix: Fixed SQL text before the identifier.
      - identifier: Already-validated identifier (or pass through validate_sql_identifier).
      - suffix: Fixed SQL text after the identifier.

    Outputs:
      - str: prefix + identifier + suffix.

    Raises:
      - ValueError: When identifier fails validate_sql_identifier.
    """

    safe = validate_sql_identifier(identifier, field_name="SQL identifier")
    return sql_concat(prefix, safe, suffix)


class QueryLogWhereBuilder:
    """Brief: Build query_log WHERE fragments from allowlisted predicates only.

    Inputs (constructor):
      - placeholder: Driver bind token ('?' or '%s').
      - like_escape_sql: SQL literal for the LIKE escape character; must be
        one of ALLOWED_LIKE_ESCAPE_SQL, or None to omit the ESCAPE clause
        (MySQL/MariaDB pass None — backslash is the default LIKE escape
        character there).

    Outputs:
      - Instance whose as_where_sql()/params() are safe to pass to execute().

    Example:
        b = QueryLogWhereBuilder('?')
        b.add('client_ip_eq', '********')
        sql, params = b.as_where_sql(), b.params()
    """

    def __init__(
        self,
        placeholder: object,
        *,
        like_escape_sql: str | None = LIKE_ESCAPE_SQL_STANDARD,
    ) -> None:
        """Brief: Create a builder with a validated placeholder token.

        Inputs:
          - placeholder: '?' or '%s'.
          - like_escape_sql: ESCAPE literal from ALLOWED_LIKE_ESCAPE_SQL, or
            None to omit the ESCAPE clause.

        Outputs:
          - None.

        Raises:
          - ValueError: Unknown placeholder or escape literal.
        """

        self._ph = validate_sql_placeholder(
            placeholder,
            allowed_placeholders=ALLOWED_QUERY_LOG_PLACEHOLDERS,
        )
        if like_escape_sql is None:
            self._esc = ""
        else:
            if like_escape_sql not in ALLOWED_LIKE_ESCAPE_SQL:
                allowed_sorted = ", ".join(sorted(ALLOWED_LIKE_ESCAPE_SQL))
                raise ValueError(
                    f"like_escape_sql must be one of [{allowed_sorted}] or None; "
                    f"got {like_escape_sql!r}"
                )
            self._esc = f" ESCAPE {like_escape_sql}"
        self._clauses: list[str] = []
        self._params: list[Any] = []

    @property
    def placeholder(self) -> str:
        """Brief: Return the validated placeholder token.

        Inputs:
          - None.

        Outputs:
          - str: '?' or '%s'.
        """

        return self._ph

    def add(self, predicate_id: str, *params: Any) -> None:
        """Brief: Append an allowlisted predicate and its bound parameters.

        Inputs:
          - predicate_id: Key in the closed predicate map.
          - *params: Bind values; length must match the predicate arity.

        Outputs:
          - None.

        Raises:
          - ValueError: Unknown predicate or wrong arity.
        """

        try:
            template, arity = _QUERY_LOG_PREDICATES[str(predicate_id)]
        except KeyError as exc:
            raise ValueError(f"unknown query-log SQL predicate: {predicate_id!r}") from exc

        if len(params) != int(arity):
            raise ValueError(
                f"predicate {predicate_id!r} expects {arity} param(s); " f"got {len(params)}"
            )

        clause = template.replace("{ph}", self._ph).replace("{esc}", self._esc)
        self._clauses.append(clause)
        if params:
            self._params.extend(params)

    def add_status_in(self, statuses: Sequence[str]) -> None:
        """Brief: Append LOWER(status) IN (...) with bound status values.

        Inputs:
          - statuses: Non-empty sequence of status strings (bound, not inlined),
            at most MAX_QUERY_LOG_STATUS_IN_SIZE items.

        Outputs:
          - None.

        Raises:
          - ValueError: When statuses is empty or longer than
            MAX_QUERY_LOG_STATUS_IN_SIZE (audit #25).
        """

        values = [str(item) for item in statuses]
        if not values:
            raise ValueError("statuses must be a non-empty sequence")
        if len(values) > MAX_QUERY_LOG_STATUS_IN_SIZE:
            raise ValueError(
                f"statuses must have <= {MAX_QUERY_LOG_STATUS_IN_SIZE} items "
                f"(got {len(values)})"
            )
        placeholders = ", ".join([self._ph] * len(values))
        self._clauses.append("LOWER(COALESCE(status, '')) IN (" + placeholders + ")")
        self._params.extend(values)

    def as_where_sql(self, *, leading_where: bool = True) -> str:
        """Brief: Render the WHERE clause text from allowlisted fragments.

        Inputs:
          - leading_where: When True (default), prefix with ' WHERE ' if any
            clauses exist. When False, return 'a AND b' without WHERE.

        Outputs:
          - str: Empty string when no clauses; otherwise joined with AND.
        """

        if not self._clauses:
            return ""
        body = " AND ".join(self._clauses)
        if leading_where:
            return " WHERE " + body
        return body

    def params(self) -> list[Any]:
        """Brief: Return a copy of bound parameter values.

        Inputs:
          - None.

        Outputs:
          - list[Any]: Bind parameters in clause order.
        """

        return list(self._params)

    def as_pair(self, *, leading_where: bool = True) -> tuple[str, list[Any]]:
        """Brief: Return (where_sql, params) for execute().

        Inputs:
          - leading_where: Passed to as_where_sql().

        Outputs:
          - tuple[str, list[Any]]: WHERE SQL and bind list.
        """

        return self.as_where_sql(leading_where=leading_where), self.params()


def _add_qname(
    builder: QueryLogWhereBuilder,
    qname: str,
    *,
    qname_mode: QnameMode,
) -> None:
    """Brief: Add a qname predicate honoring dialect match mode.

    Inputs:
      - builder: Target WHERE builder.
      - qname: Normalized domain name.
      - qname_mode: exact | subdomain_escaped (see QnameMode for semantics).

    Outputs:
      - None.

    Raises:
      - ValueError: Unknown qname_mode (fail-closed; the unescaped "subdomain"
        mode was removed by audit #17).
    """

    name = str(qname)
    if qname_mode == "exact":
        builder.add("name_eq", name)
        return
    if qname_mode == "subdomain_escaped":
        builder.add("name_eq_or_subdomain_esc", name, f"%.{like_escape(name)}")
        return
    raise ValueError(f"unknown qname_mode: {qname_mode!r}")


def build_query_log_select_where(
    *,
    placeholder: object,
    qname_mode: QnameMode,
    client_ip: str | None = None,
    qtype: str | None = None,
    qname: str | None = None,
    rcode: str | None = None,
    status: str | None = None,
    source: str | None = None,
    ede_code: int | None = None,
    ede_code_invalid: bool = False,
    has_ede_code_filter: bool = False,
    listener_id: str | None = None,
    protocol: str | None = None,
    upstream: str | None = None,
    min_latency_ms: float | None = None,
    max_latency_ms: float | None = None,
    start_ts: float | None = None,
    end_ts: float | None = None,
    like_escape_sql: str | None = LIKE_ESCAPE_SQL_STANDARD,
) -> tuple[str, list[Any]]:
    """Brief: Build select_query_log WHERE SQL and bind params.

    Inputs:
      - placeholder: '?' or '%s'.
      - qname_mode: Dialect qname match mode (see QnameMode; all query-log
        paths pass "subdomain_escaped" — name plus subdomains, escaped).
      - client_ip/qtype/qname/rcode/status/source: Optional filter values
        (each <= MAX_QUERY_LOG_FILTER_LENGTH characters; ValueError beyond).
      - ede_code/ede_code_invalid/has_ede_code_filter: EDE filter state.
      - listener_id: Optional exact listener bind address ("host:port") filter.
      - protocol: Optional transport name ("udp"/"tcp"/"dot"/"doh") filter,
        matched case-insensitively. The aliases "secure" (dot+doh) and
        "insecure" (udp+tcp) expand to the PROTOCOL_FILTER_GROUPS members.
      - upstream: Optional upstream identifier filter, matched
        case-insensitively against the stored upstream_id.
      - min_latency_ms/max_latency_ms/start_ts/end_ts: Optional bounds.
      - like_escape_sql: ESCAPE literal from ALLOWED_LIKE_ESCAPE_SQL, or None
        to omit the ESCAPE clause (MySQL/MariaDB backends pass None).

    Outputs:
      - tuple[str, list[Any]]: (where_sql, params) for execute().
    """

    b = QueryLogWhereBuilder(placeholder, like_escape_sql=like_escape_sql)
    if client_ip:
        b.add("client_ip_eq", _validated_filter(client_ip, "client_ip"))
    if qtype:
        b.add("qtype_eq", _validated_filter(qtype, "qtype"))
    if qname:
        _add_qname(b, _validated_filter(qname, "qname"), qname_mode=qname_mode)
    if rcode:
        b.add("rcode_eq", _validated_filter(rcode, "rcode"))
    if status:
        # status_eq_lower compares against LOWER(column); lowercase the bound
        # value here so mixed-case input cannot silently miss (audit #31).
        b.add("status_eq_lower", _validated_filter(status, "status").lower())
    if source:
        b.add(
            "source_in_result_json",
            *_source_like_params(_validated_filter(source, "source")),
        )
    if has_ede_code_filter:
        if ede_code_invalid or ede_code is None:
            b.add("never_match")
        else:
            b.add("ede_code_in_result_json", *_ede_code_like_params(int(ede_code)))
    if listener_id:
        b.add("listener_id_eq", _validated_filter(listener_id, "listener_id"))
    if protocol:
        # Lowercase the bound value so mixed-case input cannot silently miss;
        # "secure"/"insecure" expand to their transport groups.
        proto = _validated_filter(protocol, "protocol").lower()
        group = PROTOCOL_FILTER_GROUPS.get(proto)
        if group is not None:
            b.add("protocol_in_lower", *group)
        else:
            b.add("protocol_eq_lower", proto)
    if upstream:
        # upstream_id_eq_lower compares against LOWER(column); lowercase the
        # bound value so mixed-case input cannot silently miss.
        b.add("upstream_id_eq_lower", _validated_filter(upstream, "upstream").lower())
    if min_latency_ms is not None:
        b.add("latency_ms_ge", min_latency_ms)
    if max_latency_ms is not None:
        b.add("latency_ms_le", max_latency_ms)
    if start_ts is not None:
        b.add("ts_ge", start_ts)
    if end_ts is not None:
        b.add("ts_lt", end_ts)
    return b.as_pair()


def build_query_log_clear_where(
    normalized_filters: Mapping[str, Any],
    *,
    placeholder: object,
    qname_mode: QnameMode,
    like_escape_sql: str | None = LIKE_ESCAPE_SQL_STANDARD,
) -> tuple[str, list[Any]]:
    """Brief: Build clear_query_log WHERE SQL from normalized filters.

    Inputs:
      - normalized_filters: Mapping possibly containing before_ts, client_ip,
        qname, qtype, rcode, status, listener_id, protocol (text filters <=
        MAX_QUERY_LOG_FILTER_LENGTH characters; ValueError beyond, audit #26).
        protocol expands the "secure"/"insecure" aliases to their
        PROTOCOL_FILTER_GROUPS members.
      - placeholder: '?' or '%s'.
      - qname_mode: Required (audit #24): how qname filters match; every clear
        path passes "subdomain_escaped" (audit #17).
      - like_escape_sql: ESCAPE literal from ALLOWED_LIKE_ESCAPE_SQL, or None
        to omit the ESCAPE clause (MySQL/MariaDB pass None: backslash is the
        default LIKE escape character there, the literal `'\\'` is an
        unterminated string under the default sql_mode, and a quote adjacent
        to a backslash breaks the connector's placeholder counting).

    Outputs:
      - tuple[str, list[Any]]: (where_sql, params).

    Raises:
      - ValueError: When a text filter exceeds MAX_QUERY_LOG_FILTER_LENGTH.
    """

    b = QueryLogWhereBuilder(placeholder, like_escape_sql=like_escape_sql)
    if "before_ts" in normalized_filters:
        b.add("ts_lt", float(normalized_filters["before_ts"]))
    if "client_ip" in normalized_filters:
        b.add(
            "client_ip_eq",
            _validated_filter(normalized_filters["client_ip"], "client_ip"),
        )
    if "qname" in normalized_filters:
        _add_qname(
            b,
            _validated_filter(normalized_filters["qname"], "qname"),
            qname_mode=qname_mode,
        )
    if "qtype" in normalized_filters:
        b.add("qtype_eq", _validated_filter(normalized_filters["qtype"], "qtype"))
    if "rcode" in normalized_filters:
        b.add("rcode_eq", _validated_filter(normalized_filters["rcode"], "rcode"))
    if "status" in normalized_filters:
        # Lowercase the bound value: status_eq_lower compares LOWER(column)
        # (audit #31).
        b.add(
            "status_eq_lower",
            _validated_filter(normalized_filters["status"], "status").lower(),
        )
    if "listener_id" in normalized_filters:
        b.add(
            "listener_id_eq",
            _validated_filter(normalized_filters["listener_id"], "listener_id"),
        )
    if "protocol" in normalized_filters:
        # Lowercase the bound value; "secure"/"insecure" expand to their
        # transport groups so clear matches exactly the filtered view.
        proto = _validated_filter(normalized_filters["protocol"], "protocol").lower()
        group = PROTOCOL_FILTER_GROUPS.get(proto)
        if group is not None:
            b.add("protocol_in_lower", *group)
        else:
            b.add("protocol_eq_lower", proto)
    return b.as_pair()


def build_query_log_aggregate_where(
    *,
    placeholder: object,
    qname_mode: QnameMode,
    start_ts: float,
    end_ts: float,
    client_ip: str | None = None,
    qtype: str | None = None,
    qname: str | None = None,
    rcode: str | None = None,
    listener_id: str | None = None,
    protocol: str | None = None,
    like_escape_sql: str | None = LIKE_ESCAPE_SQL_STANDARD,
) -> tuple[str, list[Any]]:
    """Brief: Build aggregate_query_log_counts WHERE SQL and bind params.

    Inputs:
      - placeholder: '?' or '%s'.
      - qname_mode: Dialect qname match mode (see QnameMode; all query-log
        paths pass "subdomain_escaped" — name plus subdomains, escaped).
      - start_ts/end_ts: Inclusive/exclusive window bounds (always applied).
      - client_ip/qtype/qname/rcode: Optional filters.
      - listener_id: Optional exact listener bind address ("host:port") filter.
      - protocol: Optional transport name filter, matched case-insensitively;
        the aliases "secure" (dot+doh) and "insecure" (udp+tcp) expand to the
        PROTOCOL_FILTER_GROUPS members.
      - like_escape_sql: ESCAPE literal from ALLOWED_LIKE_ESCAPE_SQL, or None
        to omit the ESCAPE clause (MySQL/MariaDB backends pass None).

    Outputs:
      - tuple[str, list[Any]]: (where_sql, params); where_sql always has WHERE.
    """

    b = QueryLogWhereBuilder(placeholder, like_escape_sql=like_escape_sql)
    b.add("ts_ge", float(start_ts))
    b.add("ts_lt", float(end_ts))
    if client_ip:
        b.add("client_ip_eq", client_ip)
    if qtype:
        b.add("qtype_eq", qtype)
    if qname:
        _add_qname(b, qname, qname_mode=qname_mode)
    if rcode:
        b.add("rcode_eq", rcode)
    if listener_id:
        b.add("listener_id_eq", listener_id)
    if protocol:
        proto = protocol.lower()
        group = PROTOCOL_FILTER_GROUPS.get(proto)
        if group is not None:
            b.add("protocol_in_lower", *group)
        else:
            b.add("protocol_eq_lower", proto)
    return b.as_pair()
