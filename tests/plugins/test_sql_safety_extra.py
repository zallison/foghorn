"""Brief: Additional coverage tests for foghorn.plugins.sql_safety helpers.

Inputs:
  - None (pure-function tests; no I/O, no mocks).

Outputs:
  - None (assertions on validation guard branches).
"""

from __future__ import annotations

import pytest

from foghorn.plugins.sql_safety import (
    DEFAULT_QUERY_LOG_GROUP_BY_COLUMNS,
    resolve_query_log_group_column,
    validate_sql_identifier,
    validate_sql_placeholder,
)


def test_validate_sql_identifier_rejects_non_string() -> None:
    """Brief: A non-string identifier raises ValueError naming the field.

    Inputs:
      - identifier: 42 (int), field_name: "table".

    Outputs:
      - None (pytest.raises on ValueError).
    """

    with pytest.raises(ValueError, match="table must be a string"):
        validate_sql_identifier(42, field_name="table")


def test_validate_sql_identifier_rejects_none() -> None:
    """Brief: None identifier raises ValueError (not treated as empty string).

    Inputs:
      - identifier: None.

    Outputs:
      - None (pytest.raises on ValueError).
    """

    with pytest.raises(ValueError, match="must be a string"):
        validate_sql_identifier(None)


def test_validate_sql_identifier_rejects_blank() -> None:
    """Brief: Whitespace-only identifier is rejected after stripping.

    Inputs:
      - identifier: "   ".

    Outputs:
      - None (pytest.raises on ValueError).
    """

    with pytest.raises(ValueError, match="non-empty"):
        validate_sql_identifier("   ")


def test_validate_sql_identifier_rejects_too_long() -> None:
    """Brief: Identifier longer than max_length raises ValueError.

    Inputs:
      - identifier: 64-character name, max_length: 63.

    Outputs:
      - None (pytest.raises on ValueError mentioning the limit).
    """

    with pytest.raises(ValueError, match="<= 63 characters"):
        validate_sql_identifier("a" * 64, max_length=63)


def test_validate_sql_identifier_strips_and_accepts() -> None:
    """Brief: Surrounding whitespace is trimmed from a valid identifier.

    Inputs:
      - identifier: "  query_log  ".

    Outputs:
      - None (returns the trimmed identifier).
    """

    assert validate_sql_identifier("  query_log  ") == "query_log"


def test_validate_sql_placeholder_rejects_non_string() -> None:
    """Brief: A non-string placeholder raises ValueError.

    Inputs:
      - placeholder: 42.

    Outputs:
      - None (pytest.raises on ValueError).
    """

    with pytest.raises(ValueError, match="placeholder must be a string"):
        validate_sql_placeholder(42, allowed_placeholders=["%s", "?"])


def test_validate_sql_placeholder_rejects_unlisted() -> None:
    """Brief: A placeholder outside the allowlist raises ValueError.

    Inputs:
      - placeholder: "%(name)s", allowed: ("%s", "?").

    Outputs:
      - None (pytest.raises listing the allowed tokens).
    """

    with pytest.raises(ValueError, match=r"one of \[%s, \?\]"):
        validate_sql_placeholder("%(name)s", allowed_placeholders=["%s", "?"])


def test_validate_sql_placeholder_ignores_blank_allowed_entries() -> None:
    """Brief: Blank entries in the allowlist are dropped before matching.

    Inputs:
      - placeholder: "%s", allowed: ["  ", "%s"].

    Outputs:
      - None (returns the stripped token).
    """

    assert validate_sql_placeholder("%s", allowed_placeholders=["  ", "%s"]) == "%s"


def test_resolve_group_column_none_and_blank_return_none() -> None:
    """Brief: None and blank group_by both resolve to (None, None).

    Inputs:
      - group_by: None, then "   ".

    Outputs:
      - None (assertions on the returned tuple).
    """

    assert resolve_query_log_group_column(None) == (None, None)
    assert resolve_query_log_group_column("   ") == (None, None)


def test_resolve_group_column_unknown_and_custom_mapping() -> None:
    """Brief: Unknown keys resolve to None; custom mappings override defaults.

    Inputs:
      - group_by: "bogus" (unknown), then "qtype" with a custom mapping.

    Outputs:
      - None (assertions on the returned tuple).
    """

    assert resolve_query_log_group_column("bogus") == (None, None)

    column, label = resolve_query_log_group_column(
        "QTYPE",
        mapping={"qtype": "q_type_col"},
    )
    assert column == "q_type_col"
    assert label == "qtype"


def test_default_mapping_covers_expected_keys() -> None:
    """Brief: Default group-by mapping resolves every documented key.

    Inputs:
      - group_by: each key of DEFAULT_QUERY_LOG_GROUP_BY_COLUMNS.

    Outputs:
      - None (assertions on resolved column names).
    """

    for key in DEFAULT_QUERY_LOG_GROUP_BY_COLUMNS:
        column, label = resolve_query_log_group_column(key)
        assert column == DEFAULT_QUERY_LOG_GROUP_BY_COLUMNS[key]
        assert label == key
