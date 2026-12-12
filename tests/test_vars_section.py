"""Brief: Unit tests for foghorn.config.models.vars_section model helpers.

Inputs:
  - None

Outputs:
  - None; validates VarsConfig.model_dump_values behavior.
"""

from __future__ import annotations

from foghorn.config.models.vars_section import (
    VARS_DESCRIPTION,
    VariablesConfig,
    VarsConfig,
)


def test_vars_config_model_dump_values_returns_vars_only() -> None:
    """Brief: model_dump_values returns extra vars and drops comment/id metadata.

    Inputs:
      - None.

    Outputs:
      - None; asserts vars keys survive while metadata fields are removed.
    """

    cfg = VarsConfig.model_validate(
        {"FOO": "bar", "COUNT": 3, "comment": "note", "id": "abc"}
    )

    dumped = cfg.model_dump_values()

    assert dumped == {"FOO": "bar", "COUNT": 3}
    assert "comment" not in dumped
    assert "id" not in dumped


def test_vars_config_model_dump_values_excludes_none_values() -> None:
    """Brief: model_dump_values excludes keys whose values are None.

    Inputs:
      - None.

    Outputs:
      - None; asserts exclude_none semantics for vars payload.
    """

    cfg = VarsConfig.model_validate({"PRESENT": 1, "MISSING": None})

    dumped = cfg.model_dump_values()

    assert dumped == {"PRESENT": 1}


def test_vars_config_model_dump_values_empty_config() -> None:
    """Brief: model_dump_values returns an empty dict for a bare VarsConfig.

    Inputs:
      - None.

    Outputs:
      - None; asserts empty vars payload yields {}.
    """

    cfg = VarsConfig()

    assert cfg.model_dump_values() == {}


def test_variables_config_alias_points_to_vars_config() -> None:
    """Brief: VariablesConfig is an alias of VarsConfig and exposes the dump helper.

    Inputs:
      - None.

    Outputs:
      - None; asserts alias identity and model_dump_values availability.
    """

    assert VariablesConfig is VarsConfig
    cfg = VariablesConfig.model_validate({"A": 1})
    assert cfg.model_dump_values() == {"A": 1}


def test_vars_description_is_nonempty_string() -> None:
    """Brief: VARS_DESCRIPTION is a non-empty descriptive string.

    Inputs:
      - None.

    Outputs:
      - None; asserts the shared field description constant.
    """

    assert isinstance(VARS_DESCRIPTION, str)
    assert VARS_DESCRIPTION.strip() != ""
