"""Best-effort type coercions for raw, untyped configuration values.

Brief:
  Plugin configuration reaches plugin code as ``dict[str, object]`` values
  parsed from YAML/JSON. These helpers narrow such values to concrete types
  without raising: sequence-like values become lists, numbers and numeric
  strings become floats/ints, and anything else is dropped (or reported as
  None) so misconfiguration degrades gracefully instead of crashing plugin
  setup.

Inputs:
  - Raw config values typed as object (typically from ``self.config.get(...)``).

Outputs:
  - ``list[object]`` / ``float | None`` / ``int | None`` for the coerced
    values.
"""

from __future__ import annotations

import logging

logger = logging.getLogger(__name__)


def as_list(value: object, field: str = "") -> list[object]:
    """Brief: Coerce a raw config sequence value into a list of items.

    Inputs:
      - value: Raw config value; expected to be a list, tuple, set, or None.
      - field: Optional config field name, used only to make the warning
        message actionable for operators.

    Outputs:
      - A list of the value's items; an empty list when the value is None or
        is not a sequence. Non-sequence, non-None values log a warning and
        are dropped.
    """
    if isinstance(value, (list, tuple, set)):
        return list(value)
    if value is not None:
        context = f" for {field!r}" if field else ""
        logger.warning(
            "Ignoring config value of type %s%s; expected a list",
            type(value).__name__,
            context,
        )
    return []


def as_float(value: object) -> float | None:
    """Brief: Best-effort float conversion for a raw config value.

    Inputs:
      - value: Raw config value; typically an int, float, or numeric string.

    Outputs:
      - ``float(value)`` when the value is convertible; None for None or any
        value that is not convertible. Callers decide whether to warn.
    """
    if isinstance(value, (int, float, str)):
        try:
            return float(value)
        except (TypeError, ValueError):
            return None
    return None


def as_int(value: object) -> int | None:
    """Brief: Best-effort int conversion for a raw config value.

    Inputs:
      - value: Raw config value; typically an int, float, or numeric string.

    Outputs:
      - ``int(value)`` when the value is convertible (floats truncate);
        None for None, non-finite floats (.inf/NaN), overflow, or other
        non-convertible values. Callers decide whether to warn.
    """
    if isinstance(value, bool):
        # bool is a subclass of int; treat as non-int config noise.
        return int(value)
    if isinstance(value, float):
        try:
            import math

            if not math.isfinite(value):
                return None
        except Exception:
            return None
        try:
            return int(value)
        except (TypeError, ValueError, OverflowError):
            return None
    if isinstance(value, (int, str)):
        try:
            return int(value)
        except (TypeError, ValueError, OverflowError):
            return None
    return None


def as_bool(value: object, default: bool = False) -> bool:
    """Brief: Coerce a config value to bool with string-aware parsing.

    Inputs:
      - value: Candidate boolean-like value; None falls back to default.
      - default: Fallback boolean used when value is None or unrecognized.

    Outputs:
      - bool: Parsed boolean value.
    """

    if value is None:
        return bool(default)
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        text = value.strip().lower()
        if text in {"1", "true", "yes", "on"}:
            return True
        if text in {"0", "false", "no", "off"}:
            return False
    return bool(default)
