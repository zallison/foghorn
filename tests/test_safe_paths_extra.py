"""Brief: Additional coverage tests for safe-path containment helpers.

Inputs:
  - None (tmp_path files; module-global data_root is not mutated).

Outputs:
  - None (assertions on blank-path, must_exist and list-enforcement branches).
"""

from __future__ import annotations

import pytest

from foghorn.utils import safe_paths


def test_resolve_data_root_blank_returns_none() -> None:
    """Brief: Empty and whitespace data_root values normalize to None.

    Inputs:
      - raw: None, "", "   ".

    Outputs:
      - None (assertions on the returned value).
    """

    assert safe_paths.resolve_data_root(None) is None
    assert safe_paths.resolve_data_root("") is None
    assert safe_paths.resolve_data_root("   ") is None


def test_resolve_data_root_absolute_value() -> None:
    """Brief: A non-empty data_root resolves to an absolute path.

    Inputs:
      - raw: relative path string.

    Outputs:
      - None (assertions on absoluteness).
    """

    resolved = safe_paths.resolve_data_root("var/foghorn")
    assert resolved is not None
    assert resolved.startswith("/")


def test_enforce_data_root_path_rejects_empty() -> None:
    """Brief: Empty path values raise ValueError naming the kind.

    Inputs:
      - path: "", None; kind: "EtcHosts file".

    Outputs:
      - None (pytest.raises on ValueError for each).
    """

    with pytest.raises(ValueError, match="EtcHosts file path must be a non-empty"):
        safe_paths.enforce_data_root_path("", kind="EtcHosts file")
    with pytest.raises(ValueError, match="must be a non-empty"):
        safe_paths.enforce_data_root_path(None, kind="x")


def test_enforce_data_root_path_must_exist(tmp_path) -> None:
    """Brief: must_exist rejects missing files and accepts existing ones.

    Inputs:
      - missing path vs an existing file under tmp_path.

    Outputs:
      - None (assertions on the raise and the resolved path).
    """

    missing = tmp_path / "missing.json"
    with pytest.raises(ValueError, match="does not exist or is not a file"):
        safe_paths.enforce_data_root_path(
            str(missing), data_root=str(tmp_path), kind="JSON log", must_exist=True
        )

    existing = tmp_path / "q.json"
    existing.write_text("{}")
    resolved = safe_paths.enforce_data_root_path(
        "q.json", data_root=str(tmp_path), kind="JSON log", must_exist=True
    )
    assert resolved == str(existing.resolve())


def test_enforce_data_root_paths_resolves_in_order(tmp_path) -> None:
    """Brief: List enforcement resolves every entry under data_root.

    Inputs:
      - paths: two relative names; data_root: tmp_path.

    Outputs:
      - None (assertions on the ordered absolute result).
    """

    a = tmp_path / "a.json"
    a.write_text("{}")
    result = safe_paths.enforce_data_root_paths(
        ["a.json", "b.json"], data_root=str(tmp_path), kind="JSON log"
    )
    assert result == [str(a.resolve()), str((tmp_path / "b.json").resolve())]


def test_enforce_data_root_paths_empty_inputs() -> None:
    """Brief: None and empty lists produce empty results.

    Inputs:
      - paths: None, then [].

    Outputs:
      - None (assertions on the empty list results).
    """

    assert safe_paths.enforce_data_root_paths(None) == []
    assert safe_paths.enforce_data_root_paths([]) == []


def test_enforce_data_root_path_escape_still_rejected(tmp_path) -> None:
    """Brief: A relative path that escapes data_root is rejected.

    Inputs:
      - path: "../outside.json"; data_root: tmp_path.

    Outputs:
      - None (pytest.raises on ValueError).
    """

    with pytest.raises(ValueError, match="must be under data_root"):
        safe_paths.enforce_data_root_path(
            "../outside.json", data_root=str(tmp_path), kind="x"
        )
