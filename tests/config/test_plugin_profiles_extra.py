"""Brief: Gap-coverage tests for foghorn.config.plugin_profiles loader branches.

Inputs:
  - None

Outputs:
  - None; covers namespaced profile keys, built-in resource fallbacks, YAML
    error handling, and profile merge/resolve edge cases.
"""

from __future__ import annotations

import importlib.resources
from pathlib import Path

import pytest

import foghorn.config.plugin_profiles as profiles_mod
from foghorn.config.plugin_profiles import (
    _load_profiles_from_file,
    load_builtin_profiles,
    resolve_plugin_profile,
)


def _write_yaml(path: Path, text: str) -> Path:
    """Brief: Write raw YAML text to a path and return it.

    Inputs:
      - path: Destination file path.
      - text: Raw YAML document text.

    Outputs:
      - Path: The written file path.
    """

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def test_load_profiles_from_file_namespaced_keys(tmp_path: Path) -> None:
    """Brief: Dotted keys are split into plugin-type/profile-name nesting.

    Inputs:
      - tmp_path: Pytest temporary directory fixture.

    Outputs:
      - None; asserts namespaced keys nest while flat keys stay top-level.
    """

    file_path = _write_yaml(
        tmp_path / "profiles.yaml",
        "rate_limit.lan:\n  global_max_rps: 50\nrate_limit.home:\n  min_enforce_rps: 4\nflat_key: 3\n",
    )

    profiles = _load_profiles_from_file(str(file_path))

    assert profiles == {
        "rate_limit": {"lan": {"global_max_rps": 50}, "home": {"min_enforce_rps": 4}},
        "flat_key": 3,
    }


def test_load_builtin_profiles_resource_not_mapping_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Brief: A built-in profile resource that is not a mapping raises ValueError.

    Inputs:
      - tmp_path: Pytest temporary directory fixture.
      - monkeypatch: Pytest monkeypatch fixture used to redirect resources.files.

    Outputs:
      - None; asserts the non-mapping guard raises for list-shaped YAML.
    """

    _write_yaml(tmp_path / "rate_limit_profiles.yaml", "- 1\n- 2\n")
    monkeypatch.setattr(
        importlib.resources, "files", lambda package: tmp_path  # type: ignore[arg-type]
    )

    with pytest.raises(ValueError, match="is not a mapping"):
        load_builtin_profiles("rate_limit")


def test_load_builtin_profiles_resource_yaml_error_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Brief: Broken YAML in the built-in resource surface raises ValueError.

    Inputs:
      - tmp_path: Pytest temporary directory fixture.
      - monkeypatch: Pytest monkeypatch fixture used to redirect resources.files.

    Outputs:
      - None; asserts the YAMLError branch converts to ValueError.
    """

    _write_yaml(tmp_path / "rate_limit_profiles.yaml", "key: [unclosed\n")
    monkeypatch.setattr(
        importlib.resources, "files", lambda package: tmp_path  # type: ignore[arg-type]
    )

    with pytest.raises(ValueError, match="Failed to parse built-in profile file"):
        load_builtin_profiles("rate_limit")


def test_load_builtin_profiles_resource_missing_falls_through_to_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Brief: Missing resources, resolve file, and alt dir all yield an empty mapping.

    Inputs:
      - tmp_path: Pytest temporary directory fixture.
      - monkeypatch: Pytest monkeypatch fixture used to neutralize every lookup.

    Outputs:
      - None; asserts the FileNotFoundError pass-branch and final {} result.
    """

    def _missing(package: object) -> Path:
        raise FileNotFoundError(package)

    monkeypatch.setattr(importlib.resources, "files", _missing)  # type: ignore[arg-type]
    import foghorn.plugins.resolve as resolve_pkg

    monkeypatch.setattr(resolve_pkg, "__file__", str(tmp_path / "pkg" / "__init__.py"))
    monkeypatch.setattr(
        profiles_mod, "__file__", str(tmp_path / "cfg" / "plugin_profiles.py")
    )

    assert load_builtin_profiles("no_such_type") == {}


def test_load_builtin_profiles_resolve_dir_fallback_loads_yaml(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Brief: The resolve-package directory fallback loads its profile YAML.

    Inputs:
      - tmp_path: Pytest temporary directory fixture.
      - monkeypatch: Pytest monkeypatch fixture used to steer both fallbacks.

    Outputs:
      - None; asserts profiles come from the resolve-dir YAML file.
    """

    def _missing(package: object) -> Path:
        raise FileNotFoundError(package)

    monkeypatch.setattr(importlib.resources, "files", _missing)  # type: ignore[arg-type]
    import foghorn.plugins.resolve as resolve_pkg

    monkeypatch.setattr(resolve_pkg, "__file__", str(tmp_path / "pkg" / "__init__.py"))
    _write_yaml(tmp_path / "pkg" / "mytype_profiles.yaml", "default:\n  x: 1\n")

    profiles = load_builtin_profiles("mytype")

    assert profiles == {"default": {"x": 1}}


def test_load_builtin_profiles_resolve_dir_yaml_error_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Brief: Broken YAML in the resolve-dir fallback raises ValueError.

    Inputs:
      - tmp_path: Pytest temporary directory fixture.
      - monkeypatch: Pytest monkeypatch fixture used to steer the fallback.

    Outputs:
      - None; asserts the fallback YAMLError branch raises.
    """

    def _missing(package: object) -> Path:
        raise FileNotFoundError(package)

    monkeypatch.setattr(importlib.resources, "files", _missing)  # type: ignore[arg-type]
    import foghorn.plugins.resolve as resolve_pkg

    monkeypatch.setattr(resolve_pkg, "__file__", str(tmp_path / "pkg" / "__init__.py"))
    _write_yaml(tmp_path / "pkg" / "mytype_profiles.yaml", "a: [1\n")

    with pytest.raises(ValueError, match="Failed to parse built-in profile file"):
        load_builtin_profiles("mytype")


def test_load_builtin_profiles_resolve_dir_not_mapping_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Brief: A non-mapping YAML in the resolve-dir fallback raises ValueError.

    Inputs:
      - tmp_path: Pytest temporary directory fixture.
      - monkeypatch: Pytest monkeypatch fixture used to steer the fallback.

    Outputs:
      - None; asserts the non-mapping guard in the resolve-dir branch.
    """

    def _missing(package: object) -> Path:
        raise FileNotFoundError(package)

    monkeypatch.setattr(importlib.resources, "files", _missing)  # type: ignore[arg-type]
    import foghorn.plugins.resolve as resolve_pkg

    monkeypatch.setattr(resolve_pkg, "__file__", str(tmp_path / "pkg" / "__init__.py"))
    _write_yaml(tmp_path / "pkg" / "mytype_profiles.yaml", "- 1\n- 2\n")

    with pytest.raises(ValueError, match="is not a mapping"):
        load_builtin_profiles("mytype")


def test_load_builtin_profiles_alt_dir_fallback_loads_yaml(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Brief: The module-tree alt-directory fallback loads its profile YAML.

    Inputs:
      - tmp_path: Pytest temporary directory fixture.
      - monkeypatch: Pytest monkeypatch fixture used to reach the third fallback.

    Outputs:
      - None; asserts profiles come from the alt plugins/resolve directory.
    """

    def _missing(package: object) -> Path:
        raise OSError(package)

    monkeypatch.setattr(importlib.resources, "files", _missing)  # type: ignore[arg-type]
    import foghorn.plugins.resolve as resolve_pkg

    monkeypatch.setattr(resolve_pkg, "__file__", None)
    monkeypatch.setattr(
        profiles_mod, "__file__", str(tmp_path / "cfg" / "plugin_profiles.py")
    )
    _write_yaml(
        tmp_path / "plugins" / "resolve" / "mytype_profiles.yaml",
        "default:\n  y: 2\n",
    )

    profiles = load_builtin_profiles("mytype")

    assert profiles == {"default": {"y": 2}}


def test_load_builtin_profiles_alt_dir_yaml_error_reraises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Brief: Broken YAML in the alt-directory fallback re-raises as ValueError.

    Inputs:
      - tmp_path: Pytest temporary directory fixture.
      - monkeypatch: Pytest monkeypatch fixture used to reach the third fallback.

    Outputs:
      - None; asserts the ValueError re-raise branch inside the alt loader.
    """

    def _missing(package: object) -> Path:
        raise FileNotFoundError(package)

    monkeypatch.setattr(importlib.resources, "files", _missing)  # type: ignore[arg-type]
    import foghorn.plugins.resolve as resolve_pkg

    monkeypatch.setattr(resolve_pkg, "__file__", None)
    monkeypatch.setattr(
        profiles_mod, "__file__", str(tmp_path / "cfg" / "plugin_profiles.py")
    )
    _write_yaml(tmp_path / "plugins" / "resolve" / "mytype_profiles.yaml", "a: [1\n")

    with pytest.raises(ValueError, match="Failed to parse built-in profile file"):
        load_builtin_profiles("mytype")


def test_load_builtin_profiles_alt_dir_not_mapping_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Brief: A non-mapping YAML in the alt-directory fallback raises ValueError.

    Inputs:
      - tmp_path: Pytest temporary directory fixture.
      - monkeypatch: Pytest monkeypatch fixture used to reach the third fallback.

    Outputs:
      - None; asserts the non-mapping guard in the alt-directory branch.
    """

    def _missing(package: object) -> Path:
        raise FileNotFoundError(package)

    monkeypatch.setattr(importlib.resources, "files", _missing)  # type: ignore[arg-type]
    import foghorn.plugins.resolve as resolve_pkg

    monkeypatch.setattr(resolve_pkg, "__file__", None)
    monkeypatch.setattr(
        profiles_mod, "__file__", str(tmp_path / "cfg" / "plugin_profiles.py")
    )
    _write_yaml(tmp_path / "plugins" / "resolve" / "mytype_profiles.yaml", "- 1\n")

    with pytest.raises(ValueError, match="is not a mapping"):
        load_builtin_profiles("mytype")


def test_load_builtin_profiles_unusable_module_file_swallows_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Brief: A None module __file__ makes the alt fallback swallow and return {}.

    Inputs:
      - tmp_path: Pytest temporary directory fixture.
      - monkeypatch: Pytest monkeypatch fixture used to break Path(__file__).

    Outputs:
      - None; asserts the generic except-pass branch yields an empty mapping.
    """

    def _missing(package: object) -> Path:
        raise FileNotFoundError(package)

    monkeypatch.setattr(importlib.resources, "files", _missing)  # type: ignore[arg-type]
    import foghorn.plugins.resolve as resolve_pkg

    monkeypatch.setattr(resolve_pkg, "__file__", None)
    monkeypatch.setattr(profiles_mod, "__file__", None)

    assert load_builtin_profiles("mytype") == {}


def test_load_builtin_profiles_unexpected_error_returns_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Non-IO errors from the resource lookup degrade to an empty mapping.

    Inputs:
      - monkeypatch: Pytest monkeypatch fixture used to raise RuntimeError.

    Outputs:
      - None; asserts the outer except-Exception branch logs and returns {}.
    """

    def _explode(package: object) -> Path:
        raise RuntimeError("unexpected")

    monkeypatch.setattr(importlib.resources, "files", _explode)  # type: ignore[arg-type]

    assert load_builtin_profiles("mytype") == {}


def test_resolve_plugin_profile_merges_builtin_with_user_profiles(
    tmp_path: Path,
) -> None:
    """Brief: Builtin and user profile maps merge with user entries winning.

    Inputs:
      - tmp_path: Pytest temporary directory fixture.

    Outputs:
      - None; asserts the builtin-merge branch feeds profile resolution.
    """

    user_file = _write_yaml(
        tmp_path / "user.yaml",
        "rate_limit:\n  custom:\n    a: 1\n",
    )

    cfg = resolve_plugin_profile("rate_limit", "custom", {"b": 2}, [str(user_file)])

    assert cfg == {"a": 1, "b": 2}


def test_resolve_plugin_profile_unknown_falls_back_to_user_default(
    tmp_path: Path, caplog
) -> None:
    """Brief: An unknown profile warns and uses the merged 'default' profile.

    Inputs:
      - tmp_path: Pytest temporary directory fixture.
      - caplog: Pytest log capture fixture.

    Outputs:
      - None; asserts the user-default branch (241) supplies the config.
    """

    user_file = _write_yaml(
        tmp_path / "user.yaml",
        "rate_limit:\n  default:\n    d: 1\n",
    )

    with caplog.at_level("WARNING", logger=profiles_mod.logger.name):
        cfg = resolve_plugin_profile(
            "rate_limit", "nonexistent_profile", {}, [str(user_file)]
        )

    assert cfg == {"d": 1}
    assert any("Unknown profile" in rec.getMessage() for rec in caplog.records)


def test_resolve_plugin_profile_unknown_without_any_default_returns_explicit(
    caplog,
) -> None:
    """Brief: Unknown profile with no defaults anywhere yields only explicit config.

    Inputs:
      - caplog: Pytest log capture fixture.

    Outputs:
      - None; asserts the empty-profile fallback (245) path.
    """

    with caplog.at_level("WARNING", logger=profiles_mod.logger.name):
        cfg = resolve_plugin_profile(
            "totally_unknown_plugin_type", "nope", {"only": "explicit"}, []
        )

    assert cfg == {"only": "explicit"}
    assert any("Unknown profile" in rec.getMessage() for rec in caplog.records)


def test_resolve_plugin_profile_non_dict_explicit_config_returns_copy() -> None:
    """Brief: A non-dict explicit config bypasses the merge and returns its copy.

    Inputs:
      - None.

    Outputs:
      - None; asserts the trailing explicit_cfg.copy() branch (251).
    """

    class _FakeExplicit:
        def copy(self) -> dict:
            return {"copied": True}

    result = resolve_plugin_profile(
        "rate_limit", "default", _FakeExplicit(), []  # type: ignore[arg-type]
    )

    assert result == {"copied": True}
