"""Brief: Additional coverage tests for the query-log backend registry.

Inputs:
  - None (fake modules installed via sys.modules; no real backend I/O).

Outputs:
  - None (assertions on discovery and identifier-resolution branches).
"""

from __future__ import annotations

import sys
import types

import pytest

import foghorn.plugins.querylog.registry as registry_mod
from foghorn.plugins.querylog.base import BaseStatsStore


def _make_module(monkeypatch: pytest.MonkeyPatch, name: str) -> types.ModuleType:
    """Brief: Install an empty fake module under the querylog package.

    Inputs:
      - monkeypatch: fixture used so sys.modules is restored after the test.
      - name: Dotted module name to register.

    Outputs:
      - types.ModuleType: The installed fake module.
    """

    mod = types.ModuleType(name)
    monkeypatch.setitem(sys.modules, name, mod)
    return mod


def test_discover_skips_empty_aliases(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: Blank alias entries are skipped instead of registered.

    Inputs:
      - Fake module with one backend whose aliases include "" and "  ".

    Outputs:
      - None (assertions on the discovered registry keys).
    """

    mod = _make_module(monkeypatch, "foghorn.plugins.querylog._blank_alias_test")

    class BlankAliasStore(BaseStatsStore):
        aliases = ("", "   ")

    mod.BlankAliasStore = BlankAliasStore
    monkeypatch.setattr(
        registry_mod,
        "_iter_backend_modules",
        lambda pkg: ["foghorn.plugins.querylog._blank_alias_test"],
    )

    registry = registry_mod.discover_stats_backends()
    assert "" not in registry
    assert "blank_alias" in registry
    assert registry["blank_alias"] is BlankAliasStore


def test_discover_rejects_duplicate_alias(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Two backends claiming one alias raise ValueError.

    Inputs:
      - Fake module with two backends both claiming "dupalias".

    Outputs:
      - None (pytest.raises on ValueError naming both classes).
    """

    mod = _make_module(monkeypatch, "foghorn.plugins.querylog._dup_alias_test")

    class FirstStore(BaseStatsStore):
        aliases = ("dupalias",)

    class SecondStore(BaseStatsStore):
        aliases = ("dupalias",)

    mod.FirstStore = FirstStore
    mod.SecondStore = SecondStore
    monkeypatch.setattr(
        registry_mod,
        "_iter_backend_modules",
        lambda pkg: ["foghorn.plugins.querylog._dup_alias_test"],
    )

    with pytest.raises(ValueError, match="Duplicate stats backend alias"):
        registry_mod.discover_stats_backends()


def test_get_backend_class_via_dotted_path() -> None:
    """Brief: A dotted import path resolves to the backend class.

    Inputs:
      - identifier: "foghorn.plugins.querylog.base.BaseStatsStore".

    Outputs:
      - None (assertions on the resolved class).
    """

    cls = registry_mod.get_stats_backend_class(
        "foghorn.plugins.querylog.base.BaseStatsStore"
    )
    assert cls is BaseStatsStore


def test_get_backend_class_rejects_malformed_paths() -> None:
    """Brief: Dotted paths missing module or class name raise ValueError.

    Inputs:
      - identifier: ".BaseStatsStore", then "foghorn.plugins.querylog.".

    Outputs:
      - None (pytest.raises on ValueError for each).
    """

    with pytest.raises(ValueError, match="Invalid stats backend path"):
        registry_mod.get_stats_backend_class(".BaseStatsStore")
    with pytest.raises(ValueError, match="Invalid stats backend path"):
        registry_mod.get_stats_backend_class("foghorn.plugins.querylog.")


def test_get_backend_class_rejects_non_subclass() -> None:
    """Brief: A dotted path to a non-backend class raises TypeError.

    Inputs:
      - identifier: "builtins.ValueError" (a class, not a BaseStatsStore).

    Outputs:
      - None (pytest.raises on TypeError).
    """

    with pytest.raises(TypeError, match="not a BaseStatsStore subclass"):
        registry_mod.get_stats_backend_class("builtins.ValueError")


def test_get_backend_class_unknown_alias_suggests() -> None:
    """Brief: An unknown alias raises KeyError with close-match suggestions.

    Inputs:
      - identifier: "sqlite_stro" against a registry containing "sqlite_store".

    Outputs:
      - None (pytest.raises on KeyError with suggestions).
    """

    class SqliteStore(BaseStatsStore):
        pass

    registry = {"sqlite_store": SqliteStore}
    with pytest.raises(KeyError, match="sqlite_stor"):
        registry_mod.get_stats_backend_class("sqlite_stro", registry=registry)
