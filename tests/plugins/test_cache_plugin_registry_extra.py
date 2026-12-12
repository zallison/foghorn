"""Brief: Gap-coverage tests for foghorn.plugins.cache.registry error branches.

Inputs:
  - None

Outputs:
  - None; covers duplicate-alias discovery, dotted-path resolution, and
    load_cache_plugin config validation branches.
"""

from __future__ import annotations

import sys
import types

import pytest

from foghorn.plugins.cache import registry as cache_registry
from foghorn.plugins.cache.base import CachePlugin
from foghorn.plugins.cache.registry import (
    discover_cache_plugins,
    get_cache_plugin_class,
    load_cache_plugin,
)

_FAKE_MOD_NAME = "foghorn.plugins.cache._gap_fake_dup"


class _DupA(CachePlugin):
    """Brief: First fake plugin claiming the shared alias.

    Inputs:
      - None.

    Outputs:
      - _DupA instance; class-level aliases used for registry collision tests.
    """

    aliases = ("_gap_shared_alias",)


class _DupB(CachePlugin):
    """Brief: Second fake plugin claiming the same alias (collision).

    Inputs:
      - None.

    Outputs:
      - _DupB instance; class-level aliases used for registry collision tests.
    """

    aliases = ("_gap_shared_alias",)


@pytest.fixture()
def _fake_dup_module(monkeypatch: pytest.MonkeyPatch):
    """Brief: Register a synthetic cache package module with colliding plugins.

    Inputs:
      - monkeypatch: Pytest monkeypatch fixture.

    Outputs:
      - None; yields the synthetic module name for discovery tests.
    """

    fake_mod = types.ModuleType(_FAKE_MOD_NAME)
    fake_mod._DupA = _DupA
    fake_mod._DupB = _DupB
    monkeypatch.setitem(sys.modules, _FAKE_MOD_NAME, fake_mod)
    monkeypatch.setattr(
        cache_registry,
        "_iter_cache_plugin_modules",
        lambda package_name="fake": iter([_FAKE_MOD_NAME]),
    )


def test_discover_cache_plugins_raises_on_duplicate_alias(_fake_dup_module) -> None:
    """Brief: Two plugins claiming one alias abort discovery with ValueError.

    Inputs:
      - _fake_dup_module: Fixture registering the colliding fake module.

    Outputs:
      - None; asserts the duplicate-alias branch raises with both claimants.
    """

    with pytest.raises(ValueError, match="Duplicate cache plugin alias"):
        discover_cache_plugins(package_name="fake-dup-pkg")


def test_discover_cache_plugins_registers_fake_aliases(_fake_dup_module) -> None:
    """Brief: Non-colliding aliases from a synthetic module are registered.

    Inputs:
      - _fake_dup_module: Fixture registering the fake module.

    Outputs:
      - None; asserts the shared alias maps to one of the fake classes.
    """

    # Re-register with only one class claiming the alias by clearing DupB.
    sys.modules[_FAKE_MOD_NAME]._DupB = None  # type: ignore[attr-defined]

    reg = discover_cache_plugins(package_name="fake-single-pkg")

    assert reg.get("_gap_shared_alias") is _DupA


def test_get_cache_plugin_class_dotted_path_returns_class() -> None:
    """Brief: A dotted import path resolves to the referenced CachePlugin class.

    Inputs:
      - None.

    Outputs:
      - None; asserts the class is returned for a valid dotted path.
    """

    cls = get_cache_plugin_class("foghorn.plugins.cache.in_memory_ttl.InMemoryTTLCache")
    assert cls.__name__ == "InMemoryTTLCache"


@pytest.mark.parametrize("ident", [".Leading", "Trailing."])
def test_get_cache_plugin_class_malformed_dotted_path_raises(ident: str) -> None:
    """Brief: Dotted paths missing module or class parts are rejected.

    Inputs:
      - ident: Malformed dotted identifier.

    Outputs:
      - None; asserts ValueError for both malformed shapes.
    """

    with pytest.raises(ValueError, match="Invalid cache plugin path"):
        get_cache_plugin_class(ident)


def test_get_cache_plugin_class_dotted_path_wrong_type_raises() -> None:
    """Brief: A dotted path to a non-CachePlugin class raises TypeError.

    Inputs:
      - None.

    Outputs:
      - None; asserts the issubclass guard rejects foreign classes.
    """

    with pytest.raises(TypeError, match="not a CachePlugin subclass"):
        get_cache_plugin_class("collections.OrderedDict")


def test_get_cache_plugin_class_unknown_alias_raises_with_suggestions() -> None:
    """Brief: An unknown alias raises KeyError listing known aliases.

    Inputs:
      - None.

    Outputs:
      - None; asserts the KeyError branch for unrecognized aliases.
    """

    with pytest.raises(KeyError, match="Unknown cache plugin alias"):
        get_cache_plugin_class("definitely_not_a_cache_plugin")


@pytest.mark.parametrize("cfg", [{"class": "x"}, {"type": "x"}])
def test_load_cache_plugin_rejects_class_and_type_keys(cfg: dict) -> None:
    """Brief: Legacy 'class'/'type' cache config keys are rejected.

    Inputs:
      - cfg: Cache config dict using a removed key.

    Outputs:
      - None; asserts ValueError guiding operators to 'module'.
    """

    with pytest.raises(ValueError, match="no longer supported"):
        load_cache_plugin(cfg)


def test_load_cache_plugin_null_module_means_none_cache() -> None:
    """Brief: An explicit null module selects the disabling (none) cache plugin.

    Inputs:
      - None.

    Outputs:
      - None; asserts a CachePlugin instance is built for module=null.
    """

    plugin = load_cache_plugin({"module": None})
    assert isinstance(plugin, CachePlugin)


def test_load_cache_plugin_blank_module_defaults_to_in_memory() -> None:
    """Brief: A blank/whitespace module string falls back to the default cache.

    Inputs:
      - None.

    Outputs:
      - None; asserts the in_memory_ttl default is used for blank module text.
    """

    plugin = load_cache_plugin({"module": "   "})
    assert plugin.__class__.__name__ == "InMemoryTTLCache"


def test_load_cache_plugin_non_dict_config_replaced_with_empty() -> None:
    """Brief: A non-dict config value is replaced by {} and the plugin still builds.

    Inputs:
      - None.

    Outputs:
      - None; asserts the subcfg isinstance guard normalizes bad config.
    """

    plugin = load_cache_plugin({"module": "in_memory_ttl", "config": "not-a-dict"})
    assert isinstance(plugin, CachePlugin)


def test_load_cache_plugin_unsupported_type_raises() -> None:
    """Brief: Non-mapping, non-string, non-null cache config raises TypeError.

    Inputs:
      - None.

    Outputs:
      - None; asserts the final type guard in load_cache_plugin.
    """

    with pytest.raises(TypeError, match="must be a mapping, string, or null"):
        load_cache_plugin(12345)  # type: ignore[arg-type]


def test_load_cache_plugin_none_uses_default_in_memory() -> None:
    """Brief: A null cache config builds the default in-memory plugin.

    Inputs:
      - None.

    Outputs:
      - None; asserts the None-config happy path.
    """

    plugin = load_cache_plugin(None)
    assert plugin.__class__.__name__ == "InMemoryTTLCache"


def test_load_cache_plugin_string_alias_builds_plugin() -> None:
    """Brief: A string alias builds the referenced cache plugin.

    Inputs:
      - None.

    Outputs:
      - None; asserts alias-based construction works.
    """

    plugin = load_cache_plugin("in_memory_ttl")
    assert plugin.__class__.__name__ == "InMemoryTTLCache"
