"""Brief: Additional coverage tests for the resolve plugin registry.

Inputs:
  - None (fake modules installed via monkeypatch; no real plugin packages are
    scanned).

Outputs:
  - None (assertions on discovery, cache clearing and error-hint branches).
"""

from __future__ import annotations

import types

import pytest

import foghorn.plugins.resolve.registry as registry_mod
from foghorn.plugins.resolve.base import BasePlugin


@pytest.fixture(autouse=True)
def _clear_cache() -> None:
    """Brief: Reset discovery globals around each test.

    Inputs:
      - None.

    Outputs:
      - None (module state is restored after the test).
    """

    registry_mod.clear_plugin_discovery_cache()
    yield
    registry_mod.clear_plugin_discovery_cache()


def _install_fake_importlib(monkeypatch: pytest.MonkeyPatch, import_module) -> None:
    """Brief: Swap the registry module's importlib with a fake.

    Inputs:
      - monkeypatch: fixture used for restoration.
      - import_module: callable replacing importlib.import_module.

    Outputs:
      - None (registry_mod.importlib.import_module is patched).
    """

    monkeypatch.setattr(
        registry_mod, "importlib", types.SimpleNamespace(import_module=import_module)
    )


def test_debug_plugin_discovery_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: The debug env flag controls the discovery hint verbosity.

    Inputs:
      - FOGHORN_DEBUG_PLUGIN_DISCOVERY: unset, "1", "off".

    Outputs:
      - None (assertions on the boolean result).
    """

    monkeypatch.delenv("FOGHORN_DEBUG_PLUGIN_DISCOVERY", raising=False)
    assert registry_mod._debug_plugin_discovery_enabled() is False
    monkeypatch.setenv("FOGHORN_DEBUG_PLUGIN_DISCOVERY", "1")
    assert registry_mod._debug_plugin_discovery_enabled() is True
    monkeypatch.setenv("FOGHORN_DEBUG_PLUGIN_DISCOVERY", "off")
    assert registry_mod._debug_plugin_discovery_enabled() is False


def test_clear_plugin_discovery_cache_clears_everything() -> None:
    """Brief: clear_plugin_discovery_cache(None) resets all globals.

    Inputs:
      - Pre-populated _DISCOVERY_CACHE and error dicts.

    Outputs:
      - None (assertions on the empty globals).
    """

    registry_mod._DISCOVERY_CACHE["foghorn.plugins"] = {"a": BasePlugin}
    registry_mod._DISCOVERY_IMPORT_ERRORS["foghorn.plugins.x"] = "boom"
    registry_mod._DISCOVERY_IMPORT_ERRORS_BY_PACKAGE["foghorn.plugins"] = {
        "foghorn.plugins.x": "boom"
    }
    registry_mod.clear_plugin_discovery_cache()
    assert registry_mod._DISCOVERY_CACHE == {}
    assert registry_mod._DISCOVERY_IMPORT_ERRORS == {}
    assert registry_mod._DISCOVERY_IMPORT_ERRORS_BY_PACKAGE == {}


def test_discover_plugins_skips_missing_third_party(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A missing optional dependency is skipped, not raised.

    Inputs:
      - Fake importlib raising ModuleNotFoundError for "optional_dep".

    Outputs:
      - None (assertions on the empty registry and recorded error).
    """

    def _fake_import(name: str):
        raise ModuleNotFoundError("No module named 'optional_dep'", name="optional_dep")

    _install_fake_importlib(monkeypatch, _fake_import)
    monkeypatch.setattr(
        registry_mod, "_iter_plugin_modules", lambda pkg: ["foghorn.plugins._fake"]
    )
    registry = registry_mod.discover_plugins("foghorn.plugins")
    assert registry == {}
    assert "foghorn.plugins._fake" in registry_mod._DISCOVERY_IMPORT_ERRORS


def test_discover_plugins_raises_on_internal_import_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Import errors inside the foghorn package are re-raised.

    Inputs:
      - Fake importlib raising ModuleNotFoundError for "foghorn.plugins.broken".

    Outputs:
      - None (pytest.raises on ModuleNotFoundError).
    """

    def _fake_import(name: str):
        raise ModuleNotFoundError(
            "No module named 'foghorn.plugins.broken'", name="foghorn.plugins.broken"
        )

    _install_fake_importlib(monkeypatch, _fake_import)
    monkeypatch.setattr(
        registry_mod, "_iter_plugin_modules", lambda pkg: ["foghorn.plugins._fake"]
    )
    with pytest.raises(ModuleNotFoundError):
        registry_mod.discover_plugins("foghorn.plugins")


def test_discover_plugins_strict_raises_on_missing_dependency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Strict mode re-raises even missing optional dependencies.

    Inputs:
      - FOGHORN_STRICT_PLUGIN_DISCOVERY=1; fake importlib raising
        ModuleNotFoundError for "optional_dep".

    Outputs:
      - None (pytest.raises on ModuleNotFoundError).
    """

    def _fake_import(name: str):
        raise ModuleNotFoundError("No module named 'optional_dep'", name="optional_dep")

    _install_fake_importlib(monkeypatch, _fake_import)
    monkeypatch.setattr(
        registry_mod, "_iter_plugin_modules", lambda pkg: ["foghorn.plugins._fake"]
    )
    monkeypatch.setenv("FOGHORN_STRICT_PLUGIN_DISCOVERY", "1")
    with pytest.raises(ModuleNotFoundError):
        registry_mod.discover_plugins("foghorn.plugins")


def test_discover_plugins_rejects_duplicate_alias(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Two plugin classes claiming one alias raise ValueError.

    Inputs:
      - Fake module exposing Alpha and Beta, both claiming "dup".

    Outputs:
      - None (pytest.raises on ValueError naming both classes).
    """

    class Alpha(BasePlugin):
        aliases = ("dup",)

    class Beta(BasePlugin):
        aliases = ("dup",)

    fake_mod = types.ModuleType("foghorn.plugins._dup_alias")
    fake_mod.Alpha = Alpha
    fake_mod.Beta = Beta

    _install_fake_importlib(
        monkeypatch,
        lambda name: (
            fake_mod
            if name.endswith("_dup_alias")
            else (_ for _ in ()).throw(ImportError(name))
        ),
    )
    monkeypatch.setattr(
        registry_mod,
        "_iter_plugin_modules",
        lambda pkg: ["foghorn.plugins._dup_alias"],
    )
    with pytest.raises(ValueError, match="Duplicate plugin alias 'dup'"):
        registry_mod.discover_plugins("foghorn.plugins")


def test_get_plugin_class_unknown_alias_includes_error_sample(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: With discovery errors and debug on, the hint lists samples.

    Inputs:
      - _DISCOVERY_IMPORT_ERRORS populated; FOGHORN_DEBUG_PLUGIN_DISCOVERY=1;
        unknown alias "nope".

    Outputs:
      - None (pytest.raises on KeyError mentioning the sampled module).
    """

    class Known(BasePlugin):
        pass

    registry_mod._DISCOVERY_IMPORT_ERRORS["foghorn.plugins._fake"] = "boom"
    monkeypatch.setenv("FOGHORN_DEBUG_PLUGIN_DISCOVERY", "1")
    with pytest.raises(KeyError, match=r"foghorn\.plugins\._fake \(boom\)"):
        registry_mod.get_plugin_class("nope", registry={"known": Known})


def test_get_plugin_class_unknown_alias_plain_hint() -> None:
    """Brief: Without debug flags, the hint is the generic missing-deps note.

    Inputs:
      - _DISCOVERY_IMPORT_ERRORS populated; debug and strict off; unknown alias.

    Outputs:
      - None (pytest.raises on KeyError with the generic hint).
    """

    class Known(BasePlugin):
        pass

    registry_mod._DISCOVERY_IMPORT_ERRORS["foghorn.plugins._fake"] = "boom"
    with pytest.raises(KeyError, match="missing optional"):
        registry_mod.get_plugin_class("nope", registry={"known": Known})
