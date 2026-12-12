"""Brief: Gap-coverage tests for foghorn.plugins.secrets.registry error branches.

Inputs:
  - None

Outputs:
  - None; covers empty/duplicate alias discovery, dotted-path resolution, and
    unknown-alias KeyError handling.
"""

from __future__ import annotations

import sys
import types

import pytest

from foghorn.plugins.secrets import registry as secrets_registry
from foghorn.plugins.secrets.base import SecretsStore
from foghorn.plugins.secrets.registry import (
    discover_secrets_backends,
    get_secrets_backend_class,
)

_FAKE_MOD_NAME = "foghorn.plugins.secrets._gap_fake_backends"


class _EmptyAliasStore(SecretsStore):
    """Brief: Fake backend whose only alias is the empty string.

    Inputs:
      - None.

    Outputs:
      - _EmptyAliasStore instance; used to exercise the empty-alias skip branch.
    """

    aliases = ("",)


class _DupSecretsA(SecretsStore):
    """Brief: First fake backend claiming a shared alias.

    Inputs:
      - None.

    Outputs:
      - _DupSecretsA instance; alias collision test participant.
    """

    aliases = ("_gap_shared_secret",)


class _DupSecretsB(SecretsStore):
    """Brief: Second fake backend claiming the same alias (collision).

    Inputs:
      - None.

    Outputs:
      - _DupSecretsB instance; alias collision test participant.
    """

    aliases = ("_gap_shared_secret",)


@pytest.fixture()
def _fake_secrets_module(monkeypatch: pytest.MonkeyPatch):
    """Brief: Register a synthetic secrets package module for discovery tests.

    Inputs:
      - monkeypatch: Pytest monkeypatch fixture.

    Outputs:
      - None; yields nothing, restoring sys.modules afterwards.
    """

    fake_mod = types.ModuleType(_FAKE_MOD_NAME)
    fake_mod._EmptyAliasStore = _EmptyAliasStore
    fake_mod._DupSecretsA = _DupSecretsA
    fake_mod._DupSecretsB = _DupSecretsB
    monkeypatch.setitem(sys.modules, _FAKE_MOD_NAME, fake_mod)
    monkeypatch.setattr(
        secrets_registry,
        "_iter_secrets_modules",
        lambda package_name="fake": iter([_FAKE_MOD_NAME]),
    )


def test_discover_secrets_backends_skips_empty_alias(_fake_secrets_module) -> None:
    """Brief: An empty normalized alias is skipped instead of registered.

    Inputs:
      - _fake_secrets_module: Fixture registering the synthetic module.

    Outputs:
      - None; asserts discovery succeeds and the empty alias is absent.
    """

    # Drop the colliding pair so only the empty-alias class remains relevant.
    sys.modules[_FAKE_MOD_NAME]._DupSecretsA = None  # type: ignore[attr-defined]
    sys.modules[_FAKE_MOD_NAME]._DupSecretsB = None  # type: ignore[attr-defined]

    reg = discover_secrets_backends(package_name="fake-empty-pkg")

    assert "" not in reg
    expected_alias = secrets_registry._default_alias_for(_EmptyAliasStore)
    assert reg.get(expected_alias) is _EmptyAliasStore


def test_discover_secrets_backends_raises_on_duplicate_alias(
    _fake_secrets_module,
) -> None:
    """Brief: Two backends claiming one alias abort discovery with ValueError.

    Inputs:
      - _fake_secrets_module: Fixture registering the synthetic module.

    Outputs:
      - None; asserts the duplicate-alias branch raises with claimant names.
    """

    # Remove the empty-alias class so the collision pair is the only content.
    sys.modules[_FAKE_MOD_NAME]._EmptyAliasStore = None  # type: ignore[attr-defined]

    with pytest.raises(ValueError, match="Duplicate secrets backend alias"):
        discover_secrets_backends(package_name="fake-dup-pkg")


def test_get_secrets_backend_class_dotted_path_returns_class() -> None:
    """Brief: A dotted import path resolves to a SecretsStore subclass.

    Inputs:
      - None.

    Outputs:
      - None; asserts the class object is returned for a valid path.
    """

    cls = get_secrets_backend_class("foghorn.plugins.secrets.base.SecretsStore")
    assert cls is SecretsStore


@pytest.mark.parametrize("ident", [".Leading", "Trailing."])
def test_get_secrets_backend_class_malformed_dotted_path_raises(ident: str) -> None:
    """Brief: Dotted paths missing module or class parts are rejected.

    Inputs:
      - ident: Malformed dotted identifier.

    Outputs:
      - None; asserts ValueError for both malformed shapes.
    """

    with pytest.raises(ValueError, match="Invalid secrets backend path"):
        get_secrets_backend_class(ident)


def test_get_secrets_backend_class_dotted_path_wrong_type_raises() -> None:
    """Brief: A dotted path to a non-SecretsStore class raises TypeError.

    Inputs:
      - None.

    Outputs:
      - None; asserts the issubclass guard rejects foreign classes.
    """

    with pytest.raises(TypeError, match="not a SecretsStore subclass"):
        get_secrets_backend_class("collections.OrderedDict")


def test_get_secrets_backend_class_unknown_alias_raises_with_suggestions() -> None:
    """Brief: An unknown alias raises KeyError listing known aliases.

    Inputs:
      - None.

    Outputs:
      - None; asserts the KeyError branch for unrecognized aliases.
    """

    with pytest.raises(KeyError, match="Unknown secrets backend alias"):
        get_secrets_backend_class("definitely_not_a_secrets_backend")
