"""Brief: Unit tests for foghorn.config.config_parser helpers.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import ssl
from typing import Any

import pytest
from pydantic import BaseModel, ConfigDict

from foghorn.config import config_parser as cp
from foghorn.main_config_helpers import _build_main_arg_parser
from foghorn.plugins.resolve.base import BasePlugin


def test_is_var_key_empty_and_case_flexible_identifier() -> None:
    """Brief: _is_var_key accepts identifier-style names with any letter case.

    Inputs:
      - None.

    Outputs:
      - None; asserts behaviour for empty, valid, and invalid keys.
    """

    assert cp._is_var_key("") is False
    assert cp._is_var_key("TTL") is True
    assert cp._is_var_key("ttl") is True
    assert cp._is_var_key("MiXeD_123") is True
    assert cp._is_var_key("bad-name") is False


def test_parse_config_variables_non_mapping_raises() -> None:
    """Brief: parse_config_variables rejects non-mapping variables root.

    Inputs:
      - None.

    Outputs:
      - None; asserts ValueError when cfg['variables'] is not a dict.
    """

    cfg: dict[str, Any] = {"variables": [1, 2, 3]}
    with pytest.raises(ValueError, match="config.variables must be a mapping"):
        cp.parse_config_variables(cfg)


def test_parse_config_variables_env_and_cli_validation() -> None:
    """Brief: parse_config_variables parses env/CLI vars and validates bad names.

    Inputs:
      - None.

    Outputs:
      - None; asserts env keys are parsed and CLI validation errors on bad keys.
    """

    cfg: dict[str, Any] = {"variables": {"EXISTING": 1}}
    env = {"lower": "1", "UPPER": "2"}
    merged = cp.parse_config_variables(cfg, environ=env, cli_vars=["NEW=3"])
    # lowercase, uppercase, and CLI keys are merged as YAML scalars.
    assert merged["lower"] == 1
    assert merged["UPPER"] == 2
    assert merged["NEW"] == 3

    # Invalid CLI assignment missing '='.
    with pytest.raises(ValueError):
        cp.parse_config_variables({"variables": {}}, cli_vars=["BAD"])

    # Invalid variable name (must match identifier pattern).
    with pytest.raises(ValueError):
        cp.parse_config_variables({"variables": {}}, cli_vars=["bad-name=1"])


def test_parse_config_file_non_mapping_root_raises(tmp_path, monkeypatch) -> None:
    """Brief: parse_config_file enforces mapping root type.

    Inputs:
      - tmp_path: temporary directory fixture.

    Outputs:
      - None; asserts ValueError when YAML root is not a mapping.
    """

    p = tmp_path / "cfg.yaml"
    p.write_text("- 1\n- 2\n", encoding="utf-8")

    # Force yaml.safe_load to return a list for this file.
    import yaml as _yaml

    real_safe_load = _yaml.safe_load

    def fake_safe_load(text: str) -> Any:
        """Return a list to trigger non-mapping error for this test file."""

        data = real_safe_load(text)
        if isinstance(data, list):
            return data
        return data

    monkeypatch.setattr(cp.yaml, "safe_load", fake_safe_load)

    with pytest.raises(ValueError, match="Configuration root must be a mapping"):
        cp.parse_config_file(str(p))


def test_parse_config_file_undefined_alias_message(tmp_path) -> None:
    """Brief: parse_config_file reports undefined YAML aliases clearly.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts ValueError names the missing alias and file location.
    """

    cfg_path = tmp_path / "cfg.yaml"
    cfg_path.write_text(
        "\n".join(
            [
                "server:",
                "  listen:",
                "    udp: *missing_listener",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match=r"undefined alias \*missing_listener") as ei:
        cp.parse_config_file(str(cfg_path), skip_schema_validation=True)
    msg = str(ei.value)
    assert "Define it with &missing_listener" in msg
    assert str(cfg_path) in msg


def test_parse_config_file_rejects_invalid_plugin_hooks_key(tmp_path) -> None:
    """Brief: parse_config_file rejects unsupported plugins[].hooks key names.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts ValueError for hooks key typo like pre-resolve.
    """

    cfg_path = tmp_path / "cfg.yaml"
    cfg_path.write_text(
        "\n".join(
            [
                "server:",
                "  resolver:",
                "    mode: forward",
                "  listen:",
                "    udp:",
                "      enabled: true",
                "upstreams:",
                "  endpoints:",
                "    - host: 1.1.1.1",
                "      port: 53",
                "plugins:",
                "  - type: filter",
                "    hooks:",
                "      pre-resolve: 25",
                "    config: {}",
            ]
        ),
        encoding="utf-8",
    )

    with pytest.raises(
        ValueError, match=r"plugins\[0\]\.hooks contains unsupported key"
    ):
        cp.parse_config_file(str(cfg_path))


def test_parse_config_file_unknown_keys_default_is_error(tmp_path) -> None:
    """Brief: parse_config_file treats extra schema keys as fatal by default.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts unknown top-level keys raise ValueError without overrides.
    """

    cfg_path = tmp_path / "cfg.yaml"
    cfg_path.write_text(
        "\n".join(
            [
                "server:",
                "  resolver:",
                "    mode: forward",
                "  listen:",
                "    udp:",
                "      enabled: true",
                "upstreams:",
                "  endpoints:",
                "    - host: 1.1.1.1",
                "      port: 53",
                "unexpected_key: true",
            ]
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match=r"unexpected_key"):
        cp.parse_config_file(str(cfg_path))


def test_parse_config_file_unknown_keys_warn_override_still_supported(
    tmp_path, caplog
) -> None:
    """Brief: parse_config_file allows warn override for unknown extra keys.

    Inputs:
      - tmp_path: pytest temporary directory fixture.
      - caplog: pytest log-capture fixture.

    Outputs:
      - None; asserts unknown_keys='warn' returns config instead of raising.
    """

    cfg_path = tmp_path / "cfg.yaml"
    cfg_path.write_text(
        "\n".join(
            [
                "server:",
                "  resolver:",
                "    mode: forward",
                "  listen:",
                "    udp:",
                "      enabled: true",
                "upstreams:",
                "  endpoints:",
                "    - host: 1.1.1.1",
                "      port: 53",
                "unexpected_key: true",
            ]
        ),
        encoding="utf-8",
    )

    with caplog.at_level("WARNING", logger="foghorn.config.config_schema"):
        cfg = cp.parse_config_file(str(cfg_path), unknown_keys="warn")

    assert isinstance(cfg, dict)
    assert any("unexpected_key" in rec.getMessage() for rec in caplog.records)


def test_main_arg_parser_defaults_config_extras_to_error() -> None:
    """Brief: Main CLI parser defaults --config-extras policy to error.

    Inputs:
      - None.

    Outputs:
      - None; asserts parsed default config_extras is 'error'.

    Notes:
      - Action is required (`serve`/`init`/…); shared flags live on each action.
    """

    from foghorn.main_config_helpers import resolve_cli_config_path

    parser = _build_main_arg_parser()
    args = parser.parse_args(["serve"])
    resolve_cli_config_path(args)
    assert args.action == "serve"
    assert args.config_extras == "error"
    assert args.config == "config.yaml"


def test_parse_config_file_tls_ca_missing_is_fatal(tmp_path) -> None:
    """Brief: parse_config_file raises when upstream TLS ca_file does not exist.

    Inputs:
      - tmp_path: pytest temporary directory fixture.

    Outputs:
      - None; asserts missing TLS CA bundle is treated as fatal by default.
    """

    missing_ca = tmp_path / "missing-ca.pem"
    cfg_path = tmp_path / "cfg.yaml"
    cfg_path.write_text(
        "\n".join(
            [
                "server:",
                "  resolver:",
                "    mode: forward",
                "upstreams:",
                "  endpoints:",
                "    - host: 1.1.1.1",
                "      port: 853",
                "      transport: dot",
                "      tls:",
                f"        ca_file: {missing_ca}",
            ]
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="does not exist"):
        cp.parse_config_file(str(cfg_path))


def test_parse_config_file_tls_ca_missing_nonfatal_when_abort_disabled(
    tmp_path,
    caplog,
) -> None:
    """Brief: parse_config_file warns (not raises) when abort_on_fail is disabled.

    Inputs:
      - tmp_path: pytest temporary directory fixture.
      - caplog: pytest log-capture fixture.

    Outputs:
      - None; asserts missing CA file is logged and config still parses.
    """

    missing_ca = tmp_path / "missing-ca.pem"
    cfg_path = tmp_path / "cfg.yaml"
    cfg_path.write_text(
        "\n".join(
            [
                "server:",
                "  resolver:",
                "    mode: forward",
                "upstreams:",
                "  endpoints:",
                "    - host: 1.1.1.1",
                "      port: 853",
                "      transport: dot",
                "      abort_on_fail: false",
                "      tls:",
                f"        ca_file: {missing_ca}",
            ]
        ),
        encoding="utf-8",
    )

    with caplog.at_level("WARNING", logger="foghorn.config.config_parser"):
        cfg = cp.parse_config_file(str(cfg_path))

    assert isinstance(cfg, dict)
    assert any(
        "continuing because abort_on_fail/abort_on_failure is false" in r.message
        for r in caplog.records
    )


def test_validate_tls_ca_file_reports_unreadable_path(tmp_path, monkeypatch) -> None:
    """Brief: _validate_tls_ca_file raises clear errors for unreadable files.

    Inputs:
      - tmp_path: pytest temporary directory fixture.
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts unreadable CA files are rejected.
    """

    ca_file = tmp_path / "ca.pem"
    ca_file.write_text("dummy", encoding="utf-8")

    def _raise_permission_error(*_args, **_kwargs) -> object:
        raise PermissionError("permission denied")

    monkeypatch.setattr(cp, "open", _raise_permission_error, raising=False)

    with pytest.raises(ValueError, match="not readable"):
        cp._validate_tls_ca_file(
            str(ca_file), location="upstreams.endpoints[0].tls.ca_file"
        )


def test_validate_tls_ca_file_reports_invalid_format(tmp_path, monkeypatch) -> None:
    """Brief: _validate_tls_ca_file raises clear errors for invalid CA formats.

    Inputs:
      - tmp_path: pytest temporary directory fixture.
      - monkeypatch: pytest monkeypatch fixture.

    Outputs:
      - None; asserts invalid PEM/CA content is rejected.
    """

    ca_file = tmp_path / "ca.pem"
    ca_file.write_text("not a cert", encoding="utf-8")

    def _raise_ssl_error(*_args, **_kwargs) -> object:
        raise ssl.SSLError("bad cert")

    monkeypatch.setattr(cp.ssl, "create_default_context", _raise_ssl_error)

    with pytest.raises(ValueError, match="not a valid TLS CA bundle"):
        cp._validate_tls_ca_file(
            str(ca_file), location="upstreams.endpoints[0].tls.ca_file"
        )


def test_normalize_upstream_config_invalid_layout_and_timeout_fallback() -> None:
    """Brief: normalize_upstream_config validates layout and timeout fallback.

    Inputs:
      - None.

    Outputs:
      - None; asserts v2 layout validation and timeout_ms fallback on error.
    """

    # Upstreams must use the v2 mapping layout with an endpoints list.
    cfg_bad_upstreams = {"upstreams": [{"host": "1.1.1.1"}]}
    with pytest.raises(
        ValueError, match="config.upstreams must be a mapping with an 'endpoints' list"
    ):
        cp.normalize_upstream_config(cfg_bad_upstreams)

    # Invalid timeout_ms that cannot be converted to int falls back to default.
    class Bad:
        def __int__(self) -> int:
            """Raise TypeError when converted to int."""

            raise TypeError("no int")

    cfg_timeout = {
        "upstreams": {"endpoints": [{"host": "1.1.1.1"}]},
        "server": {"resolver": {"timeout_ms": Bad()}},
    }
    upstreams, timeout_ms = cp.normalize_upstream_config(cfg_timeout)
    assert upstreams and timeout_ms == 2000


def test_normalize_upstream_config_accepts_url_form_non_doh_endpoints() -> None:
    """Brief: normalize_upstream_config accepts url-form udp/tcp/dot endpoints.

    Inputs:
      - None.

    Outputs:
      - None; asserts URL-form non-DoH entries normalize to host/port/transport.
    """

    cfg = {
        "upstreams": {
            "endpoints": [
                {"url": "dot://dns.example:853"},
                {"url": "tcp://8.8.8.8"},
                {"url": "udp://1.1.1.1:5300"},
            ]
        }
    }

    upstreams, _ = cp.normalize_upstream_config(cfg)
    assert upstreams[0]["transport"] == "dot"
    assert upstreams[0]["host"] == "dns.example"
    assert upstreams[0]["port"] == 853

    assert upstreams[1]["transport"] == "tcp"
    assert upstreams[1]["host"] == "8.8.8.8"
    assert upstreams[1]["port"] == 53

    assert upstreams[2]["transport"] == "udp"
    assert upstreams[2]["host"] == "1.1.1.1"
    assert upstreams[2]["port"] == 5300


def test_normalize_upstream_config_accepts_doh_url_without_transport() -> None:
    """Brief: normalize_upstream_config infers transport=doh from DoH URL schemes.

    Inputs:
      - None.

    Outputs:
      - None; asserts DoH URL forms remain URL-based records.
    """

    cfg = {
        "upstreams": {
            "endpoints": [
                {
                    "url": "https://dns.google/dns-query",
                    "method": "GET",
                    "headers": {"x-test": "1"},
                },
                {
                    "url": "doh://dns.quad9.net/dns-query",
                    "method": "POST",
                },
            ]
        }
    }

    upstreams, _ = cp.normalize_upstream_config(cfg)
    assert upstreams[0]["transport"] == "doh"
    assert upstreams[0]["url"] == "https://dns.google/dns-query"
    assert upstreams[0]["method"] == "GET"
    assert upstreams[1]["transport"] == "doh"
    assert upstreams[1]["url"] == "https://dns.quad9.net/dns-query"
    assert upstreams[1]["method"] == "POST"


def test_normalize_upstream_config_rejects_url_with_conflicting_fields() -> None:
    """Brief: normalize_upstream_config rejects conflicting URL + host/port fields.

    Inputs:
      - None.

    Outputs:
      - None; asserts conflicting URL-form input raises ValueError.
    """

    cfg = {
        "upstreams": {
            "endpoints": [
                {
                    "url": "dot://dns.example:853",
                    "host": "1.1.1.1",
                }
            ]
        }
    }
    with pytest.raises(ValueError, match="must not set 'host'"):
        cp.normalize_upstream_config(cfg)


def test_normalize_upstream_backup_config_returns_empty_when_missing() -> None:
    """Brief: normalize_upstream_backup_config returns [] when backup is absent.

    Inputs:
      - cfg without upstreams.backup.

    Outputs:
      - Empty list.
    """

    cfg = {"upstreams": {"endpoints": [{"host": "1.1.1.1", "port": 53}]}}
    assert cp.normalize_upstream_backup_config(cfg) == []


class DummyPlugin(BasePlugin):
    """Brief: Minimal BasePlugin subclass for config_parser tests.

    Inputs:
      - name: plugin instance name.

    Outputs:
      - DummyPlugin instance; records last init kwargs for assertions.
    """

    last_init: dict[str, Any] | None = None

    def __init__(self, name: str, **config: Any) -> None:  # type: ignore[override]
        super().__init__(name=name, **config)
        DummyPlugin.last_init = {"name": name, **config}


class StrictPlugin(BasePlugin):
    """Brief: BasePlugin subclass validating against a strict typed model.

    Inputs:
      - name: plugin instance name.

    Outputs:
      - StrictPlugin instance; exercises base-key passthrough in tests.
    """

    class _Model(BaseModel):
        foo: str = "x"
        model_config = ConfigDict(extra="forbid")

    @classmethod
    def get_config_model(cls) -> type[BaseModel]:
        """Return the strict model used to validate configuration."""
        return cls._Model


def test_validate_plugin_config_attaches_logging_for_plain_plugins() -> None:
    """Brief: _validate_plugin_config preserves logging for plain plugins.

    Inputs:
      - None.

    Outputs:
      - None; asserts logging sub-config is re-attached when no model/schema.
    """

    cfg = {"logging": {"level": "debug"}, "foo": 1}
    validated = cp._validate_plugin_config(DummyPlugin, cfg)
    assert validated["foo"] == 1
    assert validated["logging"] == {"level": "debug"}


def test_validate_plugin_config_passes_base_keys_to_strict_models() -> None:
    """Brief: _validate_plugin_config passes BasePlugin base keys through a strict model.

    Inputs:
      - None.

    Outputs:
      - None; asserts targets/targets_cache_ttl_seconds/apply_to_qtypes
        survive validation while unknown keys still raise.
    """

    cfg = {
        "targets": {"ips": ["10.0.0.0/8"]},
        "targets_cache_ttl_seconds": 30,
        "apply_to_qtypes": ["A"],
    }
    validated = cp._validate_plugin_config(StrictPlugin, dict(cfg))
    assert validated["targets"] == {"ips": ["10.0.0.0/8"]}
    assert validated["targets_cache_ttl_seconds"] == 30
    assert validated["apply_to_qtypes"] == ["A"]

    with pytest.raises(ValueError):
        cp._validate_plugin_config(StrictPlugin, {"bogus_key": 1})


def test_validate_plugin_config_declared_base_keys_stay_model_validated() -> None:
    """Brief: Declared base keys are validated by the model, not passed through.

    Inputs:
      - None.

    Outputs:
      - None; asserts a model-declared targets field of the wrong type fails
        validation instead of being passed through verbatim.
    """

    class TargetsIntModel(BaseModel):
        targets: int = 0
        model_config = ConfigDict(extra="forbid")

    class TargetsIntPlugin(BasePlugin):
        @classmethod
        def get_config_model(cls) -> type[BaseModel]:
            """Return the model declaring targets as an int."""
            return TargetsIntModel

    with pytest.raises(ValueError):
        cp._validate_plugin_config(
            TargetsIntPlugin, {"targets": {"ips": ["10.0.0.0/8"]}}
        )


def test_load_plugins_applies_targets_to_strict_model_plugin() -> None:
    """Brief: load_plugins applies targets config to a strict-model plugin.

    Inputs:
      - None.

    Outputs:
      - None; asserts the targeting block reaches BasePlugin parsing.
    """

    plugins = cp.load_plugins(
        [{"type": "flaky", "config": {"targets": {"ips": ["192.0.2.0/24"]}}}]
    )
    assert len(plugins) == 1
    plugin = plugins[0]
    assert [str(net) for net in plugin._target_networks] == ["192.0.2.0/24"]


def test_derive_plugin_instance_name_explicit_and_duplicates() -> None:
    """Brief: _derive_plugin_instance_name validates explicit names and collisions.

    Inputs:
      - None.

    Outputs:
      - None; asserts empty and duplicate explicit names raise.
    """

    used: set[str] = set()

    with pytest.raises(ValueError):
        cp._derive_plugin_instance_name(
            plugin_cls=DummyPlugin,
            module_path="mod.DummyPlugin",
            explicit_name="  ",
            used_names=used,
        )

    used.add("dup")
    with pytest.raises(ValueError):
        cp._derive_plugin_instance_name(
            plugin_cls=DummyPlugin,
            module_path="mod.DummyPlugin",
            explicit_name="dup",
            used_names=used,
        )

    name = cp._derive_plugin_instance_name(
        plugin_cls=DummyPlugin,
        module_path="mod.DummyPlugin",
        explicit_name="ok",
        used_names=used,
    )
    assert name == "ok" and "ok" in used


class AliasPlugin(BasePlugin):
    @staticmethod
    def get_aliases() -> list[str]:  # type: ignore[override]
        return ["docker-hosts", "docker"]


class BrokenAliasPlugin(BasePlugin):
    @staticmethod
    def get_aliases() -> list[str]:  # type: ignore[override]
        raise RuntimeError("boom")


def test_derive_plugin_instance_name_aliases_suffix_and_fallbacks() -> None:
    """Brief: _derive_plugin_instance_name handles aliases, suffixes, and fallbacks.

    Inputs:
      - None.

    Outputs:
      - None; asserts alias preference, suffixing, and class-name fallback.
    """

    used: set[str] = set()

    # Prefer simple alias without hyphens/underscores and auto-suffix duplicates.
    name1 = cp._derive_plugin_instance_name(
        plugin_cls=AliasPlugin,
        module_path="foghorn.plugins.docker_hosts.DockerHosts",
        explicit_name=None,
        used_names=used,
    )
    name2 = cp._derive_plugin_instance_name(
        plugin_cls=AliasPlugin,
        module_path="foghorn.plugins.docker_hosts.DockerHosts",
        explicit_name=None,
        used_names=used,
    )
    assert name1 == "docker"
    assert name2 == "docker2"

    # When get_aliases raises, fall back to module tail or class name.
    used.clear()
    name3 = cp._derive_plugin_instance_name(
        plugin_cls=BrokenAliasPlugin,
        module_path="pkg.mod",
        explicit_name=None,
        used_names=used,
    )
    assert name3 in {"mod", "BrokenAliasPlugin"}

    # When everything else is empty, fall back to plugin class name.
    used.clear()
    name4 = cp._derive_plugin_instance_name(
        plugin_cls=BrokenAliasPlugin,
        module_path="  ",
        explicit_name=None,
        used_names=used,
    )
    assert name4 == "BrokenAliasPlugin"


def test_load_plugins_rejects_uppercase_comment_keys(monkeypatch) -> None:
    """Brief: load_plugins rejects 'Comment' keys in specs and config.

    Inputs:
      - monkeypatch: Pytest monkeypatch fixture.

    Outputs:
      - None; asserts ValueError for bad keys in spec and config.
    """

    # Monkeypatch discover_plugins/get_plugin_class to avoid importing real plugins.
    monkeypatch.setattr(cp, "discover_plugins", dict)
    monkeypatch.setattr(cp, "get_plugin_class", lambda ident, reg=None: DummyPlugin)

    # Spec-level "Comment".
    with pytest.raises(ValueError, match=r"use 'comment' \(lowercase\)"):
        cp.load_plugins(
            [
                {"type": "dummy", "Comment": "oops"},
            ]
        )

    # Config-level "Comment".
    with pytest.raises(ValueError, match=r"plugins\[\]\.config: use 'comment'"):
        cp.load_plugins(
            [
                {"type": "dummy", "config": {"Comment": "oops"}},
            ]
        )


def test_load_plugins_enabled_and_priority_propagation_and_cache_error(
    monkeypatch,
) -> None:
    """Brief: load_plugins respects enabled flags, priorities, and cache errors.

    Inputs:
      - monkeypatch: Pytest monkeypatch fixture.

    Outputs:
      - None; asserts disabled plugins skipped, priorities propagated, and
        cache config errors wrapped in ValueError.
    """

    monkeypatch.setattr(cp, "discover_plugins", dict)
    monkeypatch.setattr(cp, "get_plugin_class", lambda ident, reg=None: DummyPlugin)

    # Monkeypatch load_cache_plugin to raise so we hit the error path.
    def boom_cache(cfg: Any) -> Any:
        """Always raise to simulate bad cache configuration."""

        raise RuntimeError("bad cache")

    monkeypatch.setattr(cp, "load_cache_plugin", boom_cache)

    # First spec: disabled via config.enabled -> skipped.
    disabled_spec = {
        "type": "dummy",
        "config": {"enabled": False},
    }

    # Second spec: enabled with generic priority and cache config that errors.
    bad_cache_spec = {
        "type": "dummy",
        "hooks": {"priority": 5},
        "config": {
            "cache": {"module": "sqlite3", "config": {}},
        },
    }

    # Disabled plugin is skipped silently; bad cache spec raises ValueError.
    with pytest.raises(ValueError, match="Invalid cache configuration"):
        cp.load_plugins([disabled_spec, bad_cache_spec])

    # Now test successful priority propagation without cache errors.
    def ok_cache(cfg: Any) -> Any:
        """Return a sentinel cache object for plugin config injection."""

        return {"cache": "ok"}

    monkeypatch.setattr(cp, "load_cache_plugin", ok_cache)

    specs = [
        {
            "type": "dummy",
            "hooks": {"priority": 9},
            "config": {
                "cache": {"module": "none"},
            },
        }
    ]

    DummyPlugin.last_init = None
    plugins = cp.load_plugins(specs)
    assert len(plugins) == 1
    init_cfg = DummyPlugin.last_init or {}
    # Generic priority should be propagated into per-plugin priorities.
    assert init_cfg.get("pre_priority") == 9
    assert init_cfg.get("post_priority") == 9
    assert init_cfg.get("setup_priority") == 9
    # Cache instance should be injected into plugin config.
    assert "cache" in init_cfg


def test_load_plugins_disable_api_is_passed_to_plugin(
    monkeypatch,
) -> None:
    """Brief: load_plugins preserves disable_api in plugin config constructor kwargs.

    Inputs:
      - monkeypatch: Pytest monkeypatch fixture.

    Outputs:
      - None; asserts disable_api is available to plugin constructors.
    """

    monkeypatch.setattr(cp, "discover_plugins", dict)
    monkeypatch.setattr(cp, "get_plugin_class", lambda ident, reg=None: DummyPlugin)

    DummyPlugin.last_init = None
    plugins = cp.load_plugins(
        [
            {
                "type": "dummy",
                "name": "dummy1",
                "config": {
                    "disable_api": True,
                    "comment": "test metadata field",
                },
            }
        ]
    )
    assert len(plugins) == 1
    init_cfg = DummyPlugin.last_init or {}
    assert init_cfg.get("name") == "dummy1"
    assert init_cfg.get("disable_api") is True


def test_load_plugins_hooks_priority_shorthands_and_precedence(monkeypatch) -> None:
    """Brief: load_plugins supports hooks-based priority shorthands.

    Inputs:
      - monkeypatch: Pytest monkeypatch fixture.

    Outputs:
      - None; asserts hooks.pre_resolve/hooks.post_resolve accept int or
        {priority: int}, hooks.priority sets all three, and deprecated
        *_priority/priority fields are rejected.
    """

    monkeypatch.setattr(cp, "discover_plugins", dict)
    monkeypatch.setattr(cp, "get_plugin_class", lambda ident, reg=None: DummyPlugin)

    # hooks.pre_resolve as int; hooks.post_resolve as {priority: ...}
    DummyPlugin.last_init = None
    plugins = cp.load_plugins(
        [
            {
                "type": "dummy",
                "hooks": {"pre_resolve": 11, "post_resolve": {"priority": 22}},
            }
        ]
    )
    assert len(plugins) == 1
    init_cfg = DummyPlugin.last_init or {}
    assert init_cfg.get("pre_priority") == 11
    assert init_cfg.get("post_priority") == 22
    # setup should be untouched (defaults to BasePlugin class default).
    assert "setup_priority" not in init_cfg

    # hooks.priority sets all three.
    DummyPlugin.last_init = None
    plugins2 = cp.load_plugins(
        [
            {
                "type": "dummy",
                "hooks": {"priority": 7},
            }
        ]
    )
    assert len(plugins2) == 1
    init_cfg2 = DummyPlugin.last_init or {}
    assert init_cfg2.get("pre_priority") == 7
    assert init_cfg2.get("post_priority") == 7
    assert init_cfg2.get("setup_priority") == 7

    # hooks.setup overrides setup priority.
    DummyPlugin.last_init = None
    plugins2b = cp.load_plugins(
        [
            {
                "type": "dummy",
                "hooks": {"priority": 7, "setup": 9},
            }
        ]
    )
    assert len(plugins2b) == 1
    init_cfg2b = DummyPlugin.last_init or {}
    assert init_cfg2b.get("pre_priority") == 7
    assert init_cfg2b.get("post_priority") == 7
    assert init_cfg2b.get("setup_priority") == 9

    # hooks.setup can also be {priority: ...}.
    DummyPlugin.last_init = None
    plugins2c = cp.load_plugins(
        [
            {
                "type": "dummy",
                "hooks": {"setup": {"priority": 12}},
            }
        ]
    )
    assert len(plugins2c) == 1
    init_cfg2c = DummyPlugin.last_init or {}
    assert init_cfg2c.get("setup_priority") == 12

    # Hook-specific values override hooks.priority.
    DummyPlugin.last_init = None
    plugins3 = cp.load_plugins(
        [
            {
                "type": "dummy",
                "hooks": {"priority": 3, "pre_resolve": 9},
            }
        ]
    )
    assert len(plugins3) == 1
    init_cfg3 = DummyPlugin.last_init or {}
    assert init_cfg3.get("pre_priority") == 9
    assert init_cfg3.get("post_priority") == 3
    assert init_cfg3.get("setup_priority") == 3

    # Deprecated spec-level priorities are rejected.
    with pytest.raises(
        ValueError,
        match="plugins\\[\\]: 'priority' is no longer supported; use hooks\\.\\* priorities",
    ):
        cp.load_plugins(
            [
                {
                    "type": "dummy",
                    "hooks": {"priority": 1},
                    "priority": 96,
                }
            ]
        )

    # Deprecated config-level priorities are also rejected.
    with pytest.raises(
        ValueError,
        match="plugins\\[\\]\\.config: 'priority' is no longer supported; use hooks\\.\\* priorities",
    ):
        cp.load_plugins(
            [
                {
                    "type": "dummy",
                    "hooks": {"priority": 1},
                    "config": {"priority": 94},
                }
            ]
        )
