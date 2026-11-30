from __future__ import annotations

import json

import pytest
import yaml

from foghorn.config import config_dump


def test_build_effective_config_for_display_non_mapping_returns_empty() -> None:
    out = config_dump.build_effective_config_for_display(["not-a-dict"])
    assert out == {}


def test_build_effective_config_for_display_deepcopies_and_fills_top_level_defaults() -> (
    None
):
    cfg = {
        "server": {
            "resolver": {"mode": "forward"},
        },
        "plugins": {},
    }

    out = config_dump.build_effective_config_for_display(cfg)

    # Deep-copy: input must remain unchanged.
    assert cfg["plugins"] == {}
    assert cfg["server"] == {"resolver": {"mode": "forward"}}

    # Top-level defaults.
    assert out["plugins"] == []
    assert isinstance(out["server"], dict)

    # Listen defaults should exist and be explicit.
    listen = out["server"]["listen"]
    assert "host" not in listen
    assert "port" not in listen
    assert listen["udp"]["enabled"] is True
    assert listen["tcp"]["enabled"] is False

    # Logging defaults should exist.
    assert out["logging"]["python"]["level"] == "info"


def test_build_effective_config_for_display_coerces_non_mapping_server_block() -> None:
    cfg = {
        "server": "not-a-dict",
        "plugins": [],
    }

    out = config_dump.build_effective_config_for_display(cfg)

    assert isinstance(out["server"], dict)
    assert "listen" in out["server"]


def test_dump_config_text_json_and_yaml_roundtrip() -> None:
    cfg = {"a": 1, "b": {"c": True}}

    text_json = config_dump.dump_config_text(cfg, fmt=" JSON ")
    assert text_json.endswith("\n")
    assert json.loads(text_json) == cfg

    text_yaml = config_dump.dump_config_text(cfg, fmt="yaml")
    assert yaml.safe_load(text_yaml) == cfg


def test_expand_server_listen_defaults_legacy_dns_and_invalid_subblocks() -> None:
    server_cfg = {
        "listen": {
            "dns": {
                "host": "0.0.0.0",
                "port": "not-an-int",
            },
            # Invalid types to force the best-effort fallback path in _sub().
            "udp": True,
            "tcp": "nope",
            # Empty dict means "configured" => enabled by default.
            "dot": {},
            "doh": {},
        }
    }

    config_dump._expand_server_listen_defaults(server_cfg)

    listen = server_cfg["listen"]
    assert "host" not in listen
    assert "port" not in listen
    assert listen["udp"]["host"] == "0.0.0.0"
    assert listen["udp"]["port"] == 5335

    # When listener blocks are not mappings, defaults are applied directly.
    assert listen["udp"]["enabled"] is True
    assert listen["tcp"]["enabled"] is False

    # DoT/DoH defaults become enabled when their sections are mappings.
    assert listen["dot"]["enabled"] is True
    assert listen["doh"]["enabled"] is True


def test_expand_server_listen_defaults_dict_sections_use_enabled_values() -> None:
    server_cfg = {
        "listen": {
            "udp": {"enabled": 0},
            "tcp": {"enabled": 1},
        }
    }

    config_dump._expand_server_listen_defaults(server_cfg)

    listen = server_cfg["listen"]
    assert bool(listen["udp"]["enabled"]) is False
    assert bool(listen["tcp"]["enabled"]) is True


def test_expand_server_listen_defaults_overload_response_backward_compatible_defaults() -> (
    None
):
    """Brief: Effective config keeps transport-specific overload defaults when global value is absent.

    Inputs:
      - server_cfg with listener mappings and no global overload_response.

    Outputs:
      - None; asserts udp=servfail and tcp/dot/doh=drop.
    """

    server_cfg = {"listen": {"udp": {}, "tcp": {}, "dot": {}, "doh": {}}}
    config_dump._expand_server_listen_defaults(server_cfg)

    listen = server_cfg["listen"]
    assert listen["overload_response"] == "servfail"
    assert listen["udp"]["overload_response"] == "servfail"
    assert listen["tcp"]["overload_response"] == "drop"
    assert listen["dot"]["overload_response"] == "drop"
    assert listen["doh"]["overload_response"] == "drop"


def test_expand_server_listen_defaults_overload_response_global_and_override() -> None:
    """Brief: Effective config applies global overload_response with per-listener override precedence.

    Inputs:
      - server_cfg with global overload_response and selected listener overrides.

    Outputs:
      - None; asserts expected precedence and invalid override normalization fallback.
    """

    server_cfg = {
        "listen": {
            "overload_response": "refused",
            "udp": {"enabled": True},
            "tcp": {"enabled": True, "overload_response": "drop"},
            "dot": {"enabled": True, "overload_response": "invalid-value"},
            "doh": {"enabled": True},
        }
    }
    config_dump._expand_server_listen_defaults(server_cfg)

    listen = server_cfg["listen"]
    assert listen["overload_response"] == "refused"
    assert listen["udp"]["overload_response"] == "refused"
    assert listen["tcp"]["overload_response"] == "drop"
    # Invalid per-listener values normalize back to global default.
    assert listen["dot"]["overload_response"] == "refused"
    assert listen["doh"]["overload_response"] == "refused"


def test_expand_server_resolver_defaults_handles_invalid_ints_and_preserves_mode() -> (
    None
):
    server_cfg = {
        "resolver": {
            "mode": "NONE",
            "timeout_ms": "bad",
            "per_try_timeout_ms": None,
            "max_depth": "bad",
            "use_asyncio": False,
        }
    }

    config_dump._expand_server_resolver_defaults(server_cfg)

    r = server_cfg["resolver"]
    assert r["mode"] in ["none", "master"]
    assert r["timeout_ms"] == 2000
    assert r["per_try_timeout_ms"] == 2000
    assert r["max_depth"] == 12
    assert r["use_asyncio"] is False


def test_expand_server_resolver_defaults_coerces_non_mapping_resolver_block() -> None:
    server_cfg = {"resolver": "not-a-dict"}

    config_dump._expand_server_resolver_defaults(server_cfg)

    r = server_cfg["resolver"]
    assert r["mode"] == "forward"
    assert r["timeout_ms"] == 2000


def test_expand_server_dnssec_defaults_handles_invalid_payload_size() -> None:
    server_cfg = {"dnssec": {"mode": None, "validation": None, "udp_payload_size": "x"}}

    config_dump._expand_server_dnssec_defaults(server_cfg)

    d = server_cfg["dnssec"]
    assert d["mode"] == "ignore"
    assert d["validation"] == "upstream_ad"
    assert d["udp_payload_size"] == 1232


def test_expand_server_http_defaults_enabled_logic_and_nested_mappings() -> None:
    # Empty mapping => disabled (mirrors foghorn.main/start_webserver semantics).
    server_cfg = {"http": {}}
    config_dump._expand_server_http_defaults(server_cfg)
    assert server_cfg["http"]["enabled"] is False

    # Non-empty mapping => enabled by default.
    server_cfg2 = {"http": {"host": "0.0.0.0"}}
    config_dump._expand_server_http_defaults(server_cfg2)
    assert server_cfg2["http"]["enabled"] is True

    # Explicit enabled flag overrides "presence".
    server_cfg3 = {
        "http": {
            "host": "0.0.0.0",
            "enabled": 0,
            "logs": "nope",
            "cors": "nope",
            "auth": "nope",
        }
    }
    config_dump._expand_server_http_defaults(server_cfg3)
    http = server_cfg3["http"]
    assert http["enabled"] is False
    assert isinstance(http["logs"], dict)
    assert isinstance(http["cors"], dict)
    assert http["cors"]["allowlist"] == []
    assert isinstance(http["auth"], dict)


def test_expand_server_feature_flags_and_axfr_allow_clients_type_coercion() -> None:
    server_cfg = {"axfr": {"allow_clients": "not-a-list"}}

    config_dump._expand_server_feature_flags(server_cfg)

    assert server_cfg["enable_ede"] is False
    assert server_cfg["forward_local"] is False
    assert server_cfg["axfr"]["enabled"] is False
    assert server_cfg["axfr"]["allow_clients"] == []
    assert server_cfg["axfr"]["tsig"] == {"keys": [], "key_sources": []}
    assert server_cfg["axfr"]["tsig_keys"] == []


def test_expand_server_feature_flags_axfr_legacy_tsig_keys_populates_tsig_block() -> (
    None
):
    """Legacy server.axfr.tsig_keys are mirrored into server.axfr.tsig.keys."""

    server_cfg = {
        "axfr": {
            "tsig_keys": [{"name": "legacy.example.", "secret": "legacy-secret"}],
        }
    }

    config_dump._expand_server_feature_flags(server_cfg)

    assert server_cfg["axfr"]["tsig"]["keys"] == [
        {"name": "legacy.example.", "secret": "***"}
    ]
    assert server_cfg["axfr"]["tsig_keys"] == [
        {"name": "legacy.example.", "secret": "***"}
    ]


def test_expand_upstreams_defaults_normalizes_endpoints_and_backup_when_forward() -> (
    None
):
    out = {
        "server": {"resolver": {"mode": "forward"}},
        "upstreams": {
            "endpoints": [{"host": "1.1.1.1"}],
            "backup": {"endpoints": [{"host": "8.8.8.8"}]},
        },
    }

    config_dump._expand_upstreams_defaults(out)

    upstreams = out["upstreams"]
    assert upstreams["strategy"] == "failover"
    assert upstreams["max_concurrent"] == 1
    assert upstreams["endpoints"][0]["port"] == 53
    assert upstreams["backup"]["endpoints"][0]["port"] == 53


def test_expand_upstreams_defaults_leaves_legacy_list_form_unmodified() -> None:
    out = {
        "server": {"resolver": {"mode": "forward"}},
        "upstreams": [{"host": "1.1.1.1"}],
    }

    config_dump._expand_upstreams_defaults(out)

    assert isinstance(out["upstreams"], list)
    assert out["upstreams"][0] == {"host": "1.1.1.1"}


def test_expand_upstreams_defaults_skips_normalization_when_non_forward_mode() -> None:
    out = {
        "server": {"resolver": {"mode": "recursive"}},
        "upstreams": {"endpoints": [{"host": "1.1.1.1"}]},
    }

    config_dump._expand_upstreams_defaults(out)

    # Defaults are still filled, but endpoints stay un-normalized.
    assert out["upstreams"]["endpoints"] == [{"host": "1.1.1.1"}]


def test_expand_upstreams_defaults_resolver_mode_none_is_alias_for_master() -> None:
    out = {
        "server": {"resolver": {"mode": "none"}},
        "upstreams": {"endpoints": [{"host": "1.1.1.1"}]},
    }

    config_dump._expand_upstreams_defaults(out)

    # master != forward => endpoint normalization is skipped.
    assert out["upstreams"]["endpoints"] == [{"host": "1.1.1.1"}]


def test_expand_upstreams_defaults_backup_invalid_type_is_preserved() -> None:
    out = {
        "server": {"resolver": {"mode": "forward"}},
        "upstreams": {"endpoints": [{"host": "1.1.1.1"}], "backup": "nope"},
    }

    config_dump._expand_upstreams_defaults(out)

    assert out["upstreams"]["backup"] == "nope"
    assert out["upstreams"]["endpoints"][0]["port"] == 53


def test_expand_upstreams_defaults_handles_normalization_exceptions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _boom(_cfg):
        raise RuntimeError("boom")

    monkeypatch.setattr(config_dump, "normalize_upstream_config", _boom)

    out = {
        "server": {"resolver": {"mode": "forward"}},
        "upstreams": {"endpoints": [{"host": "1.1.1.1"}]},
    }

    config_dump._expand_upstreams_defaults(out)

    # Best-effort: keep endpoints in their original form.
    assert out["upstreams"]["endpoints"] == [{"host": "1.1.1.1"}]


def test_expand_upstreams_defaults_backup_normalization_exception_preserves_backup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _backup_boom(_cfg):
        raise RuntimeError("boom")

    monkeypatch.setattr(config_dump, "normalize_upstream_backup_config", _backup_boom)

    out = {
        "server": {"resolver": {"mode": "forward"}},
        "upstreams": {
            "endpoints": [{"host": "1.1.1.1"}],
            "backup": {"endpoints": [{"host": "8.8.8.8"}]},
        },
    }

    config_dump._expand_upstreams_defaults(out)

    # Primary endpoints normalize successfully before backup normalization fails.
    assert out["upstreams"]["endpoints"][0]["port"] == 53
    # Backup endpoints should remain as originally provided.
    assert out["upstreams"]["backup"]["endpoints"] == [{"host": "8.8.8.8"}]


def test_expand_upstreams_defaults_max_concurrent_parsing_and_clamping() -> None:
    out_bad = {
        "server": {"resolver": {"mode": "forward"}},
        "upstreams": {"endpoints": [{"host": "1.1.1.1"}], "max_concurrent": "bad"},
    }
    config_dump._expand_upstreams_defaults(out_bad)
    assert out_bad["upstreams"]["max_concurrent"] == 1

    # 0 is treated as "unset" by the runtime (main.py uses `or 1`), so it
    # normalizes to 1 without hitting the <1 clamp.
    out_zero = {
        "server": {"resolver": {"mode": "forward"}},
        "upstreams": {"endpoints": [{"host": "1.1.1.1"}], "max_concurrent": 0},
    }
    config_dump._expand_upstreams_defaults(out_zero)
    assert out_zero["upstreams"]["max_concurrent"] == 1

    # Negative values are truthy, so they reach the <1 clamp.
    out_negative = {
        "server": {"resolver": {"mode": "forward"}},
        "upstreams": {"endpoints": [{"host": "1.1.1.1"}], "max_concurrent": -1},
    }
    config_dump._expand_upstreams_defaults(out_negative)
    assert out_negative["upstreams"]["max_concurrent"] == 1


def test_expand_upstreams_defaults_non_mapping_is_left_untouched() -> None:
    out = {"upstreams": "not-a-dict"}
    config_dump._expand_upstreams_defaults(out)
    assert out["upstreams"] == "not-a-dict"


def test_build_effective_config_for_display_redacts_secrets() -> None:
    """Brief: Display dump masks token/password/secret across nested blocks.

    Inputs:
      - cfg with http.auth, AXFR TSIG, features cookies/tsig, logging backend password.

    Outputs:
      - None; asserts sensitive values become '***' and non-secrets remain.
    """

    cfg = {
        "server": {
            "http": {
                "host": "127.0.0.1",
                "auth": {
                    "mode": "token",
                    "token": "super-secret-token",
                    "password": "basic-pass",
                },
            },
            "features": {
                "cookies": {"secret": "cookie-secret", "secret_old": "old-cookie"},
                "tsig": {
                    "enabled": True,
                    "keys": [{"name": "k.", "secret": "tsig-secret"}],
                },
            },
            "axfr": {
                "tsig": {
                    "keys": [{"name": "axfr.", "secret": "axfr-secret"}],
                }
            },
        },
        "logging": {
            "backends": [
                {
                    "backend": "postgres",
                    "config": {"password": "db-password", "host": "db.example"},
                }
            ]
        },
    }

    out = config_dump.build_effective_config_for_display(cfg)

    auth = out["server"]["http"]["auth"]
    assert auth["token"] == "***"
    assert auth["password"] == "***"
    assert auth["mode"] == "token"

    cookies = out["server"]["features"]["cookies"]
    assert cookies["secret"] == "***"
    assert cookies["secret_old"] == "***"

    assert out["server"]["features"]["tsig"]["keys"][0]["secret"] == "***"
    assert out["server"]["axfr"]["tsig"]["keys"][0]["secret"] == "***"
    assert out["server"]["axfr"]["tsig"]["keys"][0]["name"] == "axfr."

    backend_cfg = out["logging"]["backends"][0]["config"]
    assert backend_cfg["password"] == "***"
    assert backend_cfg["host"] == "db.example"

    # Input must remain untouched (deep-copy + redaction on the copy).
    assert cfg["server"]["http"]["auth"]["token"] == "super-secret-token"


def test_build_effective_config_for_display_honors_extra_redact_keys() -> None:
    """Brief: server.http.redact_keys extends the default display redaction set.

    Inputs:
      - cfg with custom redact_keys including 'username'.

    Outputs:
      - None; asserts username is masked while unrelated keys stay.
    """

    cfg = {
        "server": {
            "http": {
                "host": "127.0.0.1",
                "redact_keys": ["token", "password", "secret", "username"],
                "auth": {
                    "mode": "basic",
                    "username": "admin",
                    "password": "pw",
                    "token": None,
                },
            }
        }
    }
    out = config_dump.build_effective_config_for_display(cfg)
    auth = out["server"]["http"]["auth"]
    assert auth["username"] == "***"
    assert auth["password"] == "***"
    assert auth["mode"] == "basic"


def test_expand_server_http_defaults_auth_mode_token() -> None:
    """Brief: Dump defaults match secure HttpAuthConfig (auth.mode=token).

    Inputs:
      - empty http mapping.

    Outputs:
      - None; asserts auth.mode defaults to token.
    """

    server_cfg: dict = {"http": {"host": "127.0.0.1"}}
    config_dump._expand_server_http_defaults(server_cfg)
    assert server_cfg["http"]["auth"]["mode"] == "token"


def test_expand_server_resolver_defaults_clamps_max_depth() -> None:
    """Brief: max_depth is clamped to the canonical 1..32 range.

    Inputs:
      - resolver blocks with out-of-range max_depth values.

    Outputs:
      - None; asserts low/high values are clamped and default is 12.
    """

    low = {"resolver": {"max_depth": 0}}
    config_dump._expand_server_resolver_defaults(low)
    assert low["resolver"]["max_depth"] == 1

    high = {"resolver": {"max_depth": 99}}
    config_dump._expand_server_resolver_defaults(high)
    assert high["resolver"]["max_depth"] == 32

    default = {"resolver": {}}
    config_dump._expand_server_resolver_defaults(default)
    assert default["resolver"]["max_depth"] == 12
    assert default["resolver"]["use_asyncio"] is True


def test_build_effective_config_for_display_redacts_secret_like_keys() -> None:
    """Brief: secret-like keys are redacted even when not in the explicit list.

    Inputs:
      - cfg with cert_pem, key_pem, ca_pem, private_key_pem, key, api_key,
        nested dicts and lists.

    Outputs:
      - None; asserts secret-like keys are masked while public/non-secret
        key-like names stay.
    """

    cfg = {
        "server": {
            "http": {
                "host": "127.0.0.1",
                "auth": {
                    "mode": "token",
                    "cert_pem": "-----BEGIN CERTIFICATE-----",
                    "key_pem": "-----BEGIN PRIVATE KEY-----",
                    "ca_pem": "-----BEGIN CERTIFICATE-----",
                    "private_key_pem": "-----BEGIN PRIVATE KEY-----",
                    "key": "raw-key",
                    "api_key": "api-secret",
                    "public_key": "public-not-secret",
                    "key_file": "/etc/foghorn/key.pem",
                    "cert_file": "/etc/foghorn/cert.pem",
                    "key_sources": ["inline"],
                    "nested": {"token_secret": "nested-secret", "mode": "x"},
                    "items": [{"password_secret": "pw"}, {"name": "ok"}],
                },
            }
        }
    }
    out = config_dump.build_effective_config_for_display(cfg)
    auth = out["server"]["http"]["auth"]
    assert auth["cert_pem"] == "***"
    assert auth["key_pem"] == "***"
    assert auth["ca_pem"] == "***"
    assert auth["private_key_pem"] == "***"
    assert auth["key"] == "***"
    assert auth["api_key"] == "***"
    assert auth["public_key"] == "public-not-secret"
    assert auth["key_file"] == "/etc/foghorn/key.pem"
    assert auth["cert_file"] == "/etc/foghorn/cert.pem"
    assert auth["key_sources"] == ["inline"]
    assert auth["nested"]["token_secret"] == "***"
    assert auth["nested"]["mode"] == "x"
    assert auth["items"][0]["password_secret"] == "***"
    assert auth["items"][1]["name"] == "ok"
