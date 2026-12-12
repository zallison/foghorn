"""Brief: Coverage gap tests for foghorn.config.config_parser helpers.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import ssl
from types import SimpleNamespace
from typing import Any

import pytest

from foghorn.config import config_parser as cp


def test_coerce_bool_flag_value_shapes() -> None:
    """Brief: _coerce_bool_flag handles None, bool, numeric and string values.

    Inputs:
      - None.

    Outputs:
      - None; asserts coercion results for every supported value shape.
    """

    assert cp._coerce_bool_flag(None, default=True) is True
    assert cp._coerce_bool_flag(None, default=False) is False
    assert cp._coerce_bool_flag(True, default=False) is True
    assert cp._coerce_bool_flag(False, default=True) is False
    assert cp._coerce_bool_flag(1, default=False) is True
    assert cp._coerce_bool_flag(0, default=True) is False
    assert cp._coerce_bool_flag(0.5, default=False) is True
    assert cp._coerce_bool_flag(0.0, default=True) is False
    assert cp._coerce_bool_flag("TRUE", default=False) is True
    assert cp._coerce_bool_flag(" On ", default=False) is True
    assert cp._coerce_bool_flag("yes", default=False) is True
    assert cp._coerce_bool_flag("1", default=False) is True
    assert cp._coerce_bool_flag("Off", default=True) is False
    assert cp._coerce_bool_flag("no", default=True) is False
    assert cp._coerce_bool_flag("0", default=True) is False
    assert cp._coerce_bool_flag("maybe", default=True) is True
    assert cp._coerce_bool_flag("maybe", default=False) is False


def test_resolve_abort_on_fail_flag_precedence() -> None:
    """Brief: _resolve_abort_on_fail_flag prefers abort_on_fail over abort_on_failure.

    Inputs:
      - None.

    Outputs:
      - None; asserts precedence, coercion and default fallback.
    """

    container: dict[str, Any] = {"abort_on_fail": "off"}
    assert cp._resolve_abort_on_fail_flag(container, default=True) is False
    container = {"abort_on_failure": "on"}
    assert cp._resolve_abort_on_fail_flag(container, default=False) is True
    container = {"abort_on_fail": None}
    assert cp._resolve_abort_on_fail_flag(container, default=True) is True
    assert cp._resolve_abort_on_fail_flag({}, default=False) is False


def test_iter_tls_ca_file_checks_edge_shapes() -> None:
    """Brief: _iter_tls_ca_file_checks skips malformed entries and reads backups.

    Inputs:
      - None.

    Outputs:
      - None; asserts empty results for bad shapes and collected checks for
        well-formed endpoints including the backup block.
    """

    assert cp._iter_tls_ca_file_checks({}) == []
    assert cp._iter_tls_ca_file_checks({"upstreams": "nope"}) == []
    assert cp._iter_tls_ca_file_checks({"upstreams": {"endpoints": "nope"}}) == []

    checks = cp._iter_tls_ca_file_checks(
        {
            "upstreams": {
                "endpoints": [
                    42,
                    {"tls": "nope"},
                    {"tls": {}},
                    {"tls": {"ca_file": "   "}},
                    {"abort_on_fail": "off", "tls": {"ca_file": " /a.pem "}},
                ]
            }
        }
    )
    assert checks == [("/a.pem", "upstreams.endpoints[4].tls.ca_file", False)]

    checks = cp._iter_tls_ca_file_checks(
        {
            "upstreams": {
                "endpoints": [],
                "backup": {
                    "endpoints": [
                        {"tls": {"ca_file": "/b.pem", "abort_on_failure": "no"}},
                        {
                            "abort_on_fail": "false",
                            "tls": {"ca_file": "/c.pem", "abort_on_failure": "on"},
                        },
                    ]
                },
            }
        }
    )
    assert checks == [
        ("/b.pem", "upstreams.backup.endpoints[0].tls.ca_file", False),
        ("/c.pem", "upstreams.backup.endpoints[1].tls.ca_file", True),
    ]


def test_validate_tls_ca_file_failure_modes(tmp_path, monkeypatch) -> None:
    """Brief: _validate_tls_ca_file reports missing, directory, unreadable and invalid bundles.

    Inputs:
      - tmp_path: temporary directory for fixture paths.
      - monkeypatch: used to force open()/TLS-context failures deterministically.

    Outputs:
      - None; asserts ValueError for each failure mode.
    """

    missing = tmp_path / "missing.pem"
    with pytest.raises(ValueError, match="does not exist"):
        cp._validate_tls_ca_file(str(missing), location="upstreams.endpoints[0]")

    with pytest.raises(ValueError, match="not a regular file"):
        cp._validate_tls_ca_file(str(tmp_path), location="server.http")

    ca = tmp_path / "ca.pem"
    ca.write_text("junk", encoding="utf-8")

    def _boom_open(*args: Any, **kwargs: Any) -> Any:
        raise PermissionError("denied")

    with monkeypatch.context() as m:
        m.setattr("builtins.open", _boom_open)
        with pytest.raises(ValueError, match="is not readable"):
            cp._validate_tls_ca_file(str(ca), location="server.http")

    def _boom_ctx(*args: Any, **kwargs: Any) -> Any:
        raise ssl.SSLError("bad data")

    with monkeypatch.context() as m:
        m.setattr(cp.ssl, "create_default_context", _boom_ctx)
        with pytest.raises(ValueError, match="not a valid TLS CA bundle"):
            cp._validate_tls_ca_file(str(ca), location="server.http")


def test_validate_http_auth_config_non_mapping_shapes() -> None:
    """Brief: _validate_http_auth_config returns quietly for non-mapping shapes.

    Inputs:
      - None.

    Outputs:
      - None; asserts None is returned when server/http mappings are absent or
        malformed.
    """

    assert cp._validate_http_auth_config({}) is None
    assert cp._validate_http_auth_config(None) is None
    assert cp._validate_http_auth_config({"server": "nope"}) is None
    assert cp._validate_http_auth_config({"server": {"http": "nope"}}) is None


class _FakeYamlError(Exception):
    """Brief: Stand-in for yaml.YAMLError with settable attributes.

    Inputs:
      - problem/context: strings exposed as attributes.
      - mark: optional problem-mark stand-in.

    Outputs:
      - Exception instance.
    """

    def __init__(
        self,
        problem: str = "",
        context: str = "",
        mark: object = None,
    ) -> None:
        super().__init__(problem)
        self.problem = problem
        self.context = context
        self.problem_mark = mark


class _BoomMark:
    """Brief: Mark whose attribute access raises, to exercise the fallback.

    Inputs:
      - None.

    Outputs:
      - Properties that raise RuntimeError on access.
    """

    @property
    def line(self) -> int:
        raise RuntimeError("mark boom")

    @property
    def column(self) -> int:
        raise RuntimeError("mark boom")


def test_format_yaml_load_error_branches() -> None:
    """Brief: _format_yaml_load_error covers marks, alias hints and context suffixes.

    Inputs:
      - None.

    Outputs:
      - None; asserts message shape for each formatting branch.
    """

    msg = cp._format_yaml_load_error(
        "cfg.yml",
        _FakeYamlError(
            problem="mapping values are not allowed here",
            mark=SimpleNamespace(line=2, column=4),
        ),
    )
    assert "cfg.yml:3:5" in msg

    msg = cp._format_yaml_load_error(
        "cfg.yml", _FakeYamlError(problem="bad", mark=_BoomMark())
    )
    assert msg == "YAML error in cfg.yml: bad"

    msg = cp._format_yaml_load_error(
        "cfg.yml", _FakeYamlError(problem="undefined alias 'foo'")
    )
    assert "undefined alias *foo" in msg
    assert "&foo" in msg

    msg = cp._format_yaml_load_error(
        "cfg.yml",
        _FakeYamlError(problem="undefined alias 'foo'", context="check anchors"),
    )
    assert msg.endswith("(check anchors)")

    msg = cp._format_yaml_load_error(
        "cfg.yml",
        _FakeYamlError(
            problem="found character that cannot start any token", context="tab"
        ),
    )
    assert msg.endswith("(tab)")

    msg = cp._format_yaml_load_error("cfg.yml", _FakeYamlError(problem="bad indent"))
    assert msg == "YAML error in cfg.yml: bad indent"

    msg = cp._format_yaml_load_error("cfg.yml", _FakeYamlError())
    assert msg == "YAML error in cfg.yml: _FakeYamlError"


def test_parse_config_variables_legacy_vars_and_env_skips() -> None:
    """Brief: parse_config_variables merges legacy 'vars' and skips bad env keys.

    Inputs:
      - None.

    Outputs:
      - None; asserts legacy mapping merge, filtering and env skip behavior.
    """

    with pytest.raises(ValueError, match="config.vars must be a mapping"):
        cp.parse_config_variables({"vars": "nope"}, environ={"FOO": "1"})

    cfg: dict[str, Any] = {"vars": {"TTL": 100, "lower": 5}}
    merged = cp.parse_config_variables(cfg, environ={"FOO": "1"})
    assert merged == {"TTL": 100, "FOO": 1}
    assert cfg["variables"] == merged
    assert cfg["vars"] == merged
    # Schema-tracking keys reflect config-file variables only, not env.
    assert cfg["__schema_validation_config_var_keys"] == ["TTL"]

    cfg = {}
    merged = cp.parse_config_variables(
        cfg,
        environ={7: "x", "bad-key": "y", "OK_TEST_KEY": "42"},  # type: ignore[dict-item]
    )
    assert merged == {"OK_TEST_KEY": 42}


def test_parse_config_file_oserror_raises(tmp_path) -> None:
    """Brief: parse_config_file wraps OSError (e.g. directory path) in ValueError.

    Inputs:
      - tmp_path: temporary directory used as a config path.

    Outputs:
      - None; asserts ValueError with the cannot-read message.
    """

    with pytest.raises(ValueError, match="Cannot read configuration file"):
        cp.parse_config_file(str(tmp_path))
