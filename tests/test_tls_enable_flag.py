import pytest

from foghorn.servers.webserver.tls_certs import (
    enforce_tls_enable_consistency,
    ensure_admin_tls_files,
    normalize_tls_enable_flag,
)


def test_normalize():
    assert normalize_tls_enable_flag(None) is None
    assert normalize_tls_enable_flag("enabled") is True
    assert normalize_tls_enable_flag("disabled") is False
    assert normalize_tls_enable_flag(False) is False
    assert normalize_tls_enable_flag(True) is True


def test_falsy_with_certs_raises():
    with pytest.raises(ValueError, match="enable_tls is disabled"):
        enforce_tls_enable_consistency(
            {"enable_tls": False, "cert_file": "a.pem", "key_file": "b.pem"},
            location="server.http",
        )
    with pytest.raises(ValueError, match="enable_tls is disabled"):
        enforce_tls_enable_consistency(
            {"enable_tls": "disabled", "cert_secret": {"id": "x", "key": "y"}},
            location="server.http",
        )
    with pytest.raises(ValueError, match="enable_tls is disabled"):
        enforce_tls_enable_consistency(
            {"enable_tls": "no", "generate": "maybe"},
            location="server.listen.dot",
        )


def test_falsy_without_certs_ok():
    enforce_tls_enable_consistency({"enable_tls": False}, location="server.http")
    enforce_tls_enable_consistency(
        {"enable_tls": "disabled", "generate": "no"}, location="server.http"
    )


def test_enabled_or_unset_ok():
    enforce_tls_enable_consistency(
        {"enable_tls": "enabled", "cert_file": "a.pem"}, location="server.http"
    )
    enforce_tls_enable_consistency({"cert_file": "a.pem"}, location="server.http")


def test_ensure_admin_raises():
    with pytest.raises(ValueError, match="enable_tls is disabled"):
        ensure_admin_tls_files(
            {
                "enable_tls": False,
                "cert_file": "a.pem",
                "key_file": "b.pem",
                "generate": "no",
            },
            location="server.http",
        )
