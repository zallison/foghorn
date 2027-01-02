"""Brief: Unit tests for the standard client TLS block parser.

Inputs:
  - None (pytest tmp_path fixtures; in-memory fake secrets store; no real
    drivers or sockets).

Outputs:
  - None; assertions cover combined-PEM cert/key completion, secrets-ref
    expansion (fail-closed, explicit-path precedence, null refs treated as
    absent), and driver kwarg translation of completed pairs through the
    mysql/postgres/unifi family entry points.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from foghorn.plugins.mysql_tls import build_tls_connect_kwargs as mysql_build_kwargs
from foghorn.plugins.mysql_tls import describe_tls_state as mysql_describe
from foghorn.plugins.mysql_tls import parse_tls_block as mysql_parse
from foghorn.plugins.postgres_tls import build_tls_connect_kwargs as pg_build_kwargs
from foghorn.plugins.postgres_tls import describe_tls_state as pg_describe
from foghorn.plugins.postgres_tls import parse_tls_block as pg_parse
from foghorn.plugins.resolve.unifi_hosts import _parse_endpoint_tls
from foghorn.plugins.secrets.base import SecretRecord, SecretsStore
from foghorn.plugins.secrets.router import SecretsRouter, set_active_secrets_router
from tests.helpers.tls_fixtures import write_combined_tls_material, write_tls_material

LOCATION = "server.cache.config.tls"
UNIFI_LOCATION = "endpoint https://udm.lan"


class FakeStore(SecretsStore):
    """Brief: In-memory SecretsStore returning canned records.

    Inputs:
      - records: Optional mapping of secret id to SecretRecord.

    Outputs:
      - SecretsStore subclass usable for parser unit tests.
    """

    def __init__(self, records: dict[str, SecretRecord] | None = None) -> None:
        """Brief: Initialize fake state.

        Inputs:
          - records: Optional record mapping.

        Outputs:
          - None.
        """

        super().__init__()
        self._records: dict[str, SecretRecord] = dict(records or {})

    def validate_connection(self) -> bool:
        """Brief: Always usable.

        Inputs:
          - None.

        Outputs:
          - True.
        """

        return True

    def get(self, secret_id: str) -> SecretRecord | None:
        """Brief: Look up a record by id.

        Inputs:
          - secret_id: Secret id.

        Outputs:
          - SecretRecord or None.
        """

        return self._records.get(secret_id)

    def list(self, type: str | None = None) -> list[SecretRecord]:
        """Brief: Return canned records.

        Inputs:
          - type: Optional unused type filter.

        Outputs:
          - list[SecretRecord].
        """

        return list(self._records.values())


@pytest.fixture(autouse=True)
def _reset_active_router() -> Any:
    """Brief: Ensure the process-wide router is cleared around each test.

    Inputs:
      - None.

    Outputs:
      - None.
    """

    set_active_secrets_router(None)
    yield
    set_active_secrets_router(None)


@pytest.fixture
def pem_router(tmp_path: Any) -> SecretsRouter:
    """Brief: Router whose TLS record holds real, parseable PEM material.

    Inputs:
      - tmp_path: pytest tmp dir holding CA/client PEM files whose bytes
        populate the record's PEM slots.

    Outputs:
      - SecretsRouter active for the test (backend "b1", record "tls1").
    """

    material = write_tls_material(tmp_path)
    record = SecretRecord(
        id="tls1",
        type="tls",
        cert_pem=Path(material["cert_file"]).read_bytes(),
        key_pem=Path(material["key_file"]).read_bytes(),
        ca_pem=Path(material["ca_file"]).read_bytes(),
    )
    router = SecretsRouter({"b1": FakeStore({"tls1": record})})
    set_active_secrets_router(router)
    return router


# ---------------------------------------------------------------------------
# Combined PEM completion
# ---------------------------------------------------------------------------


def test_combined_pem_completes_missing_key(tmp_path: Any) -> None:
    """Brief: A combined PEM cert_file alone completes the key side.

    Inputs:
      - tmp_path: pytest tmp dir holding the combined PEM fixture.

    Outputs:
      - None; asserts cert_file/key_file resolve to the same combined path
        and defaults hold.
    """

    material = write_combined_tls_material(tmp_path)
    parsed = pg_parse({"cert_file": material["cert_file"]}, location=LOCATION)
    assert parsed["cert_file"] == material["cert_file"]
    assert parsed["key_file"] == material["cert_file"]
    assert parsed["verify"] is True
    assert parsed["verify_identity"] is True


def test_combined_pem_explicit_pair_accepted(tmp_path: Any) -> None:
    """Brief: Naming the combined file on both sides is accepted.

    Inputs:
      - tmp_path: pytest tmp dir holding the combined PEM fixture.

    Outputs:
      - None; asserts the explicit cert==key pair parses and validates.
    """

    material = write_combined_tls_material(tmp_path)
    parsed = pg_parse(material, location=LOCATION)
    assert parsed["cert_file"] == parsed["key_file"] == material["cert_file"]
    assert parsed["ca_file"] == material["ca_file"]


def test_one_sided_non_combined_raises(tmp_path: Any) -> None:
    """Brief: One-sided non-combined material fails with the pairing hint.

    Inputs:
      - tmp_path: pytest tmp dir holding separate cert/key fixtures.

    Outputs:
      - None; asserts the "must be set together" error and the combined-PEM
        hint, and that the unpaired cert side is not silently accepted.
    """

    material = write_tls_material(tmp_path)
    with pytest.raises(ValueError, match=r"cert_file.*key_file.*together") as exc_info:
        pg_parse({"cert_file": material["cert_file"]}, location=LOCATION)
    message = str(exc_info.value)
    assert "combined PEM" in message
    assert "PRIVATE KEY" in message


def test_combined_pem_mysql_kwargs(tmp_path: Any) -> None:
    """Brief: The completed pair passes the same path as ssl_cert/ssl_key.

    Inputs:
      - tmp_path: pytest tmp dir holding the combined PEM fixture.

    Outputs:
      - None; asserts driver kwargs carry the combined path on both sides.
    """

    material = write_combined_tls_material(tmp_path)
    parsed = mysql_parse({"cert_file": material["cert_file"]}, location=LOCATION)
    kwargs = mysql_build_kwargs(parsed)
    assert kwargs["ssl_cert"] == material["cert_file"]
    assert kwargs["ssl_key"] == material["cert_file"]


def test_combined_pem_postgres_kwargs(tmp_path: Any) -> None:
    """Brief: The completed pair passes the same path as sslcert/sslkey.

    Inputs:
      - tmp_path: pytest tmp dir holding the combined PEM fixture.

    Outputs:
      - None; asserts libpq kwargs carry the combined path on both sides.
    """

    material = write_combined_tls_material(tmp_path)
    parsed = pg_parse({"cert_file": material["cert_file"]}, location=LOCATION)
    kwargs = pg_build_kwargs(parsed)
    assert kwargs["sslcert"] == material["cert_file"]
    assert kwargs["sslkey"] == material["cert_file"]


def test_describe_combined_pair_lists_cert_once(tmp_path: Any) -> None:
    """Brief: The startup summary names cert_file once for a combined pair.

    Inputs:
      - tmp_path: pytest tmp dir holding the combined PEM fixture.

    Outputs:
      - None; asserts cert_file appears exactly once in the summary.
    """

    material = write_combined_tls_material(tmp_path)
    parsed = pg_parse(material, location=LOCATION)
    summary = pg_describe(parsed)
    assert summary.count("cert_file") == 1
    assert "ca_file" in summary
    assert mysql_describe(parsed).count("cert_file") == 1


# ---------------------------------------------------------------------------
# Secrets refs
# ---------------------------------------------------------------------------


def test_secret_refs_expand_to_staged_paths(tmp_path: Any, pem_router: SecretsRouter) -> None:
    """Brief: ca/cert/key secret refs materialize readable PEM paths.

    Inputs:
      - tmp_path: pytest tmp dir (fixture material source).
      - pem_router: active router with a real-PEM TLS record.

    Outputs:
      - None; asserts every ref filled an existing file path and defaults
        hold.
    """

    block = {
        "ca_secret": {"id": "b1", "key": "tls1"},
        "cert_secret": {"id": "b1", "key": "tls1"},
        "key_secret": {"id": "b1", "key": "tls1"},
    }
    parsed = pg_parse(block, location=LOCATION)
    for field in ("ca_file", "cert_file", "key_file"):
        assert parsed[field], f"{field} missing"
        assert Path(parsed[field]).is_file()
    assert parsed["verify"] is True


def test_cert_secret_combined_fills_pair(tmp_path: Any) -> None:
    """Brief: One combined cert_secret fills both cert_file and key_file.

    Inputs:
      - tmp_path: pytest tmp dir holding the combined PEM fixture whose
        bytes become the record's cert slot.

    Outputs:
      - None; asserts the pair completes to the staged combined path.
    """

    material = write_combined_tls_material(tmp_path)
    record = SecretRecord(id="tls1", type="tls", cert_pem=Path(material["cert_file"]).read_bytes())
    set_active_secrets_router(SecretsRouter({"b1": FakeStore({"tls1": record})}))
    parsed = pg_parse({"cert_secret": {"id": "b1", "key": "tls1"}}, location=LOCATION)
    assert parsed["cert_file"] == parsed["key_file"]
    assert Path(parsed["cert_file"]).is_file()


def test_explicit_path_wins_over_ref(tmp_path: Any, pem_router: SecretsRouter) -> None:
    """Brief: An explicit cert_file/key_file pair overrides the cert ref.

    Inputs:
      - tmp_path: pytest tmp dir holding separate cert/key fixtures.
      - pem_router: active router with a real-PEM TLS record.

    Outputs:
      - None; asserts the explicit files are kept, not the ref's material.
    """

    material = write_tls_material(tmp_path)
    parsed = pg_parse(
        {
            "cert_file": material["cert_file"],
            "key_file": material["key_file"],
            "cert_secret": {"id": "b1", "key": "tls1"},
        },
        location=LOCATION,
    )
    assert parsed["cert_file"] == material["cert_file"]
    assert parsed["key_file"] == material["key_file"]


def test_secret_refs_without_router_fail_closed() -> None:
    """Brief: Refs with no active secrets router raise and leak nothing.

    Inputs:
      - None (the autouse fixture guarantees no active router).

    Outputs:
      - None; asserts the fail-closed error names the ref field but never
        the record id/backend values.
    """

    block = {"cert_secret": {"id": "b1", "key": "tls1"}}
    with pytest.raises(ValueError, match="require active secrets backends") as exc_info:
        pg_parse(block, location=LOCATION)
    message = str(exc_info.value)
    assert "cert_secret" in message
    assert "b1" not in message
    assert "tls1" not in message


def test_unresolvable_ref_fails_closed() -> None:
    """Brief: A ref that resolves to no PEM material raises.

    Inputs:
      - None (a router with an empty store is installed in-test).

    Outputs:
      - None; asserts the did-not-resolve error.
    """

    set_active_secrets_router(SecretsRouter({"b1": FakeStore({})}))
    with pytest.raises(ValueError, match="did not resolve"):
        pg_parse({"cert_secret": {"id": "b1", "key": "missing"}}, location=LOCATION)


def test_null_refs_treated_as_absent() -> None:
    """Brief: Null ref values (model dumps) do not trigger expansion.

    Inputs:
      - None.

    Outputs:
      - None; asserts a dumped block with None refs parses without a router
        and carries no path keys.
    """

    block = {
        "verify": True,
        "ca_file": None,
        "cert_file": None,
        "key_file": None,
        "ca_secret": None,
        "cert_secret": None,
        "key_secret": None,
    }
    parsed = pg_parse(block, location=LOCATION)
    assert parsed["verify"] is True
    assert "ca_file" not in parsed
    assert "cert_file" not in parsed


# ---------------------------------------------------------------------------
# UniFi family entry point
# ---------------------------------------------------------------------------


def test_unifi_combined_pem_completes(tmp_path: Any) -> None:
    """Brief: The UniFi parser completes a combined PEM cert side too.

    Inputs:
      - tmp_path: pytest tmp dir holding the combined PEM fixture.

    Outputs:
      - None; asserts cert_file/key_file resolve to the same path.
    """

    material = write_combined_tls_material(tmp_path)
    parsed = _parse_endpoint_tls({"cert_file": material["cert_file"]}, location=UNIFI_LOCATION)
    assert parsed["cert_file"] == parsed["key_file"] == material["cert_file"]
    assert parsed["verify"] is True


def test_unifi_secret_ref_expands(tmp_path: Any, pem_router: SecretsRouter) -> None:
    """Brief: The UniFi parser expands secrets refs through the router.

    Inputs:
      - tmp_path: pytest tmp dir (fixture material source).
      - pem_router: active router with a real-PEM TLS record.

    Outputs:
      - None; asserts the ca ref materialized an existing file path.
    """

    parsed = _parse_endpoint_tls(
        {"ca_secret": {"id": "b1", "key": "tls1"}}, location=UNIFI_LOCATION
    )
    assert parsed["verify"] is True
    assert Path(parsed["ca_file"]).is_file()
