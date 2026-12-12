"""Brief: Coverage gap tests for foghorn.plugins.resolve.etc_hosts.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import importlib
import threading
import types

import pytest
from dnslib import QTYPE, DNSRecord

from foghorn.plugins.resolve.base import PluginContext

mod = importlib.import_module("foghorn.plugins.resolve.etc_hosts")
EtcHosts = mod.EtcHosts


def test_legacy_file_path_config_variants(tmp_path) -> None:
    """Brief: Legacy file_path key merges into file_paths both ways.

    Inputs:
      - tmp_path: Fixture dir with a hosts file.

    Outputs:
      - None; asserts normalization and parse results for each variant.
    """

    hosts_file = tmp_path / "hosts"
    hosts_file.write_text("10.0.0.1 legacy.local\n", encoding="utf-8")

    only_legacy = EtcHosts(file_path=str(hosts_file))
    only_legacy.setup()
    assert only_legacy.file_paths == [str(hosts_file)]
    assert only_legacy.hosts["legacy.local"] == "10.0.0.1"

    other = tmp_path / "other"
    other.write_text("", encoding="utf-8")
    combined = EtcHosts(file_paths=[str(other)], file_path=str(hosts_file))
    combined.setup()
    assert str(hosts_file) in combined.file_paths
    assert combined.hosts["legacy.local"] == "10.0.0.1"


def test_root_domain_token_is_skipped(tmp_path) -> None:
    """Brief: Hostnames that normalize to empty are skipped during load.

    Inputs:
      - tmp_path: Hosts file with a root-domain token.

    Outputs:
      - None; asserts the empty name is absent and the real one kept.
    """

    hosts_file = tmp_path / "hosts"
    hosts_file.write_text("10.0.0.2 real.local .\n", encoding="utf-8")
    plugin = EtcHosts(file_paths=[str(hosts_file)])
    plugin.setup()
    assert plugin.hosts["real.local"] == "10.0.0.2"
    assert "" not in plugin.hosts


def test_admin_editable_file_paths_variants(tmp_path) -> None:
    """Brief: _admin_editable_file_paths honours config or falls back.

    Inputs:
      - tmp_path: Fixture dir with two hosts files.

    Outputs:
      - None; asserts dedup, filtering and fallback behaviour.
    """

    first = tmp_path / "a"
    second = tmp_path / "b"
    plugin = EtcHosts(
        file_paths=[str(first)],
        admin_editable_file_paths=[str(first), "", "  ", str(first), str(second)],
    )
    paths = plugin._admin_editable_file_paths()
    assert paths == [str(first), str(second)]

    empty_cfg = EtcHosts(file_paths=[str(first), str(second)])
    empty_cfg.file_paths = [str(first), str(second)]
    assert empty_cfg._admin_editable_file_paths() == [str(first), str(second)]

    blank_cfg = EtcHosts(file_paths=[str(first)], admin_editable_file_paths=[])
    blank_cfg.file_paths = [str(first)]
    assert blank_cfg._admin_editable_file_paths() == [str(first)]


def test_admin_validate_name_and_ip_branches() -> None:
    """Brief: _admin_validate_name_and_ip normalizes and rejects bad input.

    Inputs:
      - None; direct calls with valid and invalid names/values.

    Outputs:
      - None; asserts tuple results and ValueErrors.
    """

    plugin = EtcHosts()
    name, value = plugin._admin_validate_name_and_ip(
        name="HOST.example.", value=" 10.0.0.5 "
    )
    assert name == "host.example"
    assert value == "10.0.0.5"

    with pytest.raises(ValueError, match="name is required"):
        plugin._admin_validate_name_and_ip(name="  ", value="10.0.0.5")

    with pytest.raises(ValueError, match="invalid IP value"):
        plugin._admin_validate_name_and_ip(name="host.example", value="not-an-ip")


def test_admin_policy_allows_branches() -> None:
    """Brief: _admin_policy_allows applies block/allow name and IP policies.

    Inputs:
      - None; varied config dicts per policy branch.

    Outputs:
      - None; asserts (allowed, reason) tuples for each branch.
    """

    base = EtcHosts()
    allowed, reason = base._admin_policy_allows(name="host.example", value="10.0.0.1")
    assert allowed is True
    assert reason is None

    blocked = EtcHosts(admin_block_names=["*.example"])
    ok, reason = blocked._admin_policy_allows(name="host.example", value="10.0.0.1")
    assert ok is False
    assert reason == "name blocked by admin_block_names"

    allow = EtcHosts(admin_allow_names=["*.internal"])
    ok2, reason2 = allow._admin_policy_allows(name="host.example", value="10.0.0.1")
    assert ok2 is False
    assert reason2 == "name not allowed by admin_allow_names"
    ok3, _ = allow._admin_policy_allows(name="svc.internal", value="10.0.0.1")
    assert ok3 is True

    allow_ips = EtcHosts(admin_allow_update_ips=["10.0.0.0/24"])
    ok4, reason4 = allow_ips._admin_policy_allows(name="host.example", value="10.0.0.9")
    assert ok4 is True
    ok5, reason5 = allow_ips._admin_policy_allows(
        name="host.example", value="192.168.1.1"
    )
    assert ok5 is False
    assert reason5 == "value not allowed by admin_allow_update_ips"

    block_ips = EtcHosts(admin_block_update_ips=["192.168.0.0/16"])
    ok6, reason6 = block_ips._admin_policy_allows(
        name="host.example", value="192.168.5.5"
    )
    assert ok6 is False
    assert reason6 == "value blocked by admin_block_update_ips"
    ok7, _ = block_ips._admin_policy_allows(name="host.example", value="10.0.0.1")
    assert ok7 is True


def test_admin_validate_record_mutation(tmp_path) -> None:
    """Brief: admin_validate_record_mutation returns normalized fields.

    Inputs:
      - None; direct call with a blocked name via config.

    Outputs:
      - None; asserts allowed payload and blocked reason.
    """

    plugin = EtcHosts(admin_block_names=["blocked.example"])
    result = plugin.admin_validate_record_mutation(name="ok.example.", value="10.0.0.7")
    assert result == {
        "name": "ok.example",
        "value": "10.0.0.7",
        "allowed": True,
        "reason": None,
    }

    blocked = plugin.admin_validate_record_mutation(
        name="blocked.example", value="10.0.0.8"
    )
    assert blocked["allowed"] is False
    assert blocked["reason"] == "name blocked by admin_block_names"


def test_admin_apply_record_mutation_persist_and_memory(tmp_path) -> None:
    """Brief: admin_apply_record_mutation rewrites files and updates memory.

    Inputs:
      - tmp_path: Editable hosts file with existing rows.

    Outputs:
      - None; asserts replacement, append and in-memory updates.
    """

    hosts_file = tmp_path / "editable"
    hosts_file.write_text("# comment line\n\n10.0.0.1 old.example\n", encoding="utf-8")
    plugin = EtcHosts(
        file_paths=[str(hosts_file)],
        admin_editable_file_paths=[str(hosts_file)],
    )
    plugin.setup()

    replaced = plugin.admin_apply_record_mutation(
        name="old.example", value="10.0.0.9", persist=True
    )
    assert replaced["persisted"] is True
    assert replaced["file_path"] == str(hosts_file)
    contents = hosts_file.read_text(encoding="utf-8")
    assert "10.0.0.9 old.example # foghorn-admin" in contents
    assert "10.0.0.1 old.example" not in contents
    assert plugin.hosts["old.example"] == "10.0.0.9"
    assert plugin._entry_sources["old.example"] == str(hosts_file)

    appended = plugin.admin_apply_record_mutation(
        name="new.example", value="10.0.0.10", persist=True
    )
    assert appended["file_path"] == str(hosts_file)
    assert "10.0.0.10 new.example # foghorn-admin" in hosts_file.read_text(
        encoding="utf-8"
    )

    temporary = plugin.admin_apply_record_mutation(
        name="temp.example", value="10.0.0.11"
    )
    assert temporary["persisted"] is False
    assert temporary["file_path"] is None
    assert plugin.hosts["temp.example"] == "10.0.0.11"
    assert plugin._entry_sources["temp.example"] == "admin-temporary"


def test_admin_apply_record_mutation_error_paths(tmp_path) -> None:
    """Brief: admin_apply_record_mutation rejects policy and path violations.

    Inputs:
      - tmp_path: Fixture dir for an editable file.

    Outputs:
      - None; asserts ValueErrors for rejection, missing paths and bad file.
    """

    hosts_file = tmp_path / "editable"
    hosts_file.write_text("", encoding="utf-8")
    plugin = EtcHosts(
        file_paths=[str(hosts_file)],
        admin_editable_file_paths=[str(hosts_file)],
        admin_block_names=["*.bad"],
    )
    plugin.setup()

    with pytest.raises(ValueError, match="name blocked by admin_block_names"):
        plugin.admin_apply_record_mutation(name="x.bad", value="10.0.0.1", persist=True)

    # Empty after blank-filtering: raw list is truthy but yields no paths.
    no_paths = EtcHosts(admin_editable_file_paths=["   "])
    no_paths.file_paths = [str(hosts_file)]
    with pytest.raises(ValueError, match="no editable file paths"):
        no_paths.admin_apply_record_mutation(
            name="ok.example", value="10.0.0.1", persist=True
        )

    with pytest.raises(ValueError, match="not allowed by admin_editable_file_paths"):
        plugin.admin_apply_record_mutation(
            name="ok.example",
            value="10.0.0.1",
            persist=True,
            file_path=str(tmp_path / "elsewhere"),
        )


def test_admin_delete_record_mutation(tmp_path) -> None:
    """Brief: admin_delete_record_mutation removes rows and memory entries.

    Inputs:
      - tmp_path: Editable hosts file with one matching row.

    Outputs:
      - None; asserts file rewrite and memory deletion outcomes.
    """

    hosts_file = tmp_path / "editable"
    hosts_file.write_text(
        "10.0.0.1 gone.example\n10.0.0.2 stay.example\n", encoding="utf-8"
    )
    plugin = EtcHosts(
        file_paths=[str(hosts_file)],
        admin_editable_file_paths=[str(hosts_file)],
    )
    plugin.setup()
    plugin.hosts["gone.example"] = "10.0.0.1"
    plugin._entry_sources["gone.example"] = str(hosts_file)

    result = plugin.admin_delete_record_mutation(name="gone.example", persist=True)
    assert result["deleted"] is True
    assert result["file_path"] == str(hosts_file)
    contents = hosts_file.read_text(encoding="utf-8")
    assert "gone.example" not in contents
    assert "stay.example" in contents
    assert "gone.example" not in plugin.hosts

    missing = plugin.admin_delete_record_mutation(name="never.example")
    assert missing["deleted"] is False

    with pytest.raises(ValueError, match="name is required"):
        plugin.admin_delete_record_mutation(name=" ")


def test_admin_delete_record_mutation_error_paths(tmp_path) -> None:
    """Brief: admin_delete_record_mutation enforces editable path policy.

    Inputs:
      - tmp_path: Fixture dir with one editable file.

    Outputs:
      - None; asserts ValueErrors for empty config and foreign paths.
    """

    hosts_file = tmp_path / "editable"
    hosts_file.write_text("", encoding="utf-8")
    plugin = EtcHosts(
        file_paths=[str(hosts_file)],
        admin_editable_file_paths=[str(hosts_file)],
    )
    plugin.setup()

    with pytest.raises(ValueError, match="not allowed by admin_editable_file_paths"):
        plugin.admin_delete_record_mutation(
            name="gone.example",
            persist=True,
            file_path=str(tmp_path / "foreign"),
        )

    # Blank-filtered list leaves no editable paths.
    no_paths = EtcHosts(admin_editable_file_paths=["   "])
    no_paths.file_paths = [str(hosts_file)]
    with pytest.raises(ValueError, match="no editable file paths"):
        no_paths.admin_delete_record_mutation(name="x.example", persist=True)


def test_targets_ptr_hostname_branches() -> None:
    """Brief: _targets_ptr_hostname gates on domain config and target name.

    Inputs:
      - None; direct calls with varied _targets_* attributes and a stub ctx.

    Outputs:
      - None; asserts True/False outcomes for each branch.
    """

    plugin = EtcHosts()
    plugin.setup()

    no_domains = types.SimpleNamespace(qname="anything")
    assert plugin._targets_ptr_hostname(no_domains, "host.example") is False

    plugin._targets_domains = ["example"]
    plugin._targets_domains_mode = "any"
    any_ctx = types.SimpleNamespace(qname="anything")
    assert plugin._targets_ptr_hostname(any_ctx, "host.example") is False

    plugin._targets_domains_mode = "all"
    empty_target = types.SimpleNamespace(qname="anything")
    assert plugin._targets_ptr_hostname(empty_target, "") is False


def test_pre_resolve_ptr_without_reverse_name(tmp_path) -> None:
    """Brief: PTR queries for forward names are not answered.

    Inputs:
      - tmp_path: Hosts file with a forward mapping.

    Outputs:
      - None; asserts pre_resolve returns None for PTR on a forward name.
    """

    hosts_file = tmp_path / "hosts"
    hosts_file.write_text("10.0.0.3 fwd.example\n", encoding="utf-8")
    plugin = EtcHosts(file_paths=[str(hosts_file)])
    plugin.setup()
    ctx = PluginContext(client_ip="127.0.0.1")
    query = DNSRecord.question("fwd.example", "PTR")
    decision = plugin.pre_resolve("fwd.example", QTYPE.PTR, query.pack(), ctx)
    assert decision is None


def test_poll_loop_reloads_and_stops(tmp_path, monkeypatch) -> None:
    """Brief: _poll_loop reloads once and exits when the stop event is set.

    Inputs:
      - tmp_path: Hosts file.
      - monkeypatch: Reload stub that sets the stop event.

    Outputs:
      - None; asserts the reload ran exactly once.
    """

    hosts_file = tmp_path / "hosts"
    hosts_file.write_text("10.0.0.4 poll.example\n", encoding="utf-8")
    plugin = EtcHosts(file_paths=[str(hosts_file)])
    plugin.setup()

    stop = threading.Event()
    plugin._poll_stop = stop
    plugin._poll_interval = 0.01
    monkeypatch.setattr(plugin, "_have_files_changed", lambda: True)

    reloads: list[int] = []

    def _reload():
        reloads.append(1)
        stop.set()

    monkeypatch.setattr(plugin, "_reload_hosts_from_watchdog", _reload)
    plugin._poll_loop()
    assert reloads == [1]

    # No stop event or non-positive interval exits immediately.
    plugin._poll_stop = None
    plugin._poll_loop()
