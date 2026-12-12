"""Brief: Helper-level coverage tests for the ZoneRecords resolver module.

Inputs:
  - None; fake plugin objects, SimpleNamespace contexts and monkeypatched
    sys.modules / dnssec helpers.

Outputs:
  - None; assertions on policy parsing, entry shape handling, search-alias
    decisions, PTR reverse lookups and opcode dispatch guards.
"""

from __future__ import annotations

import sys
import threading
import types
from types import SimpleNamespace

from dnslib import QTYPE

from foghorn.plugins.resolve.zone_records import resolver


class _TargetsPlugin:
    """Brief: Minimal plugin double exposing targets() for reverse-PTR tests.

    Inputs:
      - records: Optional RRset mapping used by _get_reverse_ptr_values.
      - domains: Optional _targets_domains list.
      - mode: Optional _targets_domains_mode value.
      - raise_targets: When True, targets() raises instead of answering.
      - match_result: Value targets() returns for non-raising mode.

    Outputs:
      - None; instance attributes consumed by resolver helpers.
    """

    def __init__(
        self,
        records: dict | None = None,
        domains: list | None = None,
        mode: str = "any",
        raise_targets: bool = False,
        match_result: bool = False,
    ) -> None:
        self.records = records or {}
        self._targets_domains = domains or []
        self._targets_domains_mode = mode
        self._raise_targets = raise_targets
        self._match_result = match_result

    def targets(self, ctx: object) -> bool:
        """Brief: Answer whether the current qname matches the target list.

        Inputs:
          - ctx: Context whose qname the resolver swapped to a PTR target.

        Outputs:
          - bool match result, or raises when configured to fail.
        """

        if self._raise_targets:
            raise RuntimeError("targets boom")
        return self._match_result


def test_get_any_query_policy_bad_limit_values() -> None:
    """Brief: Unparseable ANY limits fall back to module defaults.

    Inputs:
      - None; fake plugin with string/None limit attributes.

    Outputs:
      - None; asserts defaults survive both failed int() conversions.
    """

    plugin = SimpleNamespace(
        config={},
        _any_answer_rrset_limit="abc",
        _any_answer_record_limit=None,
    )
    enabled, rrset_limit, record_limit = resolver._get_any_query_policy(plugin)
    assert enabled is False
    assert rrset_limit == resolver._DEFAULT_ANY_ANSWER_RRSET_LIMIT
    assert record_limit == resolver._DEFAULT_ANY_ANSWER_RECORD_LIMIT

    plugin_ok = SimpleNamespace(
        config={"any_query_enabled": True, "any_answer_rrset_limit": 5}
    )
    enabled_ok, rrset_ok, record_ok = resolver._get_any_query_policy(plugin_ok)
    assert enabled_ok is True
    assert rrset_ok == 5
    assert record_ok == resolver._DEFAULT_ANY_ANSWER_RECORD_LIMIT


def test_entry_has_update_source_variants() -> None:
    """Brief: Update-source tagging handles malformed and odd entries.

    Inputs:
      - None; tuple entries with bad shapes and non-collection sources.

    Outputs:
      - None; asserts True only for list/set sources containing "update".
    """

    assert resolver._entry_has_update_source((300, ["a"], ["update"])) is True
    assert resolver._entry_has_update_source((300, ["a"], {"update"})) is True
    assert resolver._entry_has_update_source((300, ["a"], ["dns"])) is False
    assert resolver._entry_has_update_source(5) is False
    assert resolver._entry_has_update_source((300, ["a"], "update")) is False


def test_search_alias_applies_excluded_and_empty_names() -> None:
    """Brief: Search alias synthesis is skipped for ANY and blank names.

    Inputs:
      - None; name/qtype combinations around the guard branches.

    Outputs:
      - None; asserts False for excluded qtype and empty owner names.
    """

    assert (
        resolver._search_alias_applies("a.example", "b.example", int(QTYPE.ANY))
        is False
    )
    assert resolver._search_alias_applies("", "b.example", int(QTYPE.A)) is False
    assert resolver._search_alias_applies("a.example", "", int(QTYPE.A)) is False
    assert (
        resolver._search_alias_applies("a.example", "b.example", int(QTYPE.A)) is True
    )


def test_min_rrset_ttl_bad_and_nonpositive_entries() -> None:
    """Brief: TTL scan skips unparseable and non-positive TTLs.

    Inputs:
      - None; RRset mappings with string/zero TTLs and empty inputs.

    Outputs:
      - None; asserts default TTL when nothing positive remains.
    """

    bad = {int(QTYPE.PTR): ("abc", [], []), int(QTYPE.A): (0, [], [])}
    assert resolver._min_rrset_ttl(bad) == 300
    assert resolver._min_rrset_ttl(bad, default_ttl=42) == 42
    assert resolver._min_rrset_ttl(None) == 300
    mixed = {int(QTYPE.PTR): ("abc", [], []), int(QTYPE.A): (60, [], [])}
    assert resolver._min_rrset_ttl(mixed) == 60


def test_get_reverse_ptr_values_variants() -> None:
    """Brief: PTR lookup tolerates missing locks and odd entry shapes.

    Inputs:
      - None; fake plugins with missing/None locks and 2-, 3-, and malformed
        entries.

    Outputs:
      - None; asserts cleaned PTR lists or empty results per entry shape.
    """

    owner = "1.0.0.127.in-addr.arpa"
    ptr_code = int(QTYPE.PTR)

    plugin_no_lock = SimpleNamespace(
        records={(owner, ptr_code): (300, ["h1.example", "  ", "h2.example"], [])}
    )
    assert resolver._get_reverse_ptr_values(plugin_no_lock, owner, ptr_code) == [
        "h1.example",
        "h2.example",
    ]

    plugin_with_lock = SimpleNamespace(
        _records_lock=threading.Lock(),
        records={(owner, ptr_code): (300, ("h3.example",), {"dns"})},
    )
    assert resolver._get_reverse_ptr_values(plugin_with_lock, owner, ptr_code) == [
        "h3.example"
    ]

    plugin_missing = SimpleNamespace(records={})
    assert resolver._get_reverse_ptr_values(plugin_missing, owner, ptr_code) == []

    plugin_two_tuple = SimpleNamespace(records={(owner, ptr_code): (300, "h4.example")})
    assert resolver._get_reverse_ptr_values(plugin_two_tuple, owner, ptr_code) == [
        "h4.example"
    ]

    plugin_overlong = SimpleNamespace(records={(owner, ptr_code): (1, 2, 3, 4)})
    assert resolver._get_reverse_ptr_values(plugin_overlong, owner, ptr_code) == []

    plugin_not_iterable = SimpleNamespace(records={(owner, ptr_code): 5})
    assert resolver._get_reverse_ptr_values(plugin_not_iterable, owner, ptr_code) == []


def test_targets_match_reverse_ptr_hostname_variants() -> None:
    """Brief: Reverse-PTR targeting checks qtype, suffix, policy and matches.

    Inputs:
      - None; fake plugins and SimpleNamespace contexts across guard paths.

    Outputs:
      - None; asserts True only when a PTR target satisfies targets().
    """

    reverse_owner = "1.0.0.127.in-addr.arpa"
    ptr_code = int(QTYPE.PTR)
    ctx = SimpleNamespace(qname="orig.example")

    plugin_a = _TargetsPlugin()
    assert (
        resolver._targets_match_reverse_ptr_hostname(
            plugin_a, ctx, reverse_owner, int(QTYPE.A)
        )
        is False
    )

    plugin_b = _TargetsPlugin()
    assert (
        resolver._targets_match_reverse_ptr_hostname(
            plugin_b, ctx, "example.com", ptr_code
        )
        is False
    )

    plugin_no_domains = _TargetsPlugin()
    assert (
        resolver._targets_match_reverse_ptr_hostname(
            plugin_no_domains, ctx, reverse_owner, ptr_code
        )
        is False
    )

    plugin_any_mode = _TargetsPlugin(domains=["x.example"])
    assert (
        resolver._targets_match_reverse_ptr_hostname(
            plugin_any_mode, ctx, reverse_owner, ptr_code
        )
        is False
    )

    plugin_no_ptrs = _TargetsPlugin(domains=["x.example"], mode="exact")
    assert (
        resolver._targets_match_reverse_ptr_hostname(
            plugin_no_ptrs, ctx, reverse_owner, ptr_code
        )
        is False
    )

    records = {(reverse_owner, ptr_code): (300, ["target.example"], [])}

    plugin_match = _TargetsPlugin(
        records=records,
        domains=["target.example"],
        mode="exact",
        match_result=True,
    )
    assert (
        resolver._targets_match_reverse_ptr_hostname(
            plugin_match, ctx, reverse_owner, ptr_code
        )
        is True
    )

    plugin_raise = _TargetsPlugin(
        records=records,
        domains=["target.example"],
        mode="exact",
        raise_targets=True,
    )
    assert (
        resolver._targets_match_reverse_ptr_hostname(
            plugin_raise, ctx, reverse_owner, ptr_code
        )
        is False
    )
    assert ctx.qname == "orig.example"

    plugin_no_match = _TargetsPlugin(
        records=records,
        domains=["target.example"],
        mode="exact",
        match_result=False,
    )
    assert (
        resolver._targets_match_reverse_ptr_hostname(
            plugin_no_match, ctx, reverse_owner, ptr_code
        )
        is False
    )


def test_add_positive_rrset_search_alias_cname_failure(monkeypatch) -> None:
    """Brief: A failed search CNAME aborts the positive RRset addition.

    Inputs:
      - monkeypatch: Makes dnssec.add_rrset_to_reply always return False.

    Outputs:
      - None; asserts the helper short-circuits with False.
    """

    monkeypatch.setattr(resolver.dnssec, "add_rrset_to_reply", lambda *a, **k: False)
    assert (
        resolver._add_positive_rrset_with_search_alias(
            SimpleNamespace(),
            "a.example",
            "b.example",
            int(QTYPE.A),
            300,
            ["1.2.3.4"],
            False,
        )
        is False
    )


def test_handle_opcode_notify_import_failure(monkeypatch) -> None:
    """Brief: NOTIFY dispatch swallows a broken zone_records import.

    Inputs:
      - monkeypatch: Replaces the zone_records package with an empty
        SimpleNamespace so _handle_notify_opcode cannot resolve.

    Outputs:
      - None; asserts handle_opcode returns None instead of raising.
    """

    monkeypatch.setitem(
        sys.modules,
        "foghorn.plugins.resolve.zone_records",
        types.SimpleNamespace(),
    )
    out = resolver.handle_opcode(
        SimpleNamespace(), 4, "example.example", int(QTYPE.A), b"", SimpleNamespace()
    )
    assert out is None


def test_handle_opcode_other_opcode_returns_none() -> None:
    """Brief: Non-NOTIFY/UPDATE opcodes are ignored by the dispatcher.

    Inputs:
      - None; opcode 0 (QUERY) with a bare plugin and context.

    Outputs:
      - None; asserts handle_opcode returns None.
    """

    out = resolver.handle_opcode(
        SimpleNamespace(), 0, "example.example", int(QTYPE.A), b"", SimpleNamespace()
    )
    assert out is None
