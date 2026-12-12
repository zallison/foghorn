"""Brief: Coverage gap tests for zone_records dnssec query helpers.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import importlib
from types import SimpleNamespace

from dnslib import QTYPE, DNSRecord


def test_cap_nsec3_iterations_negative_returns_zero() -> None:
    """Brief: _cap_nsec3_iterations maps negative iteration counts to (0, True).

    Inputs:
      - None.

    Outputs:
      - None; asserts the clamped result for a negative input.
    """

    mod = importlib.import_module("foghorn.plugins.resolve.zone_records.dnssec")
    assert mod._cap_nsec3_iterations(-1, 1) == (0, True)


def test_nsec3_hash_cached_without_dnssec_module(monkeypatch) -> None:
    """Brief: _nsec3_hash_cached returns None when the dnssec module is absent.

    Inputs:
      - monkeypatch: forces the optional _dns_dnssec module to None.

    Outputs:
      - None; asserts None is returned from the cached helper.
    """

    mod = importlib.import_module("foghorn.plugins.resolve.zone_records.dnssec")
    monkeypatch.setattr(mod, "_dns_dnssec", None)
    assert mod._nsec3_hash_cached("gap-unique.example.", b"", 0, 1) is None


def test_client_wants_dnssec_skips_non_opt_records() -> None:
    """Brief: client_wants_dnssec ignores additional records that are not OPT.

    Inputs:
      - None.

    Outputs:
      - None; asserts False when the only additional record is a non-OPT RR.
    """

    mod = importlib.import_module("foghorn.plugins.resolve.zone_records.dnssec")
    request = SimpleNamespace(ar=[SimpleNamespace(rtype=QTYPE.A)])
    assert mod.client_wants_dnssec(request) is False


def _hash_stub(monkeypatch, hash_value: str | None = "ABCDEF") -> object:
    """Brief: Import the module and stub its NSEC3 hash helper.

    Inputs:
      - monkeypatch: fixture used to replace _nsec3_hash_cached.
      - hash_value: Fixed hash string returned by the stub.

    Outputs:
      - module: The imported zone_records dnssec module.
    """

    mod = importlib.import_module("foghorn.plugins.resolve.zone_records.dnssec")
    monkeypatch.setattr(mod, "_nsec3_hash_cached", lambda *a, **k: hash_value)
    return mod


def test_add_rrset_to_reply_additional_section() -> None:
    """Brief: The 'additional' section routes RRs into reply.ar.

    Inputs:
      - An A RRset added with section='additional'.

    Outputs:
      - None; assertions that True is returned and ar holds one RR.
    """

    mod = importlib.import_module("foghorn.plugins.resolve.zone_records.dnssec")
    reply = DNSRecord.question("example.com", "A")
    added = mod.add_rrset_to_reply(
        reply,
        "example.com.",
        int(QTYPE.A),
        3600,
        ["1.2.3.4"],
        False,
        None,
        section="additional",
    )
    assert added is True
    assert len(reply.ar) == 1


def test_find_closest_encloser_returns_indexed_ancestor() -> None:
    """Brief: The closest encloser is the first indexed ancestor.

    Inputs:
      - qname under an indexed name inside the zone.

    Outputs:
      - None; assertion that the indexed ancestor is returned.
    """

    mod = importlib.import_module("foghorn.plugins.resolve.zone_records.dnssec")
    assert (
        mod._find_closest_encloser("sub.deep.example", "example", {"deep.example": {}})
        == "deep.example"
    )


def test_find_closest_encloser_breaks_without_dot() -> None:
    """Brief: A dotless candidate stops the walk and yields the apex.

    Inputs:
      - Single-label qname with an empty name index.

    Outputs:
      - None; assertion that the apex is returned.
    """

    mod = importlib.import_module("foghorn.plugins.resolve.zone_records.dnssec")
    assert mod._find_closest_encloser("single", "other", {}) == "other"


def test_add_nsec3_denial_requires_mapping_dict() -> None:
    """Brief: A non-dict mapping_by_qtype aborts proof generation.

    Inputs:
      - mapping_by_qtype=None.

    Outputs:
      - None; assertion that the authority section stays empty.
    """

    mod = importlib.import_module("foghorn.plugins.resolve.zone_records.dnssec")
    reply = DNSRecord.question("example.com", "A")
    mod.add_nsec3_denial_of_existence(
        reply, "example.com", int(QTYPE.A), "example.com", {}, {}, None
    )
    assert reply.auth == []


def test_add_nsec3_denial_without_nsec3param_entry() -> None:
    """Brief: Missing zone NSEC3PARAM stops proof generation.

    Inputs:
      - NSEC3 owners in the mapping but no NSEC3PARAM record.

    Outputs:
      - None; assertion that the authority section stays empty.
    """

    mod = importlib.import_module("foghorn.plugins.resolve.zone_records.dnssec")
    reply = DNSRecord.question("example.com", "A")
    mapping = {int(QTYPE.NSEC3): {"abc.example.com": []}}
    mod.add_nsec3_denial_of_existence(
        reply, "example.com", int(QTYPE.A), "example.com", {}, {}, mapping
    )
    assert reply.auth == []


def test_add_nsec3_denial_empty_param_values() -> None:
    """Brief: An NSEC3PARAM entry without values stops proofs.

    Inputs:
      - NSEC3PARAM record with an empty value list.

    Outputs:
      - None; assertion that the authority section stays empty.
    """

    mod = importlib.import_module("foghorn.plugins.resolve.zone_records.dnssec")
    reply = DNSRecord.question("example.com", "A")
    records = {("example.com", int(QTYPE.NSEC3PARAM)): (3600, [], None)}
    mapping = {int(QTYPE.NSEC3): {"abc.example.com": []}}
    mod.add_nsec3_denial_of_existence(
        reply, "example.com", int(QTYPE.A), "example.com", records, {}, mapping
    )
    assert reply.auth == []


def test_add_nsec3_denial_unparseable_param_string() -> None:
    """Brief: A garbage NSEC3PARAM value aborts with a debug log.

    Inputs:
      - NSEC3PARAM record whose first value is not parseable.

    Outputs:
      - None; assertion that the authority section stays empty.
    """

    mod = importlib.import_module("foghorn.plugins.resolve.zone_records.dnssec")
    reply = DNSRecord.question("example.com", "A")
    records = {("example.com", int(QTYPE.NSEC3PARAM)): (3600, ["garbage"], None)}
    mapping = {int(QTYPE.NSEC3): {"abc.example.com": []}}
    mod.add_nsec3_denial_of_existence(
        reply, "example.com", int(QTYPE.A), "example.com", records, {}, mapping
    )
    assert reply.auth == []


def test_add_nsec3_denial_nonhex_salt_and_null_hash(monkeypatch) -> None:
    """Brief: An invalid hex salt falls back to text; a None hash stops.

    Inputs:
      - NSEC3PARAM with a non-hex salt; stubbed hash helper returning None.

    Outputs:
      - None; assertion that the authority section stays empty.
    """

    mod = _hash_stub(monkeypatch, hash_value=None)
    reply = DNSRecord.question("example.com", "A")
    records = {("example.com", int(QTYPE.NSEC3PARAM)): (3600, ["1 0 0 xyz"], None)}
    mapping = {int(QTYPE.NSEC3): {"abc.example.com": []}}
    name_index = {"example.com": {int(QTYPE.A): (3600, ["1.2.3.4"], None)}}
    mod.add_nsec3_denial_of_existence(
        reply, "example.com", int(QTYPE.A), "example.com", records, name_index, mapping
    )
    assert reply.auth == []


def test_add_nsec3_denial_dnssec_module_missing(monkeypatch) -> None:
    """Brief: Without dnspython dnssec, NODATA proofs are skipped.

    Inputs:
      - _dns_dnssec forced to None; existing-name (NODATA) query.

    Outputs:
      - None; assertion that the authority section stays empty.
    """

    mod = importlib.import_module("foghorn.plugins.resolve.zone_records.dnssec")
    monkeypatch.setattr(mod, "_dns_dnssec", None)
    reply = DNSRecord.question("example.com", "A")
    records = {("example.com", int(QTYPE.NSEC3PARAM)): (3600, ["1 0 0 -"], None)}
    mapping = {int(QTYPE.NSEC3): {"abc.example.com": []}}
    name_index = {"example.com": {int(QTYPE.A): (3600, ["1.2.3.4"], None)}}
    mod.add_nsec3_denial_of_existence(
        reply, "example.com", int(QTYPE.A), "example.com", records, name_index, mapping
    )
    assert reply.auth == []


def test_add_nsec3_denial_hash_failure(monkeypatch) -> None:
    """Brief: A raising hash helper aborts proof generation.

    Inputs:
      - _nsec3_hash_cached monkeypatched to raise.

    Outputs:
      - None; assertion that the authority section stays empty.
    """

    mod = importlib.import_module("foghorn.plugins.resolve.zone_records.dnssec")

    def _boom(*args: object, **kwargs: object) -> str:
        raise RuntimeError("boom")

    monkeypatch.setattr(mod, "_nsec3_hash_cached", _boom)
    reply = DNSRecord.question("example.com", "A")
    records = {("example.com", int(QTYPE.NSEC3PARAM)): (3600, ["1 0 0 -"], None)}
    mapping = {int(QTYPE.NSEC3): {"abc.example.com": []}}
    name_index = {"example.com": {int(QTYPE.A): (3600, ["1.2.3.4"], None)}}
    mod.add_nsec3_denial_of_existence(
        reply, "example.com", int(QTYPE.A), "example.com", records, name_index, mapping
    )
    assert reply.auth == []


def test_add_nsec3_denial_qname_not_deeper_than_apex() -> None:
    """Brief: A qname at apex depth stops before deriving names.

    Inputs:
      - qname equal to the zone apex with an empty name index.

    Outputs:
      - None; assertion that the authority section stays empty.
    """

    mod = importlib.import_module("foghorn.plugins.resolve.zone_records.dnssec")
    reply = DNSRecord.question("example.com", "A")
    records = {("example.com", int(QTYPE.NSEC3PARAM)): (3600, ["1 0 0 -"], None)}
    mapping = {int(QTYPE.NSEC3): {"abc.example.com": []}}
    mod.add_nsec3_denial_of_existence(
        reply, "example.com", int(QTYPE.A), "example.com", records, {}, mapping
    )
    assert reply.auth == []


def test_add_nsec3_denial_owner_outside_zone(monkeypatch) -> None:
    """Brief: NSEC3 owners outside the zone yield no proof material.

    Inputs:
      - mapping owner in a different zone than the queried apex.

    Outputs:
      - None; assertion that the authority section stays empty.
    """

    mod = _hash_stub(monkeypatch, hash_value="0123456789ABCDEF0123456789ABCDEF")
    reply = DNSRecord.question("sub.example.com", "A")
    records = {("example.com", int(QTYPE.NSEC3PARAM)): (3600, ["1 0 0 -"], None)}
    mapping = {int(QTYPE.NSEC3): {"zzz.other.com": []}}
    mod.add_nsec3_denial_of_existence(
        reply, "sub.example.com", int(QTYPE.A), "example.com", records, {}, mapping
    )
    assert reply.auth == []


def test_add_nsec3_denial_nodata_exact_owner_missing(monkeypatch) -> None:
    """Brief: A NODATA proof needs an exact NSEC3 at the hashed owner.

    Inputs:
      - Stubbed hash whose lowercase owner is absent from the zone.

    Outputs:
      - None; assertion that the authority section stays empty.
    """

    mod = _hash_stub(monkeypatch, hash_value="0123456789ABCDEF0123456789ABCDEF")
    reply = DNSRecord.question("example.com", "A")
    records = {("example.com", int(QTYPE.NSEC3PARAM)): (3600, ["1 0 0 -"], None)}
    mapping = {int(QTYPE.NSEC3): {"abc.example.com": []}}
    name_index = {"example.com": {int(QTYPE.A): (3600, ["1.2.3.4"], None)}}
    mod.add_nsec3_denial_of_existence(
        reply, "example.com", int(QTYPE.A), "example.com", records, name_index, mapping
    )
    assert reply.auth == []


def test_add_nsec3_denial_nodata_exact_record_missing(monkeypatch) -> None:
    """Brief: A missing NSEC3 RRset for the hashed owner stops proofs.

    Inputs:
      - Hashed owner present in the mapping but absent from records.

    Outputs:
      - None; assertion that the authority section stays empty.
    """

    mod = _hash_stub(monkeypatch, hash_value="ABCDEF")
    reply = DNSRecord.question("example.com", "A")
    records = {("example.com", int(QTYPE.NSEC3PARAM)): (3600, ["1 0 0 -"], None)}
    mapping = {int(QTYPE.NSEC3): {"abcdef.example.com": []}}
    name_index = {"example.com": {int(QTYPE.A): (3600, ["1.2.3.4"], None)}}
    mod.add_nsec3_denial_of_existence(
        reply, "example.com", int(QTYPE.A), "example.com", records, name_index, mapping
    )
    assert reply.auth == []


def test_add_nsec3_denial_bitmap_denies_qtype(monkeypatch) -> None:
    """Brief: An NSEC3 bitmap lacking the qtype authorizes the denial.

    Inputs:
      - Exact NSEC3 with a short and a denying bitmap value.

    Outputs:
      - None; assertion that the function completes without RRs.
    """

    mod = _hash_stub(monkeypatch, hash_value="ABCDEF")
    reply = DNSRecord.question("example.com", "A")
    records = {
        ("example.com", int(QTYPE.NSEC3PARAM)): (3600, ["1 0 0 -"], None),
        ("abcdef.example.com", int(QTYPE.NSEC3)): (
            3600,
            ["1 0 0 -", "1 0 0 - NS"],
            None,
        ),
    }
    mapping = {int(QTYPE.NSEC3): {"abcdef.example.com": []}}
    name_index = {"example.com": {int(QTYPE.A): (3600, ["1.2.3.4"], None)}}
    mod.add_nsec3_denial_of_existence(
        reply, "example.com", int(QTYPE.A), "example.com", records, name_index, mapping
    )
    assert reply.auth == []


def test_add_nsec3_denial_bitmap_contains_qtype(monkeypatch) -> None:
    """Brief: A bitmap containing the qtype rejects the NODATA denial.

    Inputs:
      - Exact NSEC3 whose bitmap lists the queried type.

    Outputs:
      - None; assertion that the authority section stays empty.
    """

    mod = _hash_stub(monkeypatch, hash_value="ABCDEF")
    reply = DNSRecord.question("example.com", "A")
    records = {
        ("example.com", int(QTYPE.NSEC3PARAM)): (3600, ["1 0 0 -"], None),
        ("abcdef.example.com", int(QTYPE.NSEC3)): (3600, ["1 0 0 - A NS"], None),
    }
    mapping = {int(QTYPE.NSEC3): {"abcdef.example.com": []}}
    name_index = {"example.com": {int(QTYPE.A): (3600, ["1.2.3.4"], None)}}
    mod.add_nsec3_denial_of_existence(
        reply, "example.com", int(QTYPE.A), "example.com", records, name_index, mapping
    )
    assert reply.auth == []
