"""Brief: Unit tests for the process-wide secrets router (mocked backends).

Inputs:
  - None (fake SecretsStore instances; no network or live services).

Outputs:
  - None; assertions cover backend registration, ref resolution shapes,
    TSIG/DNSSEC helpers, lifecycle methods and load_secrets_router config.
"""

from __future__ import annotations

import logging
from typing import Any

import pytest

from foghorn.plugins.secrets import router as router_mod
from foghorn.plugins.secrets.base import SecretRecord, SecretsStore
from foghorn.plugins.secrets.router import (
    SecretsRouter,
    _normalize_backend_id,
    get_active_secrets_router,
    load_secrets_router,
    set_active_secrets_router,
)


class FakeStore(SecretsStore):
    """Brief: In-memory SecretsStore with programmable get/list/probe results.

    Inputs:
      - records: Optional mapping of secret id to SecretRecord.
      - tsig_keys: Optional canned get_tsig_keys result.
      - dnssec_result: Optional canned get_dnssec_keys_for_zone result.

    Outputs:
      - SecretsStore subclass usable for router unit tests.
    """

    def __init__(
        self,
        records: dict[str, SecretRecord] | None = None,
        *,
        tsig_keys: list[dict[str, Any]] | None = None,
        dnssec_result: tuple[SecretRecord | None, SecretRecord | None] | None = None,
        probe_ok: bool = True,
        probe_raises: Exception | None = None,
        reload_raises: Exception | None = None,
        close_raises: Exception | None = None,
    ) -> None:
        """Brief: Initialize fake state.

        Inputs:
          - See class docstring.

        Outputs:
          - None.
        """

        super().__init__()
        self._records: dict[str, SecretRecord] = dict(records or {})
        self._tsig_keys: list[dict[str, Any]] = list(tsig_keys or [])
        self._dnssec_result = dnssec_result
        self._probe_ok = probe_ok
        self._probe_raises = probe_raises
        self._reload_raises = reload_raises
        self._close_raises = close_raises
        self.reload_calls = 0
        self.close_calls = 0
        self.put_calls: list[SecretRecord] = []

    def validate_connection(self) -> bool:
        """Brief: Return canned probe result.

        Inputs:
          - None.

        Outputs:
          - bool or raises when probe_raises is set.
        """

        if self._probe_raises is not None:
            raise self._probe_raises
        return self._probe_ok

    def get(self, secret_id: str) -> SecretRecord | None:
        """Brief: Look up a record by id.

        Inputs:
          - secret_id: Secret id.

        Outputs:
          - SecretRecord or None.
        """

        return self._records.get(secret_id)

    def list(self, type: str | None = None) -> list[SecretRecord]:
        """Brief: Return canned records, optionally type-filtered.

        Inputs:
          - type: Optional type filter (case-insensitive).

        Outputs:
          - list[SecretRecord].
        """

        recs = list(self._records.values())
        if type is None:
            return recs
        type_l = str(type).lower()
        return [r for r in recs if str(r.type).lower() == type_l]

    def put(self, record: SecretRecord) -> None:
        """Brief: Record the put and store the record.

        Inputs:
          - record: SecretRecord to persist.

        Outputs:
          - None.
        """

        self.put_calls.append(record)
        self._records[record.id] = record

    def reload(self) -> None:
        """Brief: Count reloads; raise when reload_raises is set.

        Inputs:
          - None.

        Outputs:
          - None.
        """

        self.reload_calls += 1
        if self._reload_raises is not None:
            raise self._reload_raises

    def close(self) -> None:
        """Brief: Count closes; raise when close_raises is set.

        Inputs:
          - None.

        Outputs:
          - None.
        """

        self.close_calls += 1
        if self._close_raises is not None:
            raise self._close_raises

    def get_tsig_keys(self, **kwargs: Any) -> list[dict[str, Any]]:
        """Brief: Return canned TSIG key dicts and remember the call kwargs.

        Inputs:
          - **kwargs: Passthrough (secret_ids) captured for assertions.

        Outputs:
          - list[dict[str, Any]].
        """

        self.last_tsig_kwargs = kwargs
        return list(self._tsig_keys)

    def get_dnssec_keys_for_zone(
        self,
        zone: str,
        *,
        ksk_id: str | None = None,
        zsk_id: str | None = None,
    ) -> tuple[SecretRecord | None, SecretRecord | None]:
        """Brief: Return canned DNSSEC result and remember the call kwargs.

        Inputs:
          - zone: Zone apex.
          - ksk_id / zsk_id: Optional explicit secret ids.

        Outputs:
          - (ksk, zsk) tuple.
        """

        self.last_dnssec_kwargs = {"zone": zone, "ksk_id": ksk_id, "zsk_id": zsk_id}
        if self._dnssec_result is not None:
            return self._dnssec_result
        return None, None


def _token_record(
    sid: str,
    token: str,
    *,
    type: str = "token",
    **kwargs: Any,
) -> SecretRecord:
    """Brief: Build a SecretRecord for router tests.

    Inputs:
      - sid: Secret id.
      - token: Token value.
      - **kwargs: Extra SecretRecord fields.

    Outputs:
      - SecretRecord.
    """

    return SecretRecord(id=sid, type=type, token=token, **kwargs)


@pytest.fixture
def router() -> SecretsRouter:
    """Brief: Router with one backend holding token/tls/tsig/dnssec records.

    Inputs:
      - None.

    Outputs:
      - (SecretsRouter, FakeStore) pair.
    """

    store = FakeStore(
        records={
            "tok": _token_record("tok", "tok-value"),
            "tls1": SecretRecord(id="tls1", type="tls", cert_pem=b"CERT"),
        }
    )
    return SecretsRouter({"b1": store}), store


@pytest.fixture(autouse=True)
def _reset_active_router():
    """Brief: Ensure the process-wide router is cleared around each test.

    Inputs:
      - None.

    Outputs:
      - None.
    """

    set_active_secrets_router(None)
    yield
    set_active_secrets_router(None)


# ---------------------------------------------------------------------------
# Module-level active router accessors
# ---------------------------------------------------------------------------


def test_active_router_set_get_and_clear():
    """Brief: set_active_secrets_router installs and clears the global router.

    Inputs:
      - None.

    Outputs:
      - Asserts get_active_secrets_router round-trips and clearing yields None.
    """

    assert get_active_secrets_router() is None
    router = SecretsRouter()
    set_active_secrets_router(router)
    assert get_active_secrets_router() is router
    set_active_secrets_router(None)
    assert get_active_secrets_router() is None


# ---------------------------------------------------------------------------
# Backend registration
# ---------------------------------------------------------------------------


def test_add_backend_strips_id_and_sets_store_attr(router):
    """Brief: add_backend strips the id and assigns store.backend_id.

    Inputs:
      - router fixture.

    Outputs:
      - Asserts normalized registration.
    """

    rt, _store = router
    fresh = FakeStore()
    rt.add_backend("  spaced  ", fresh)
    assert fresh.backend_id == "spaced"
    assert rt.get_backend(" spaced ") is fresh


def test_add_backend_rejects_empty_and_duplicate_ids(router):
    """Brief: add_backend raises on empty and duplicate backend ids.

    Inputs:
      - router fixture.

    Outputs:
      - Asserts ValueError for both cases.
    """

    rt, _store = router
    with pytest.raises(ValueError, match="non-empty string"):
        rt.add_backend("   ", FakeStore())
    with pytest.raises(ValueError, match="duplicate secrets backend id"):
        rt.add_backend("b1", FakeStore())


def test_backend_ids_and_get_backend(router):
    """Brief: backend_ids preserves registration order; get_backend misses.

    Inputs:
      - router fixture.

    Outputs:
      - Asserts ordered ids and None for unknown backend.
    """

    rt, _store = router
    rt.add_backend("b2", FakeStore())
    assert rt.backend_ids == ["b1", "b2"]
    assert rt.get_backend("nope") is None


def test_router_constructor_accepts_none():
    """Brief: SecretsRouter(None) yields an empty router.

    Inputs:
      - None.

    Outputs:
      - Asserts empty backend list.
    """

    rt = SecretsRouter(None)
    assert rt.backend_ids == []


# ---------------------------------------------------------------------------
# resolve_ref
# ---------------------------------------------------------------------------


def test_resolve_ref_preferred_shape(router):
    """Brief: {id|backend, key} resolves with backend_id stamped on record.

    Inputs:
      - router fixture.

    Outputs:
      - Asserts record retrieval for id- and backend-named refs.
    """

    rt, _store = router
    rec = rt.resolve_ref({"id": "b1", "key": "tok"})
    assert rec is not None and rec.token == "tok-value"
    assert rec.backend_id == "b1"
    rec2 = rt.resolve_ref({"backend": "b1", "key": "tls1"})
    assert rec2 is not None and rec2.cert_pem == b"CERT"


def test_resolve_ref_store_alias_and_secret_key_field(router):
    """Brief: store= aliases backend and secret_key aliases key.

    Inputs:
      - router fixture.

    Outputs:
      - Asserts equivalent lookup shapes.
    """

    rt, _store = router
    rec = rt.resolve_ref({"store": " b1 ", "secret_key": " tok "})
    assert rec is not None and rec.token == "tok-value"


def test_resolve_ref_legacy_backend_and_id_as_key():
    """Brief: Legacy {backend, id} treats id as the secret key.

    Inputs:
      - None.

    Outputs:
      - Asserts legacy-shape resolution.
    """

    store = FakeStore(records={"legacy-key": _token_record("legacy-key", "v")})
    rt = SecretsRouter({"lg": store})
    rec = rt.resolve_ref({"backend": "lg", "id": "legacy-key"})
    assert rec is not None and rec.token == "v"


def test_resolve_ref_id_only_names_backend_without_key(router):
    """Brief: {id} without key names a backend but yields no key.

    Inputs:
      - router fixture.

    Outputs:
      - Asserts None for non-required and ValueError for required.
    """

    rt, _store = router
    assert rt.resolve_ref({"id": "b1"}) is None
    with pytest.raises(ValueError, match="missing key"):
        rt.resolve_ref({"id": "b1"}, require=True)


def test_resolve_ref_secret_and_secret_id_fields():
    """Brief: secret=/secret_id= supply the key when no key field is present.

    Inputs:
      - None.

    Outputs:
      - Asserts resolution via both alternate key fields.
    """

    store = FakeStore(records={"k": _token_record("k", "v")})
    rt = SecretsRouter({"b": store})
    assert rt.resolve_ref({"backend": "b", "secret": " k "}) is not None
    assert rt.resolve_ref({"backend": "b", "secret_id": "k"}) is not None


def test_resolve_ref_bare_string_rejected():
    """Brief: Bare string refs are rejected for consumers.

    Inputs:
      - None.

    Outputs:
      - Asserts None when optional and ValueError when required.
    """

    rt = SecretsRouter()
    assert rt.resolve_ref("some-string") is None
    with pytest.raises(ValueError, match="must be a mapping"):
        rt.resolve_ref("some-string", require=True)


def test_resolve_ref_invalid_type():
    """Brief: Non-mapping, non-string refs fail with TypeError when required.

    Inputs:
      - None.

    Outputs:
      - Asserts None for non-required and TypeError for required.
    """

    rt = SecretsRouter()
    assert rt.resolve_ref(42) is None
    with pytest.raises(TypeError, match="invalid secret ref type"):
        rt.resolve_ref(42, require=True)


def test_resolve_ref_unknown_backend_and_missing_key(router):
    """Brief: Unknown backend or missing secret key raise KeyError when required.

    Inputs:
      - router fixture.

    Outputs:
      - Asserts None fallbacks and KeyError messages.
    """

    rt, _store = router
    assert rt.resolve_ref({"backend": "nope", "key": "tok"}) is None
    with pytest.raises(KeyError, match="unknown secrets backend"):
        rt.resolve_ref({"backend": "nope", "key": "tok"}, require=True)
    assert rt.resolve_ref({"backend": "b1", "key": "absent"}) is None
    with pytest.raises(KeyError, match="not found in backend"):
        rt.resolve_ref({"backend": "b1", "key": "absent"}, require=True)


def test_resolve_ref_missing_backend_id_when_key_only(router):
    """Brief: A key without backend/id raises for required refs.

    Inputs:
      - router fixture.

    Outputs:
      - Asserts None fallback and ValueError for missing backend.
    """

    rt, _store = router
    assert rt.resolve_ref({"key": "tok"}) is None
    with pytest.raises(ValueError, match="missing backend/id"):
        rt.resolve_ref({"key": "tok"}, require=True)


# ---------------------------------------------------------------------------
# get()
# ---------------------------------------------------------------------------


def test_router_get_unique_key_across_backends():
    """Brief: get() without backend finds a unique key across backends.

    Inputs:
      - None.

    Outputs:
      - Asserts single-match resolution with backend_id stamped.
    """

    a = FakeStore(records={"shared": _token_record("shared", "from-a")})
    b = FakeStore(records={"only-b": _token_record("only-b", "from-b")})
    rt = SecretsRouter({"a": a, "b": b})
    rec = rt.get("only-b")
    assert rec is not None and rec.token == "from-b" and rec.backend_id == "b"
    assert rt.get("missing-key") is None


def test_router_get_ambiguous_key_raises():
    """Brief: get() raises ValueError when a key exists in multiple backends.

    Inputs:
      - None.

    Outputs:
      - Asserts ambiguity error names both owners.
    """

    a = FakeStore(records={"shared": _token_record("shared", "from-a")})
    b = FakeStore(records={"shared": _token_record("shared", "from-b")})
    rt = SecretsRouter({"a": a, "b": b})
    with pytest.raises(ValueError, match="ambiguous"):
        rt.get("shared")


def test_router_get_require_missing_raises():
    """Brief: get(require=True) raises KeyError when no backend has the key.

    Inputs:
      - None.

    Outputs:
      - Asserts KeyError message.
    """

    rt = SecretsRouter({"a": FakeStore()})
    with pytest.raises(KeyError, match="not found in any backend"):
        rt.get("nope", require=True)


def test_router_get_with_backend_delegates_to_resolve_ref(router):
    """Brief: get(backend=...) resolves through resolve_ref.

    Inputs:
      - router fixture.

    Outputs:
      - Asserts record retrieval and miss behavior.
    """

    rt, _store = router
    rec = rt.get("tok", backend="b1")
    assert rec is not None and rec.token == "tok-value"
    assert rt.get("absent", backend="b1") is None
    with pytest.raises(KeyError, match="not found in backend"):
        rt.get("absent", backend="b1", require=True)


# ---------------------------------------------------------------------------
# list()
# ---------------------------------------------------------------------------


def test_list_single_backend_stamps_backend_id(router):
    """Brief: list(backend=...) filters one backend and stamps backend_id.

    Inputs:
      - router fixture.

    Outputs:
      - Asserts records and unknown-backend empty result.
    """

    rt, _store = router
    recs = rt.list(backend=" b1 ")
    assert [r.id for r in recs] == ["tok", "tls1"]
    assert all(r.backend_id == "b1" for r in recs)
    assert rt.list(backend="nope") == []


def test_list_all_backends_with_type_filter():
    """Brief: list() spans backends and forwards type filters.

    Inputs:
      - None.

    Outputs:
      - Asserts combined listing and type filtering.
    """

    a = FakeStore(records={"t1": _token_record("t1", "x", type="token")})
    b = FakeStore(
        records={
            "s1": _token_record("s1", "y", type="tsig"),
            "t2": _token_record("t2", "z", type="token"),
        }
    )
    rt = SecretsRouter({"a": a, "b": b})
    assert len(rt.list()) == 3
    tokens = rt.list(type="token")
    assert sorted(r.id for r in tokens) == ["t1", "t2"]
    assert all(r.backend_id in {"a", "b"} for r in tokens)


# ---------------------------------------------------------------------------
# get_tsig_keys_from_source
# ---------------------------------------------------------------------------


def test_tsig_source_non_mapping_returns_empty():
    """Brief: Non-mapping TSIG sources yield no keys.

    Inputs:
      - None.

    Outputs:
      - Asserts empty list.
    """

    rt = SecretsRouter()
    assert rt.get_tsig_keys_from_source("nope") == []
    assert rt.get_tsig_keys_from_source(None) == []


def test_tsig_source_backend_and_keys(router):
    """Brief: backend + keys list forwards ids to the store.

    Inputs:
      - router fixture.

    Outputs:
      - Asserts store receives secret_ids and canned key dicts return.
    """

    rt, store = router
    store._tsig_keys = [{"name": "k.", "secret": "s", "algorithm": "hmac-sha256"}]
    out = rt.get_tsig_keys_from_source({"backend": "b1", "keys": ["k1", "", " k2 "]})
    assert out == store._tsig_keys
    assert store.last_tsig_kwargs == {"secret_ids": ["k1", "k2"]}


def test_tsig_source_id_names_backend_when_key_present(router):
    """Brief: With key= present, id names the backend.

    Inputs:
      - router fixture.

    Outputs:
      - Asserts backend taken from id.
    """

    rt, store = router
    rt.get_tsig_keys_from_source({"id": "b1", "key": "dyn"})
    assert store.last_tsig_kwargs["secret_ids"] == ["dyn"]


def test_tsig_source_legacy_ids_without_key():
    """Brief: Legacy mode treats id/ids as secret keys and requires backend.

    Inputs:
      - None.

    Outputs:
      - Asserts secret_ids come from id/ids when no key is set.
    """

    store = FakeStore(tsig_keys=[{"name": "n.", "secret": "s"}])
    rt = SecretsRouter({"lg": store})
    out = rt.get_tsig_keys_from_source({"backend": "lg", "id": "a", "ids": ["b", " "]})
    assert out == store._tsig_keys
    assert store.last_tsig_kwargs["secret_ids"] == ["a", "b"]


def test_tsig_source_missing_backend_warns(router, caplog):
    """Brief: Sources without backend/id log a warning and return no keys.

    Inputs:
      - router fixture; caplog captures warnings.

    Outputs:
      - Asserts empty result and warning text.
    """

    rt, _store = router
    with caplog.at_level(logging.WARNING, logger=router_mod.logger.name):
        assert rt.get_tsig_keys_from_source({"key": "dyn"}) == []
    assert "requires backend or id" in caplog.text


def test_tsig_source_unknown_backend_warns(router, caplog):
    """Brief: Unknown backend logs a warning and returns no keys.

    Inputs:
      - router fixture; caplog captures warnings.

    Outputs:
      - Asserts empty result and warning text.
    """

    rt, _store = router
    with caplog.at_level(logging.WARNING, logger=router_mod.logger.name):
        assert rt.get_tsig_keys_from_source({"backend": "ghost", "key": "k"}) == []
    assert "not found" in caplog.text


def test_tsig_source_backend_only_lists_all_keys():
    """Brief: backend without key/keys lists all TSIG secrets from the store.

    Inputs:
      - None.

    Outputs:
      - Asserts get_tsig_keys receives secret_ids=None (list-all).
    """

    store = FakeStore(tsig_keys=[{"name": "n.", "secret": "s"}])
    rt = SecretsRouter({"b": store})
    out = rt.get_tsig_keys_from_source({"backend": "b"})
    assert out == store._tsig_keys
    assert store.last_tsig_kwargs == {"secret_ids": None}
    # Unknown source fields must not change list-all behavior.
    rt.get_tsig_keys_from_source({"backend": "b", "comment": "ignored"})
    assert store.last_tsig_kwargs == {"secret_ids": None}


# ---------------------------------------------------------------------------
# get_dnssec_keys
# ---------------------------------------------------------------------------


def test_dnssec_keys_explicit_backend(router):
    """Brief: backend= routes to that store and forwards ids.

    Inputs:
      - router fixture.

    Outputs:
      - Asserts store invocation and unknown-backend empty result.
    """

    rt, store = router
    ksk = SecretRecord(id="ksk", type="dnssec", key_type="ksk", private_key_pem=b"K")
    zsk = SecretRecord(id="zsk", type="dnssec", key_type="zsk", private_key_pem=b"Z")
    store._dnssec_result = (ksk, zsk)
    got_k, got_z = rt.get_dnssec_keys("example.com.", backend="b1", ksk_id="k1")
    assert got_k is ksk and got_z is zsk
    assert store.last_dnssec_kwargs == {
        "zone": "example.com.",
        "ksk_id": "k1",
        "zsk_id": None,
    }
    assert rt.get_dnssec_keys("example.com.", backend="ghost") == (None, None)


def test_dnssec_keys_explicit_ids_via_global_get():
    """Brief: ksk_id/zsk_id without backend resolve through unique get().

    Inputs:
      - None.

    Outputs:
      - Asserts early return when both ids resolve globally.
    """

    ksk = SecretRecord(id="ksk", type="dnssec", key_type="ksk")
    zsk = SecretRecord(id="zsk", type="dnssec", key_type="zsk")
    store = FakeStore(records={"ksk": ksk, "zsk": zsk})
    rt = SecretsRouter({"b": store})
    got_k, got_z = rt.get_dnssec_keys("example.com.", ksk_id="ksk", zsk_id="zsk")
    assert got_k is ksk and got_z is zsk


def test_dnssec_keys_ambiguous_global_lookup_falls_through():
    """Brief: Ambiguous id lookups are swallowed and per-store scan proceeds.

    Inputs:
      - None.

    Outputs:
      - Asserts fallthrough to store scan when global get raises.
    """

    dup = SecretRecord(id="dup", type="dnssec", key_type="ksk")
    ksk = SecretRecord(id="ksk", type="dnssec", key_type="ksk")
    zsk = SecretRecord(id="zsk", type="dnssec", key_type="zsk")
    a = FakeStore(records={"dup": dup, "ksk": ksk})
    b = FakeStore(records={"dup": dup, "zsk": zsk})
    rt = SecretsRouter({"a": a, "b": b})
    got_k, got_z = rt.get_dnssec_keys("example.com.", ksk_id="dup", zsk_id="dup")
    # Ambiguity swallowed; store scan still finds per-zone records (canned None
    # results here), so nothing is returned.
    assert got_k is None and got_z is None


def test_dnssec_keys_scan_backends_until_pair_found():
    """Brief: Store scan stops once both KSK and ZSK are found.

    Inputs:
      - None.

    Outputs:
      - Asserts merged pair and early break across backends.
    """

    ksk = SecretRecord(id="ksk", type="dnssec", key_type="ksk")
    zsk = SecretRecord(id="zsk", type="dnssec", key_type="zsk")
    a = FakeStore(dnssec_result=(ksk, None))
    b = FakeStore(dnssec_result=(None, zsk))
    c = FakeStore(dnssec_result=(ksk, zsk))
    rt = SecretsRouter({"a": a, "b": b, "c": c})
    got_k, got_z = rt.get_dnssec_keys("example.com.")
    assert got_k is ksk and got_z is zsk
    # Backend c was never consulted after the pair completed at b.
    assert not hasattr(c, "last_dnssec_kwargs")


# ---------------------------------------------------------------------------
# put / validate_all / reload_all / close_all
# ---------------------------------------------------------------------------


def test_put_single_backend_uses_only_backend():
    """Brief: put() with one backend needs no explicit backend id.

    Inputs:
      - None.

    Outputs:
      - Asserts record lands in the sole backend.
    """

    store = FakeStore()
    rt = SecretsRouter({"only": store})
    rec = _token_record("t", "v")
    rt.put(rec)
    assert store.put_calls == [rec]


def test_put_requires_backend_when_multiple():
    """Brief: put() raises without backend when several backends exist.

    Inputs:
      - None.

    Outputs:
      - Asserts ValueError.
    """

    rt = SecretsRouter({"a": FakeStore(), "b": FakeStore()})
    with pytest.raises(ValueError, match="requires backend"):
        rt.put(_token_record("t", "v"))


def test_put_unknown_backend_raises():
    """Brief: put(backend=...) raises KeyError for unknown backends.

    Inputs:
      - None.

    Outputs:
      - Asserts KeyError.
    """

    rt = SecretsRouter({"a": FakeStore()})
    with pytest.raises(KeyError, match="unknown secrets backend"):
        rt.put(_token_record("t", "v"), backend="ghost")


def test_put_uses_record_backend_id():
    """Brief: put() falls back to record.backend_id when no explicit backend.

    Inputs:
      - None.

    Outputs:
      - Asserts routing by record.backend_id.
    """

    store = FakeStore()
    rt = SecretsRouter({"a": FakeStore(), "b": store})
    rec = _token_record("t", "v")
    rec.backend_id = "b"
    rt.put(rec)
    assert store.put_calls == [rec]


def test_validate_all_mixed_results(caplog):
    """Brief: validate_all maps ok/False/raise per backend.

    Inputs:
      - caplog captures warnings from raising backends.

    Outputs:
      - Asserts result mapping and warning text.
    """

    good = FakeStore(probe_ok=True)
    bad = FakeStore(probe_ok=False)
    boom = FakeStore(probe_raises=RuntimeError("down"))
    rt = SecretsRouter({"good": good, "bad": bad, "boom": boom})
    with caplog.at_level(logging.WARNING, logger=router_mod.logger.name):
        results = rt.validate_all()
    assert results == {"good": True, "bad": False, "boom": False}
    assert "validate_connection raised" in caplog.text


def test_reload_all_continues_on_failure(caplog):
    """Brief: reload_all reloads every backend and logs reload failures.

    Inputs:
      - caplog captures warnings.

    Outputs:
      - Asserts all backends attempted despite one raising.
    """

    ok_store = FakeStore()
    boom_store = FakeStore(reload_raises=RuntimeError("nope"))
    rt = SecretsRouter({"ok": ok_store, "boom": boom_store})
    with caplog.at_level(logging.WARNING, logger=router_mod.logger.name):
        rt.reload_all()
    assert ok_store.reload_calls == 1
    assert boom_store.reload_calls == 1
    assert "reload failed" in caplog.text


def test_close_all_continues_on_failure(caplog):
    """Brief: close_all closes every backend and logs close failures.

    Inputs:
      - caplog captures warnings.

    Outputs:
      - Asserts all backends attempted despite one raising.
    """

    ok_store = FakeStore()
    boom_store = FakeStore(close_raises=RuntimeError("nope"))
    rt = SecretsRouter({"ok": ok_store, "boom": boom_store})
    with caplog.at_level(logging.WARNING, logger=router_mod.logger.name):
        rt.close_all()
    assert ok_store.close_calls == 1
    assert boom_store.close_calls == 1
    assert "close failed" in caplog.text


# ---------------------------------------------------------------------------
# _normalize_backend_id
# ---------------------------------------------------------------------------


def test_normalize_backend_id_variants():
    """Brief: _normalize_backend_id prefers explicit ids, else module+index.

    Inputs:
      - None.

    Outputs:
      - Asserts each derivation branch.
    """

    assert _normalize_backend_id("  my-id  ", module="file", index=0) == "my-id"
    assert _normalize_backend_id(None, module="file", index=0) == "file"
    assert _normalize_backend_id("", module="file", index=1) == "file2"
    assert _normalize_backend_id(None, module="", index=0) == "secrets"
    assert _normalize_backend_id(None, module=None, index=2) == "secrets3"


# ---------------------------------------------------------------------------
# load_secrets_router
# ---------------------------------------------------------------------------


@pytest.fixture
def fake_backend_class(monkeypatch):
    """Brief: Patch registry lookup to hand out a controllable fake class.

    Inputs:
      - monkeypatch fixture.

    Outputs:
      - Tuple of (installer, created-stores list) where installer accepts a
        factory function producing FakeStore instances.
    """

    created: list[FakeStore] = []

    def install(factory):
        class _FakeBackend(FakeStore):
            @classmethod
            def connection_security(cls, config: dict[str, Any]) -> str:
                """Brief: Mechanics fixtures declare a local transport.

                Inputs:
                  - config: Backend config (unused).

                Outputs:
                  - "local" so the transport policy check does not interfere
                    with router mechanics under test.
                """

                return "local"

            def __init__(self, **config: Any) -> None:
                super().__init__()
                store = factory(config)
                created.append(store)
                self._delegate = store

            def validate_connection(self) -> bool:
                """Brief: Forward the probe to the delegated store.

                Inputs:
                  - None.

                Outputs:
                  - The delegate's probe result (may raise).
                """

                return self._delegate.validate_connection()

        def _get_class(identifier: str) -> Any:
            return _FakeBackend

        monkeypatch.setattr(router_mod, "get_secrets_backend_class", _get_class)
        return created

    return install


def test_load_router_non_mapping_returns_none():
    """Brief: Non-mapping secrets config yields no router.

    Inputs:
      - None.

    Outputs:
      - Asserts None for None/str/list configs.
    """

    assert load_secrets_router(None) is None
    assert load_secrets_router("secrets") is None
    assert load_secrets_router([]) is None


def test_load_router_no_backends_and_no_module_returns_none():
    """Brief: Empty backends without shorthand module yield None.

    Inputs:
      - None.

    Outputs:
      - Asserts None for empty list and missing module.
    """

    assert load_secrets_router({"backends": []}) is None
    assert load_secrets_router({"backends": []}) is None
    assert load_secrets_router({"config": {}}) is None


def test_load_router_single_backend_shorthand(fake_backend_class):
    """Brief: module+config shorthand builds one backend with derived id.

    Inputs:
      - fake_backend_class fixture; factory records constructor config.

    Outputs:
      - Asserts derived id, dict config, and passthrough of abort_on_failure.
    """

    configs: list[dict[str, Any]] = []

    def factory(config: dict[str, Any]) -> FakeStore:
        configs.append(config)
        return FakeStore(probe_ok=True)

    install = fake_backend_class
    install(factory)
    rt = load_secrets_router(
        {"module": "inline", "id": "solo", "config": {"entries": []}}
    )
    assert rt is not None and rt.backend_ids == ["solo"]
    assert configs[0] == {"entries": []}


def test_load_router_shorthand_id_falls_back_to_name_and_module(
    fake_backend_class,
):
    """Brief: Shorthand id derives from name, then from the module alias.

    Inputs:
      - fake_backend_class fixture.

    Outputs:
      - Asserts id derivation fallbacks.
    """

    fake_backend_class(lambda config: FakeStore(probe_ok=True))
    rt = load_secrets_router({"module": "inline", "name": "named"})
    assert rt is not None and rt.backend_ids == ["named"]
    rt2 = load_secrets_router({"module": "inline"})
    assert rt2 is not None and rt2.backend_ids == ["inline"]


def test_load_router_shorthand_non_dict_config_becomes_empty(fake_backend_class):
    """Brief: Shorthand config that is not a dict falls back to {}.

    Inputs:
      - fake_backend_class fixture.

    Outputs:
      - Asserts constructor receives an empty config dict.
    """

    configs: list[dict[str, Any]] = []

    def factory(config: dict[str, Any]) -> FakeStore:
        configs.append(config)
        return FakeStore(probe_ok=True)

    fake_backend_class(factory)
    load_secrets_router({"module": "inline", "config": "not-a-dict"})
    assert configs[0] == {}


def test_load_router_backends_list_skips_non_dicts_and_moduleless(
    fake_backend_class, caplog
):
    """Brief: Malformed entries are skipped; missing module logs a warning.

    Inputs:
      - fake_backend_class fixture; caplog captures warnings.

    Outputs:
      - Asserts only well-formed entries produce backends.
    """

    fake_backend_class(lambda config: FakeStore(probe_ok=True))
    with caplog.at_level(logging.WARNING, logger=router_mod.logger.name):
        rt = load_secrets_router(
            {
                "backends": [
                    "not-a-dict",
                    {"id": "no-module"},
                    {"id": "good", "module": "inline", "config": {}},
                ]
            }
        )
    assert rt is not None and rt.backend_ids == ["good"]
    assert "missing module" in caplog.text


def test_load_router_backend_module_aliases_and_flat_config(
    fake_backend_class,
):
    """Brief: backend/type alias the module; non-dict config collects extras.

    Inputs:
      - fake_backend_class fixture; factory records constructor config.

    Outputs:
      - Asserts alias handling and reserved-key stripping.
    """

    configs: list[dict[str, Any]] = []

    def factory(config: dict[str, Any]) -> FakeStore:
        configs.append(config)
        return FakeStore(probe_ok=True)

    fake_backend_class(factory)
    rt = load_secrets_router(
        {
            "backends": [
                {
                    "name": "flat",
                    "backend": "inline",
                    "entries": [{"id": "e"}],
                    "comment": "ignored",
                    "enabled": True,
                }
            ]
        }
    )
    assert rt is not None and rt.backend_ids == ["flat"]
    # config absent -> extras collected minus reserved keys.
    assert configs[0] == {"entries": [{"id": "e"}]}


def test_load_router_derives_ids_for_unnamed_backends(fake_backend_class):
    """Brief: Unnamed backends derive ids from module alias plus index.

    Inputs:
      - fake_backend_class fixture.

    Outputs:
      - Asserts module/index-derived backend ids.
    """

    fake_backend_class(lambda config: FakeStore(probe_ok=True))
    rt = load_secrets_router(
        {
            "backends": [
                {"module": "inline", "config": {}},
                {"module": "inline", "config": {}},
            ]
        }
    )
    assert rt is not None and rt.backend_ids == ["inline", "inline2"]


def test_load_router_init_failure_aborts_by_default(fake_backend_class):
    """Brief: Constructor failure raises RuntimeError when abort is on.

    Inputs:
      - fake_backend_class fixture whose factory raises.

    Outputs:
      - Asserts RuntimeError mentioning backend and module.
    """

    def factory(config: dict[str, Any]) -> FakeStore:
        raise ValueError("bad config")

    fake_backend_class(factory)
    with pytest.raises(RuntimeError, match="failed to initialize"):
        load_secrets_router({"backends": [{"id": "b", "module": "inline"}]})


def test_load_router_init_failure_continues_when_abort_false(
    fake_backend_class, caplog
):
    """Brief: abort_on_failure=false skips a failing backend with a warning.

    Inputs:
      - fake_backend_class fixture; caplog captures warnings.

    Outputs:
      - Asserts failing backend skipped, healthy one retained.
    """

    def factory(config: dict[str, Any]) -> FakeStore:
        if config.get("explode"):
            raise ValueError("bad config")
        return FakeStore(probe_ok=True)

    fake_backend_class(factory)
    with caplog.at_level(logging.WARNING, logger=router_mod.logger.name):
        rt = load_secrets_router(
            {
                "backends": [
                    {
                        "id": "bad",
                        "module": "inline",
                        "explode": True,
                        "abort_on_failure": False,
                    },
                    {"id": "good", "module": "inline"},
                ]
            }
        )
    assert rt is not None and rt.backend_ids == ["good"]
    assert "failed to initialize; continuing" in caplog.text


def test_load_router_validate_failure_aborts(fake_backend_class):
    """Brief: False probe with abort raises RuntimeError.

    Inputs:
      - fake_backend_class fixture whose store probes False.

    Outputs:
      - Asserts RuntimeError naming validate_connection probe.
    """

    fake_backend_class(lambda config: FakeStore(probe_ok=False))
    with pytest.raises(RuntimeError, match="validate_connection probe"):
        load_secrets_router({"backends": [{"id": "b", "module": "inline"}]})


def test_load_router_validate_raise_aborts(fake_backend_class):
    """Brief: Probe exception with abort raises RuntimeError.

    Inputs:
      - fake_backend_class fixture whose store probe raises.

    Outputs:
      - Asserts RuntimeError chained from the probe failure.
    """

    fake_backend_class(
        lambda config: FakeStore(probe_raises=RuntimeError("unreachable"))
    )
    with pytest.raises(RuntimeError, match="validate_connection failed"):
        load_secrets_router({"backends": [{"id": "b", "module": "inline"}]})


def test_load_router_validate_raise_continues_when_abort_false(
    fake_backend_class, caplog
):
    """Brief: Probe exception with abort off keeps the backend and warns.

    Inputs:
      - fake_backend_class fixture whose store probe raises.

    Outputs:
      - Asserts backend retained and a continuing warning was logged.
    """

    fake_backend_class(
        lambda config: FakeStore(probe_raises=RuntimeError("unreachable"))
    )
    with caplog.at_level(logging.WARNING, logger=router_mod.logger.name):
        rt = load_secrets_router(
            {"backends": [{"id": "b", "module": "inline", "abort_on_failure": False}]}
        )
    assert rt is not None and rt.backend_ids == ["b"]
    assert "validate_connection failed; continuing" in caplog.text


def test_load_router_validate_failure_continues_when_abort_false(
    fake_backend_class, caplog
):
    """Brief: Failed probe with abort off keeps the backend and warns.

    Inputs:
      - fake_backend_class fixture; caplog captures warnings.

    Outputs:
      - Asserts backend retained despite failed probe.
    """

    fake_backend_class(lambda config: FakeStore(probe_ok=False))
    with caplog.at_level(logging.WARNING, logger=router_mod.logger.name):
        rt = load_secrets_router(
            {"backends": [{"id": "b", "module": "inline", "abort_on_fail": False}]}
        )
    assert rt is not None and rt.backend_ids == ["b"]
    assert "continuing" in caplog.text


def test_load_router_returns_none_when_all_backends_skipped(fake_backend_class):
    """Brief: All entries malformed yields None rather than an empty router.

    Inputs:
      - fake_backend_class fixture.

    Outputs:
      - Asserts None.
    """

    fake_backend_class(lambda config: FakeStore(probe_ok=True))
    assert load_secrets_router({"backends": ["junk"]}) is None


# ---------------------------------------------------------------------------
# load_secrets_router: transport security policy
# ---------------------------------------------------------------------------


def _install_security_backend(monkeypatch, security):
    """Brief: Install a fake backend class with a fixed security classification.

    Inputs:
      - monkeypatch: pytest fixture used to patch registry lookup.
      - security: Value returned by connection_security ("local"/"encrypted"/
        "plaintext").

    Outputs:
      - The fake class installed as get_secrets_backend_class.
    """

    class _SecurityBackend(SecretsStore):
        @classmethod
        def connection_security(cls, config: dict[str, Any]) -> str:
            """Brief: Return the fixed security classification.

            Inputs:
              - config: Backend config (unused).

            Outputs:
              - security.
            """

            return security

        def __init__(self, **config: Any) -> None:
            """Brief: Accept any config.

            Inputs:
              - **config: Backend config.

            Outputs:
              - None.
            """

            super().__init__(**config)

        def validate_connection(self) -> bool:
            """Brief: Probe always succeeds.

            Inputs:
              - None.

            Outputs:
              - True.
            """

            return True

    monkeypatch.setattr(
        router_mod, "get_secrets_backend_class", lambda _ident: _SecurityBackend
    )
    return _SecurityBackend


def test_load_router_plaintext_backend_raises(monkeypatch):
    """Brief: A plaintext backend aborts startup unless allow_insecure is set.

    Inputs:
      - A backend classified "plaintext"; no allow_insecure.

    Outputs:
      - Asserts ValueError naming the backend, module and allow_insecure.
    """

    _install_security_backend(monkeypatch, "plaintext")
    with pytest.raises(ValueError, match="allow_insecure"):
        load_secrets_router(
            {"backends": [{"id": "db", "module": "mysql", "config": {}}]}
        )


def test_load_router_plaintext_backend_allowed_with_allow_insecure(
    monkeypatch, caplog
):
    """Brief: allow_insecure downgrades the plaintext rejection to a warning.

    Inputs:
      - A backend classified "plaintext"; secrets.allow_insecure: true.

    Outputs:
      - Asserts the backend loads and a warning mentioning allow_insecure logs.
    """

    _install_security_backend(monkeypatch, "plaintext")
    with caplog.at_level(logging.WARNING, logger=router_mod.logger.name):
        rt = load_secrets_router(
            {
                "allow_insecure": True,
                "backends": [{"id": "db", "module": "mysql", "config": {}}],
            }
        )
    assert rt is not None and rt.backend_ids == ["db"]
    assert any(
        r.levelno == logging.WARNING and "allow_insecure" in r.getMessage()
        for r in caplog.records
    )


def test_load_router_policy_error_ignores_abort_on_failure(monkeypatch):
    """Brief: The plaintext policy check ignores abort_on_failure=false.

    Inputs:
      - A plaintext backend with abort_on_failure: false.

    Outputs:
      - Asserts ValueError still raises (policy is absolute).
    """

    _install_security_backend(monkeypatch, "plaintext")
    with pytest.raises(ValueError, match="allow_insecure"):
        load_secrets_router(
            {
                "backends": [
                    {
                        "id": "db",
                        "module": "mysql",
                        "config": {},
                        "abort_on_failure": False,
                    }
                ]
            }
        )


def test_load_router_encrypted_backend_loads_silently(monkeypatch, caplog):
    """Brief: An encrypted backend loads without a plaintext warning.

    Inputs:
      - A backend classified "encrypted".

    Outputs:
      - Asserts the backend loads and no 'without encryption' warning logs.
    """

    _install_security_backend(monkeypatch, "encrypted")
    with caplog.at_level(logging.WARNING, logger=router_mod.logger.name):
        rt = load_secrets_router(
            {
                "backends": [
                    {
                        "id": "kc",
                        "module": "keycloak",
                        "config": {"url": "https://kc.example.org"},
                    }
                ]
            }
        )
    assert rt is not None and rt.backend_ids == ["kc"]
    assert not any(
        "without encryption" in r.getMessage() for r in caplog.records
    )


def test_load_router_shorthand_plaintext_raises(monkeypatch):
    """Brief: The single-backend shorthand honors the policy too.

    Inputs:
      - module+config shorthand with a plaintext backend.

    Outputs:
      - Asserts ValueError naming allow_insecure.
    """

    _install_security_backend(monkeypatch, "plaintext")
    with pytest.raises(ValueError, match="allow_insecure"):
        load_secrets_router({"module": "mysql", "config": {}})


def test_load_router_classification_failure_fails_closed(monkeypatch):
    """Brief: A raising connection_security is treated as plaintext.

    Inputs:
      - A backend whose connection_security raises.

    Outputs:
      - Asserts ValueError (fail closed) unless allow_insecure is set.
    """

    class _BrokenClassifier(SecretsStore):
        @classmethod
        def connection_security(cls, config: dict[str, Any]) -> str:
            """Brief: Raise to simulate a broken custom classifier.

            Inputs:
              - config: Backend config (unused).

            Outputs:
              - Never returns; raises RuntimeError.
            """

            raise RuntimeError("boom")

        def __init__(self, **config: Any) -> None:
            """Brief: Accept any config.

            Inputs:
              - **config: Backend config.

            Outputs:
              - None.
            """

            super().__init__(**config)

        def validate_connection(self) -> bool:
            """Brief: Probe always succeeds.

            Inputs:
              - None.

            Outputs:
              - True.
            """

            return True

    monkeypatch.setattr(
        router_mod, "get_secrets_backend_class", lambda _ident: _BrokenClassifier
    )
    with pytest.raises(ValueError, match="allow_insecure"):
        load_secrets_router(
            {"backends": [{"id": "x", "module": "custom.x", "config": {}}]}
        )
