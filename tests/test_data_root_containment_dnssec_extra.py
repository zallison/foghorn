"""Brief: data_root containment tests for dnssec_signing keys_dir auto-signing.

Inputs:
  - tmp_path-based server.data_root overrides via foghorn.utils.safe_paths.

Outputs:
  - None (pytest assertions).
"""

from __future__ import annotations

import logging
import os

import pytest

from foghorn.utils import safe_paths


@pytest.fixture
def data_root(tmp_path):
    """Brief: Set server.data_root to a temp dir and restore it afterwards.

    Inputs:
      - tmp_path: pytest temp directory fixture.

    Outputs:
      - str: The data_root directory path; prior value restored after the test.
    """
    previous = safe_paths.get_data_root()
    root = str(tmp_path / "var")
    os.makedirs(root, exist_ok=True)
    safe_paths.set_data_root(root)
    yield root
    safe_paths.set_data_root(previous)


@pytest.fixture
def no_data_root():
    """Brief: Ensure server.data_root is unset and restore it afterwards.

    Inputs:
      - None.

    Outputs:
      - None; legacy unconstrained behavior during the test.
    """
    previous = safe_paths.get_data_root()
    safe_paths.set_data_root(None)
    yield
    safe_paths.set_data_root(previous)


def _run_autosign(keys_dir: str):
    """Brief: Run auto_sign_zones for one minimal local zone.

    Inputs:
      - keys_dir: keys_dir value for the dnssec_signing config.

    Outputs:
      - tuple: (mapping, name_index) after the auto-sign pass.
    """
    from foghorn.dnssec import zone_helpers

    mapping: dict = {}
    name_index: dict = {}
    zone_soa = {"example.com.": (300, [], set())}
    cfg = {
        "keys_dir": keys_dir,
        "generate": "maybe",
        "algorithm": "ECDSAP256SHA256",
        "validity_days": 30,
    }
    zone_helpers.auto_sign_zones(mapping, name_index, zone_soa, cfg)
    return mapping, name_index


def test_autosign_keys_dir_escape_skips_all_zones(data_root, tmp_path, caplog) -> None:
    """Brief: Escaping keys_dir skips auto-signing and logs the containment cause.

    Inputs:
      - data_root fixture; keys_dir outside the root.

    Outputs:
      - None: asserts no DNSKEY material is added, the escaping directory is
        never created, and a warning names the keys_dir field.
    """
    escape = str(tmp_path / "outside_keys")
    with caplog.at_level(logging.WARNING, logger="foghorn.dnssec.zone_helpers"):
        mapping, _name_index = _run_autosign(escape)
    assert mapping == {}
    assert not os.path.exists(escape)
    messages = [record.getMessage() for record in caplog.records]
    assert any("auto-sign skipped" in msg and "keys_dir" in msg for msg in messages)


def test_autosign_keys_dir_unset_root_signs(no_data_root, tmp_path) -> None:
    """Brief: Auto-signing keeps legacy behavior when data_root is unset.

    Inputs:
      - no_data_root fixture; keys_dir anywhere on disk.

    Outputs:
      - None: asserts DNSKEY/RRSIG material is generated and the zone signs.
    """
    keys_dir = tmp_path / "keys"
    mapping, _name_index = _run_autosign(str(keys_dir))
    assert any(qtype == 48 for (_owner, qtype) in mapping)
    assert keys_dir.exists()


def test_autosign_keys_dir_inside_root_signs(data_root, tmp_path) -> None:
    """Brief: Auto-signing works for a keys_dir under data_root.

    Inputs:
      - data_root fixture; keys_dir inside the root.

    Outputs:
      - None: asserts containment does not break the legitimate signing path.
    """
    keys_dir = os.path.join(data_root, "keys")
    mapping, _name_index = _run_autosign(keys_dir)
    assert any(qtype == 48 for (_owner, qtype) in mapping)
    assert os.path.isdir(keys_dir)
