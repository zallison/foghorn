"""Brief: data_root containment tests for ZoneRecords DNS UPDATE scope files
and the journal state_dir.

Inputs:
  - tmp_path-based server.data_root overrides via foghorn.utils.safe_paths.

Outputs:
  - None (pytest assertions).
"""

from __future__ import annotations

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


def _make_plugin():
    """Brief: Build a ZoneRecords plugin with one inline record, no setup().

    Inputs:
      - None.

    Outputs:
      - ZoneRecords: Plugin instance usable for direct method calls.
    """
    from foghorn.plugins.resolve import zone_records as zone_records_mod

    return zone_records_mod.ZoneRecords(
        records=["inline.example|A|300|203.0.113.10"]
    )


def test_update_names_file_escape_raises(data_root, tmp_path) -> None:
    """Brief: Names-list loader rejects a path escaping data_root.

    Inputs:
      - data_root fixture; escape path outside the root.

    Outputs:
      - None: asserts ValueError naming the DNS UPDATE names file field.
    """
    from foghorn.plugins.resolve.zone_records import update_helpers as uh

    escape = str(tmp_path / "outside_names.txt")
    with pytest.raises(ValueError, match="names file"):
        uh.load_names_list_from_file(escape)


def test_update_cidr_file_escape_raises(data_root, tmp_path) -> None:
    """Brief: CIDR-list loader rejects a path escaping data_root.

    Inputs:
      - data_root fixture; escape path outside the root.

    Outputs:
      - None: asserts ValueError naming the DNS UPDATE CIDR file field.
    """
    from foghorn.plugins.resolve.zone_records import update_helpers as uh

    escape = str(tmp_path / "outside_cidrs.txt")
    with pytest.raises(ValueError, match="CIDR file"):
        uh.load_cidr_list_from_file(escape)


def test_update_names_file_inside_root_loads(data_root) -> None:
    """Brief: Names-list loader accepts and parses a file under data_root.

    Inputs:
      - data_root fixture; names file created under the root.

    Outputs:
      - None: asserts normalized names are loaded.
    """
    from foghorn.plugins.resolve.zone_records import update_helpers as uh

    names_file = os.path.join(data_root, "names.txt")
    with open(names_file, "w", encoding="utf-8") as fh:
        fh.write("Example.COM.\n# comment line\nBad.example.\n\n")
    loaded = uh.load_names_list_from_file(names_file)
    assert loaded == ["example.com", "bad.example"]


def test_update_names_file_relative_resolves_under_root(data_root) -> None:
    """Brief: Relative scope-file paths resolve against data_root.

    Inputs:
      - data_root fixture; relative path 'lists/names.txt'.

    Outputs:
      - None: asserts the file under the root is loaded via the relative path.
    """
    from foghorn.plugins.resolve.zone_records import update_helpers as uh

    lists_dir = os.path.join(data_root, "lists")
    os.makedirs(lists_dir, exist_ok=True)
    with open(os.path.join(lists_dir, "names.txt"), "w", encoding="utf-8") as fh:
        fh.write("rel.example.\n")
    loaded = uh.load_names_list_from_file("lists/names.txt")
    assert loaded == ["rel.example"]


def test_update_cidr_file_unset_root_legacy(no_data_root, tmp_path) -> None:
    """Brief: CIDR loader keeps legacy behavior when data_root is unset.

    Inputs:
      - no_data_root fixture; file anywhere on disk.

    Outputs:
      - None: asserts entries load from a path outside any data_root.
    """
    from foghorn.plugins.resolve.zone_records import update_helpers as uh

    cidr_file = tmp_path / "cidrs.txt"
    cidr_file.write_text("192.0.2.0/24\n# comment\n198.51.100.5/32\n", encoding="utf-8")
    loaded = uh.load_cidr_list_from_file(str(cidr_file))
    assert loaded == ["192.0.2.0/24", "198.51.100.5/32"]


def test_verify_authorization_escape_block_file_raises(data_root, tmp_path) -> None:
    """Brief: UPDATE name authorization fails closed on an escaping block file.

    Inputs:
      - data_root fixture; zone config with an escaping block_names_files entry.

    Outputs:
      - None: asserts verify_name_authorization raises instead of returning a
        permissive empty block list.
    """
    from foghorn.plugins.resolve.zone_records.update_processor import (
        verify_name_authorization,
    )

    escape = str(tmp_path / "outside_block.txt")
    zone_cfg = {"block_names_files": [escape]}
    with pytest.raises(ValueError, match="names file"):
        verify_name_authorization(
            "x.example.com.",
            zone_cfg,
            plugin=None,
            zone_apex="example.com.",
        )


def test_journal_state_dir_escape_raises_at_replay(data_root, tmp_path) -> None:
    """Brief: Journal replay rejects a config state_dir escaping data_root.

    Inputs:
      - data_root fixture; dns_update config with an escaping state_dir.

    Outputs:
      - None: asserts ValueError naming the journal state_dir field.
    """
    plugin = _make_plugin()
    plugin._dns_update_config = {
        "persistence": {"enabled": True, "state_dir": str(tmp_path / "outside_journal")},
        "zones": [],
    }
    with pytest.raises(ValueError, match="journal state_dir"):
        plugin._apply_dns_update_journal_replay()


def test_journal_writer_escape_raises(data_root, tmp_path) -> None:
    """Brief: Journal writer factory rejects a config state_dir escaping data_root.

    Inputs:
      - data_root fixture; dns_update config with an escaping state_dir.

    Outputs:
      - None: asserts ValueError before any JournalWriter is constructed.
    """
    plugin = _make_plugin()
    plugin._dns_update_config = {
        "persistence": {"enabled": True, "state_dir": str(tmp_path / "outside_journal")},
        "zones": [],
    }
    with pytest.raises(ValueError, match="journal state_dir"):
        plugin._admin_optional_journal_writer("example.com.")


def test_journal_writer_inside_root_returns_writer(data_root, tmp_path) -> None:
    """Brief: Journal writer factory accepts a state_dir under data_root.

    Inputs:
      - data_root fixture; state_dir inside the root.

    Outputs:
      - None: asserts a JournalWriter with the contained base_dir is returned.
    """
    plugin = _make_plugin()
    state_dir = os.path.join(data_root, "journal")
    plugin._dns_update_config = {
        "persistence": {"enabled": True, "state_dir": state_dir},
        "zones": [],
    }
    writer = plugin._admin_optional_journal_writer("example.com.")
    assert writer is not None
    assert os.path.realpath(writer.base_dir).startswith(os.path.realpath(data_root))


def test_journal_writer_unset_root_legacy(no_data_root, tmp_path) -> None:
    """Brief: Journal writer keeps legacy behavior when data_root is unset.

    Inputs:
      - no_data_root fixture; state_dir anywhere on disk.

    Outputs:
      - None: asserts a JournalWriter is returned for an unconstrained path.
    """
    plugin = _make_plugin()
    plugin._dns_update_config = {
        "persistence": {"enabled": True, "state_dir": str(tmp_path / "anywhere")},
        "zones": [],
    }
    writer = plugin._admin_optional_journal_writer("example.com.")
    assert writer is not None
