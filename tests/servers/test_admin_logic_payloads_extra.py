"""Brief: Extra coverage for admin_logic payload builders and page specs.

Inputs:
  - None (pytest assertions with lightweight plugin doubles).

Outputs:
  - None (pytest assertions).
"""

from __future__ import annotations

from types import SimpleNamespace

from foghorn.servers.webserver import admin_logic


def test_find_admin_page_detail_dict_and_object_specs() -> None:
    """Brief: Page detail lookup covers dict and object spec shapes.

    Inputs:
      - None; a plugin returning dict, SimpleNamespace and title-less specs.

    Outputs:
      - None; asserts normalized detail dicts and None for bad slugs.
    """

    class _Plugin:
        name = "plugin"

        def get_admin_pages(self) -> list[object]:
            return [
                {
                    "slug": "dict-page",
                    "title": "Dict Page",
                    "description": "desc",
                    "layout": "bogus-layout",
                    "kind": "view",
                    "html_left": "<b>L</b>",
                },
                SimpleNamespace(slug="obj-page", title="Obj Page", layout="two_column"),
                {"slug": "no-title"},
            ]

    plugins = [_Plugin()]

    detail = admin_logic.find_admin_page_detail(plugins, "plugin", "dict-page")
    assert detail is not None
    assert detail["layout"] == "one_column"
    assert detail["html_right"] is None

    obj_detail = admin_logic.find_admin_page_detail(plugins, "plugin", "obj-page")
    assert obj_detail is not None
    assert obj_detail["layout"] == "two_column"
    assert obj_detail["description"] is None

    assert admin_logic.find_admin_page_detail(plugins, "plugin", "no-title") is None
    assert admin_logic.find_admin_page_detail(plugins, "missing", "dict-page") is None


def test_collect_plugin_ui_descriptors_drops_incomplete() -> None:
    """Brief: Descriptor collection drops entries lacking name or title.

    Inputs:
      - None; plugins with incomplete admin UI descriptors.

    Outputs:
      - None; asserts an empty descriptor list.
    """

    class _NoName:
        def get_admin_ui_descriptor(self) -> dict[str, str]:
            return {"title": "No name"}

    class _NoTitle:
        name = "p"

        def get_admin_ui_descriptor(self) -> dict[str, str]:
            return {}

    items = admin_logic.collect_plugin_ui_descriptors([_NoName(), _NoTitle()])
    assert items == []


def test_build_admin_restart_status_payload_shapes() -> None:
    """Brief: Restart status payload covers none, raising and pending states.

    Inputs:
      - None; runtime_state doubles with missing, raising and dict hooks.

    Outputs:
      - None; asserts pending=False defaults and normalized restart metadata.
    """

    empty = admin_logic.build_admin_restart_status_payload(runtime_state=None)
    assert empty == {"status": "ok", "pending": False, "restart": None}

    class _Boom:
        def get_restart_pending(self) -> object:
            raise RuntimeError("gone")

    boom = admin_logic.build_admin_restart_status_payload(runtime_state=_Boom())
    assert boom["pending"] is False
    assert boom["restart"] is None

    class _NotCallable:
        get_restart_pending = 42

    notcall = admin_logic.build_admin_restart_status_payload(
        runtime_state=_NotCallable()
    )
    assert notcall["restart"] is None

    class _Pending:
        def get_restart_pending(self) -> dict[str, object]:
            return {
                "scheduled": True,
                "signal": "SIGUSR2",
                "delay_seconds": 5,
                "scheduled_at_ts": 1700000000.0,
                "expected_at_ts": 0.0,
                "reason": "config change",
            }

    pending = admin_logic.build_admin_restart_status_payload(runtime_state=_Pending())
    assert pending["pending"] is True
    restart = pending["restart"]
    assert restart["signal"] == "SIGUSR2"
    assert restart["delay_seconds"] == 5.0
    assert restart["scheduled_at_ts"] == 1700000000.0
    assert restart["scheduled_at"] is not None
    assert restart["expected_at"] is None


def test_build_admin_tasks_payload_shapes() -> None:
    """Brief: Tasks payload covers none, raising, bad-type and list states.

    Inputs:
      - None; runtime_state doubles with list_tasks variants.

    Outputs:
      - None; asserts normalized items with created_at timestamps.
    """

    empty = admin_logic.build_admin_tasks_payload(
        runtime_state=None, limit=10, task_type=None, status=None
    )
    assert empty == {"status": "ok", "items": [], "count": 0}

    class _Boom:
        def list_tasks(self, **_kwargs) -> object:
            raise RuntimeError("gone")

    boom = admin_logic.build_admin_tasks_payload(
        runtime_state=_Boom(), limit=5, task_type=None, status=None
    )
    assert boom["items"] == []

    class _NotList:
        def list_tasks(self, **_kwargs) -> object:
            return "not-a-list"

    notlist = admin_logic.build_admin_tasks_payload(
        runtime_state=_NotList(), limit=5, task_type="restart", status="ok"
    )
    assert notlist["count"] == 0

    class _Tasks:
        def list_tasks(self, *, limit: int, task_type: object, status: object) -> list:
            return [
                {"id": "t1", "created_at_ts": 1700000000.0},
                "junk",
                {"id": "t2", "created_at_ts": 0.0},
            ]

    tasks = admin_logic.build_admin_tasks_payload(
        runtime_state=_Tasks(), limit=10, task_type=None, status=None
    )
    assert tasks["count"] == 2
    assert tasks["items"][0]["created_at"] is not None
    assert tasks["items"][1]["created_at"] is None


def test_build_temporary_record_tracking_key_shapes() -> None:
    """Brief: Tracking keys cover etc_hosts and zone record shapes.

    Inputs:
      - None; etc_hosts and zone payloads with mixed-case names.

    Outputs:
      - None; asserts namespaced stable key strings.
    """

    etc = admin_logic._build_temporary_record_tracking_key(
        target="ETC_HOSTS", plugin_name="p", payload={"name": "Host.Example."}
    )
    assert etc.startswith("etc_hosts:")

    zone = admin_logic._build_temporary_record_tracking_key(
        target="zone",
        plugin_name="p",
        payload={"owner": "Example.", "qtype": "a", "value": "1.2.3.4"},
    )
    assert zone.startswith("zone:")
    assert "a" in zone
