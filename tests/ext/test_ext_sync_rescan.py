"""Rescan of a synced datasource: the catalog follows the live source although the spec is unchanged."""

import hashlib
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from adg.app.auth_rate_limit import reset_auth_rate_limiter
from adg.app.main import create_app
from adg.app.settings import get_settings
from adg.connectors.registry import get_connector_registry
from adg.control_plane.db import create_engine_from_url, create_session_factory
from adg.control_plane.models import Base
from adg.control_plane.models.resource import Resource
from adg.control_plane.services.api_key_service import create_api_key
from adg_ext import pipeline, revocation
from adg_ext.config import get_ext_settings

ADMIN = {"X-ADG-API-Key": "adg_admin_rescan_key"}
DS = "gw:ds:a1"
SPEC = {
    "engine": "mysql",
    "host": "db.example",
    "port": 3306,
    "username": "u",
    "password": "p",
    "databases": ["app"],
}
HASH = hashlib.sha256(b"spec-v1").hexdigest()
TABLES: list[str] = []
SCAN_DELAY = 0.0
SCAN_CALLS = 0


class FakeMySql:
    def scan_metadata(self, config: dict[str, object]) -> dict[str, Any]:
        global SCAN_CALLS
        SCAN_CALLS += 1
        if SCAN_DELAY:
            time.sleep(SCAN_DELAY)
        return {
            "databases": [
                {
                    "name": "app",
                    "tables": [
                        {
                            "name": t,
                            "kind": "table",
                            "schema": "app",
                            "columns": [
                                {
                                    "name": "id",
                                    "data_type": "BIGINT",
                                    "nullable": False,
                                    "ordinal_position": 1,
                                    "description": None,
                                }
                            ],
                        }
                        for t in TABLES
                    ],
                }
            ]
        }


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[TestClient, Any]]:
    monkeypatch.setenv("ADG_EXT_ENABLED", "true")
    get_settings.cache_clear()
    get_ext_settings.cache_clear()
    pipeline.reset_admission()
    revocation.reset_cache()
    reset_auth_rate_limiter()
    engine = create_engine_from_url(f"sqlite:///{tmp_path / 't.db'}")
    Base.metadata.create_all(engine)
    factory = create_session_factory(engine)
    registry = get_connector_registry()
    saved = dict(registry._connectors)
    with factory() as session:
        create_api_key(session, name="admin", scopes=["admin"], plaintext="adg_admin_rescan_key")
        session.commit()
    app = create_app(session_factory=factory)
    registry.register("mysql", FakeMySql)  # type: ignore[arg-type]
    TABLES.clear()
    global SCAN_DELAY, SCAN_CALLS
    SCAN_DELAY = 0.0
    SCAN_CALLS = 0
    yield TestClient(app), factory
    registry._connectors.clear()
    registry._connectors.update(saved)
    get_settings.cache_clear()
    get_ext_settings.cache_clear()
    pipeline.reset_admission()
    revocation.reset_cache()
    reset_auth_rate_limiter()


def _paths(factory: Any) -> set[str]:
    with factory() as s:
        return {r.path for r in s.execute(select(Resource)).scalars() if r.kind != "database"}


def _wait_scan(http: TestClient, name: str = DS) -> dict[str, Any]:
    deadline = time.monotonic() + 5
    status: dict[str, Any] = {}
    while time.monotonic() < deadline:
        polled = http.get(f"/admin/ext/sync/datasource_account/{name}/rescan", headers=ADMIN)
        if polled.status_code == 404:
            time.sleep(0.02)
            continue
        assert polled.status_code == 200, polled.text
        status = polled.json()
        if status["status"] == "completed" and not status.get("pending"):
            return status
        if status["status"] == "failed" and not status.get("pending"):
            raise AssertionError(status)
        time.sleep(0.02)
    raise AssertionError(status)


def test_rescan_picks_up_tables_the_first_scan_did_not_see(client: tuple[TestClient, Any]) -> None:
    http, factory = client
    put = http.put(
        f"/admin/ext/sync/datasource_account/{DS}", json={"hash": HASH, "spec": SPEC}, headers=ADMIN
    )
    assert put.status_code == 200, put.text
    started = http.post(f"/admin/ext/sync/datasource_account/{DS}/rescan", headers=ADMIN)
    assert started.status_code == 200, started.text
    _wait_scan(http)
    assert _paths(factory) == set()

    TABLES.append("admin_logs")
    # replaying the same hash is a no-op: it never rescans
    http.put(
        f"/admin/ext/sync/datasource_account/{DS}", json={"hash": HASH, "spec": SPEC}, headers=ADMIN
    )
    _wait_scan(http)
    assert _paths(factory) == set()

    r = http.post(f"/admin/ext/sync/datasource_account/{DS}/rescan", headers=ADMIN)
    assert r.status_code == 200, r.text
    assert r.json()["status"] in {"queued", "reading", "writing", "completed"}
    deadline = time.monotonic() + 5
    status = r.json()
    while status["status"] != "completed" or status.get("pending"):
        assert time.monotonic() < deadline, status
        polled = http.get(f"/admin/ext/sync/datasource_account/{DS}/rescan", headers=ADMIN)
        assert polled.status_code == 200, polled.text
        status = polled.json()
        time.sleep(0.02)
    assert any(p.endswith("admin_logs") for p in _paths(factory))


def test_rescan_of_an_unknown_datasource_is_404_and_admin_only(
    client: tuple[TestClient, Any],
) -> None:
    http, _ = client
    assert http.post(f"/admin/ext/sync/datasource_account/{DS}/rescan").status_code == 401
    r = http.post(f"/admin/ext/sync/datasource_account/{DS}/rescan", headers=ADMIN)
    assert r.status_code == 404


def test_put_returns_before_the_catalog_scan_finishes(client: tuple[TestClient, Any]) -> None:
    http, factory = client
    global SCAN_DELAY
    SCAN_DELAY = 0.4
    TABLES.append("orders")
    started = time.monotonic()
    put = http.put(
        f"/admin/ext/sync/datasource_account/{DS}", json={"hash": HASH, "spec": SPEC}, headers=ADMIN
    )
    elapsed = time.monotonic() - started
    assert put.status_code == 200, put.text
    assert elapsed < 0.3
    assert _paths(factory) == set()
    started_scan = http.post(f"/admin/ext/sync/datasource_account/{DS}/rescan", headers=ADMIN)
    assert started_scan.status_code == 200, started_scan.text
    _wait_scan(http)
    assert any(p.endswith("orders") for p in _paths(factory))


def test_accounts_on_the_same_catalog_share_one_scan(client: tuple[TestClient, Any]) -> None:
    http, factory = client
    TABLES.append("orders")
    first = http.put(
        f"/admin/ext/sync/datasource_account/{DS}", json={"hash": HASH, "spec": SPEC}, headers=ADMIN
    )
    second_name = "gw:ds:a2"
    second = http.put(
        f"/admin/ext/sync/datasource_account/{second_name}",
        json={"hash": HASH, "spec": SPEC},
        headers=ADMIN,
    )
    assert first.status_code == 200, first.text
    assert second.status_code == 200, second.text
    started = http.post(f"/admin/ext/sync/datasource_account/{DS}/rescan", headers=ADMIN)
    assert started.status_code == 200, started.text
    _wait_scan(http, DS)
    _wait_scan(http, second_name)
    assert SCAN_CALLS == 1
    assert any(p.endswith("orders") for p in _paths(factory))


def test_handed_catalog_is_applied_without_scanning_the_source(
    client: tuple[TestClient, Any],
) -> None:
    http, factory = client
    put = http.put(
        f"/admin/ext/sync/datasource_account/{DS}", json={"hash": HASH, "spec": SPEC}, headers=ADMIN
    )
    assert put.status_code == 200, put.text
    handed = http.put(
        f"/admin/ext/sync/datasource_account/{DS}/catalog",
        json={
            "databases": [
                {
                    "name": "app",
                    "tables": [
                        {
                            "name": "orders",
                            "kind": "table",
                            "columns": [
                                {
                                    "name": "id",
                                    "data_type": "BIGINT",
                                    "nullable": False,
                                    "ordinal_position": 1,
                                }
                            ],
                        }
                    ],
                    "views": [],
                }
            ],
            "catalogs": [
                {
                    "name": "hive_cat",
                    "databases": [
                        {
                            "name": "dw",
                            "tables": [
                                {
                                    "name": "facts",
                                    "kind": "table",
                                    "columns": [
                                        {
                                            "name": "id",
                                            "data_type": "BIGINT",
                                            "nullable": False,
                                            "ordinal_position": 1,
                                        }
                                    ],
                                }
                            ],
                            "views": [],
                        }
                    ],
                }
            ],
        },
        headers=ADMIN,
    )
    assert handed.status_code == 200, handed.text
    _wait_scan(http)
    paths = _paths(factory)
    assert any(p.endswith("orders") for p in paths)
    assert any("hive_cat" in p and p.endswith("facts") for p in paths)
    assert SCAN_CALLS == 0
