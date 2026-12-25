"""Rebind must stay correct, skip healthy roles, and not fight another holder."""

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker
from tests.ext.test_ext_sync_rescan import (
    ADMIN,
    DS,
    FILTER,
    FILTER_HASH,
    FILTER_SPEC,
    HASH,
    ROLE,
    ROLE_HASH,
    ROLE_SPEC,
    SPEC,
    TABLES,
    _drop_table,
    _put,
    _table,
    _wait_scan,
)

from adg.connectors.registry import get_connector_registry
from adg.control_plane.models.directory import Role
from adg_ext.models import ExtRoleTable, ExtSyncObject
from adg_ext.rebind_lock import release_rebind_lock, try_acquire_rebind_lock
from adg_ext.sync import SyncService

pytest_plugins = ["tests.ext.test_ext_sync_rescan"]


def _seed_bound_role(http: Any, factory: sessionmaker[Session]) -> str:
    TABLES.append("orders")
    _put(http, "datasource_account", DS, SPEC, HASH)
    started = http.post(f"/admin/ext/sync/datasource_account/{DS}/rescan", headers=ADMIN)
    assert started.status_code == 200, started.text
    _wait_scan(http)
    _put(http, "role", ROLE, ROLE_SPEC, ROLE_HASH)
    _put(http, "row_filter", FILTER, FILTER_SPEC, FILTER_HASH)
    return _table(factory).id


def test_rebind_skips_clear_when_role_bindings_already_match(
    client: tuple[Any, Any], monkeypatch: Any
) -> None:
    http, factory = client
    current_id = _seed_bound_role(http, factory)
    cleared: list[str] = []
    original = SyncService._clear_role

    def wrapped(self: SyncService, role_id: str) -> None:
        cleared.append(role_id)
        original(self, role_id)

    monkeypatch.setattr(SyncService, "_clear_role", wrapped)
    with factory() as session:
        SyncService(session, get_connector_registry()).rebind_synced_roles()
        session.commit()
        bound = [
            row.resource_id
            for row in session.execute(select(ExtRoleTable)).scalars()
        ]
    assert bound == [current_id]
    assert cleared == []


def test_rebind_waits_out_another_holder_then_repairs_stale_ids(
    client: tuple[Any, Any],
) -> None:
    http, factory = client
    old_id = _seed_bound_role(http, factory)
    current = _table(factory)
    datasource_id = current.datasource_id
    parent_id = current.parent_id
    _drop_table(factory)
    with factory() as session:
        from adg.control_plane.models.resource import Resource, ResourceField

        replacement = Resource(
            datasource_id=datasource_id,
            parent_id=parent_id,
            kind="relational_table",
            name="orders",
            path="app.orders",
            display_name="orders",
            query_language="sql",
            status="active",
            metadata_json="{}",
        )
        session.add(replacement)
        session.flush()
        session.add(
            ResourceField(
                datasource_id=datasource_id,
                resource_id=replacement.id,
                name="id",
                data_type="BIGINT",
                nullable=False,
                ordinal_position=1,
            )
        )
        session.commit()
        new_id = replacement.id
    assert new_id != old_id

    with factory() as holder:
        token = try_acquire_rebind_lock(holder, wait_seconds=0)
        assert token is not None
        try:
            with factory() as session:
                SyncService(session, get_connector_registry()).rebind_synced_roles(
                    wait_seconds=0
                )
                session.commit()
                still = [
                    row.resource_id
                    for row in session.execute(select(ExtRoleTable)).scalars()
                ]
            assert still == [old_id]
        finally:
            release_rebind_lock(holder, token)

    with factory() as session:
        SyncService(session, get_connector_registry()).rebind_synced_roles()
        session.commit()
        repaired = [
            row.resource_id
            for row in session.execute(select(ExtRoleTable)).scalars()
        ]
        role = session.execute(select(Role).where(Role.name == ROLE)).scalar_one()
        synced = session.execute(
            select(ExtSyncObject).where(ExtSyncObject.name == ROLE)
        ).scalar_one()
    assert repaired == [new_id]
    assert synced.external_id == role.id
