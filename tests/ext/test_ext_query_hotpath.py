"""Hot-path helpers: SQL workset, stage clock, role cache, and policy candidate narrowing."""

from sqlalchemy.orm import Session

from adg.control_plane.models.governance import ResourcePolicy
from adg.control_plane.models.resource import Resource
from adg.policy.runtime import IdentityContext, RuntimePolicyService
from adg_ext.context import load, refresh_role
from adg_ext.models import ExtRoleSpec, ExtRoleTable
from adg_ext.query_tables import sql_table_paths, workset_resource_ids
from adg_ext.stage_clock import StageClock


def test_sql_table_paths_reads_the_one_table_a_simple_query_uses() -> None:
    paths = sql_table_paths(
        "SELECT * FROM dataeye_bi_sr_catalog.dw.upload_ncc_kunlun_summary LIMIT 10",
        "starrocks",
    )
    assert paths == ["dataeye_bi_sr_catalog.dw.upload_ncc_kunlun_summary"]


def test_sql_table_paths_returns_none_when_the_statement_cannot_be_parsed() -> None:
    assert sql_table_paths("SELECT FROM", "mysql") is None


def test_workset_keeps_only_grant_tables_the_sql_named() -> None:
    matched = [
        {"id": "t-orders"},
        {"id": "t-secret"},
    ]
    assert workset_resource_ids(matched, {"t-orders", "t-payroll"}) == ["t-orders"]


def test_stage_clock_records_each_named_step() -> None:
    clock = StageClock()
    clock.mark("load_scope")
    clock.mark("policy")
    stages = clock.snapshot()
    assert set(stages) == {"load_scope", "policy"}
    assert all(isinstance(value, int) and value >= 0 for value in stages.values())


def test_load_can_keep_only_the_tables_this_query_uses(db_session: Session) -> None:
    db_session.add(ExtRoleSpec(role_id="role-1", operations_json="{}", limits_json="{}"))
    db_session.add(
        ExtRoleTable(
            role_id="role-1",
            resource_id="res_orders",
            allow_json='["id"]',
            deny_json="[]",
            mask_json="{}",
        )
    )
    db_session.add(
        ExtRoleTable(
            role_id="role-1",
            resource_id="res_payroll",
            allow_json='["id"]',
            deny_json="[]",
            mask_json="{}",
        )
    )
    db_session.flush()

    narrowed = load(
        db_session, user_id=None, role_ids=["role-1"], resource_ids=["res_orders"]
    )
    assert set(narrowed.scopes) == {"res_orders"}
    assert narrowed.has_role_spec is True


def test_role_scope_cache_drops_after_refresh(db_session: Session) -> None:
    db_session.add(
        Resource(
            id="res_orders",
            datasource_id="ds1",
            kind="relational_table",
            name="orders",
            path="shop.orders",
            display_name="orders",
            query_language="sql",
            status="active",
            metadata_json="{}",
        )
    )
    db_session.add(ExtRoleSpec(role_id="role-1", operations_json="{}", limits_json="{}"))
    db_session.add(
        ExtRoleTable(
            role_id="role-1",
            resource_id="res_orders",
            allow_json='["id"]',
            deny_json="[]",
            mask_json="{}",
        )
    )
    db_session.flush()

    first = load(db_session, user_id=None, role_ids=["role-1"])
    assert "res_orders" in first.scopes

    db_session.query(ExtRoleTable).delete()
    db_session.flush()
    cached = load(db_session, user_id=None, role_ids=["role-1"])
    assert "res_orders" in cached.scopes

    refresh_role(db_session, "role-1")
    fresh = load(db_session, user_id=None, role_ids=["role-1"])
    assert "res_orders" not in fresh.scopes


def test_role_cache_reloads_when_another_replica_publishes_a_new_version(
    db_session: Session, monkeypatch: object
) -> None:
    db_session.add(
        Resource(
            id="res_orders",
            datasource_id="ds1",
            kind="relational_table",
            name="orders",
            path="shop.orders",
            display_name="orders",
            query_language="sql",
            status="active",
            metadata_json="{}",
        )
    )
    db_session.add(ExtRoleSpec(role_id="role-1", operations_json="{}", limits_json="{}"))
    db_session.add(
        ExtRoleTable(
            role_id="role-1",
            resource_id="res_orders",
            allow_json='["id"]',
            deny_json="[]",
            mask_json="{}",
        )
    )
    db_session.flush()

    versions = {"role:role-1": 1}
    monkeypatch.setattr(
        "adg_ext.context.cache_version",
        lambda key: versions.get(key),
    )
    first = load(db_session, user_id=None, role_ids=["role-1"])
    assert "res_orders" in first.scopes

    db_session.query(ExtRoleTable).delete()
    db_session.flush()
    versions["role:role-1"] = 2
    fresh = load(db_session, user_id=None, role_ids=["role-1"])
    assert "res_orders" not in fresh.scopes


def _resource(resource_id: str, path: str) -> Resource:
    return Resource(
        id=resource_id,
        datasource_id="ds1",
        kind="relational_table",
        name=path.rsplit(".", 1)[-1],
        path=path,
        display_name=path.rsplit(".", 1)[-1],
        query_language="sql",
        status="active",
        metadata_json="{}",
    )


def test_batch_policy_still_honours_role_allow_and_deny(db_session: Session) -> None:
    allowed = _resource("res_orders", "shop.orders")
    denied = _resource("res_payroll", "shop.payroll")
    db_session.add_all([allowed, denied])
    db_session.add_all(
        [
            ResourcePolicy(
                subject_type="role",
                subject_id="analyst",
                effect="allow",
                action="read",
                resource_id=allowed.id,
                status="active",
            ),
            ResourcePolicy(
                subject_type="role",
                subject_id="analyst",
                effect="allow",
                action="read",
                resource_id=denied.id,
                status="active",
            ),
            ResourcePolicy(
                subject_type="role",
                subject_id="analyst",
                effect="deny",
                action="read",
                resource_id=denied.id,
                status="active",
            ),
        ]
    )
    db_session.flush()

    decisions = RuntimePolicyService(db_session).check_resource_access_batch(
        identity=IdentityContext(user_id="user-1", roles=["analyst"]),
        resources=[allowed, denied],
        action="read",
    )
    assert decisions[allowed.id].allowed is True
    assert decisions[denied.id].allowed is False
    assert decisions[denied.id].reason == "denied_by_policy"


def test_batch_policy_still_honours_datasource_allow(db_session: Session) -> None:
    resource = _resource("res_orders", "shop.orders")
    db_session.add(resource)
    db_session.add(
        ResourcePolicy(
            subject_type="role",
            subject_id="analyst",
            effect="allow",
            action="read",
            datasource_id="ds1",
            status="active",
        )
    )
    db_session.flush()

    decisions = RuntimePolicyService(db_session).check_resource_access_batch(
        identity=IdentityContext(user_id="user-1", roles=["analyst"]),
        resources=[resource],
        action="read",
    )
    assert decisions[resource.id].allowed is True
