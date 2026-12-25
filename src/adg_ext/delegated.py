"""Delegated queries for the protocol entry service (PA-6, ``entry`` scope).

The entry service authenticates JDBC clients itself and asks the executor to run a statement on
behalf of a grant. The statement goes through exactly the pipeline of a ``runtime`` query (guard,
row filter, admission, audit); revoked or expired grants are refused here.
"""

import re
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from adg.app.settings import get_settings
from adg.control_plane.models.datasource import Datasource
from adg.control_plane.models.directory import User
from adg.gateway_runtime.tools import GatewayRuntimeService
from adg.policy.runtime import load_runtime_identity_for_user
from adg.runtime_cache import load_table_index, match_table_paths
from adg_ext import context as ctxmod
from adg_ext import enforce, pipeline
from adg_ext.analyze import qualify_session_database
from adg_ext.guard import dialect_for
from adg_ext.identity import path_visible_in_session
from adg_ext.models import ExtSyncObject
from adg_ext.query_tables import sql_table_paths, workset_resource_ids
from adg_ext.stage_clock import StageClock
from adg_ext.sync import PREFIX

_CHANNEL = re.compile(r"[a-z][a-z0-9_.-]{0,31}")
MAX_REQUEST_ID = 200  # the audit ``requestId`` filter accepts the same length
# JDBC 入口不传 limit。未传时按 100 万，且不超过 ADG_RUNTIME_QUERY_MAX_LIMIT。
_JDBC_MAX_LIMIT = 1_000_000


class DelegatedError(Exception):
    def __init__(self, status: int, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


def _grant_user(session: Session, grant_id: str) -> User:
    name = f"{PREFIX}user:{grant_id}"
    user = session.execute(
        select(User).where(User.external_ref == name, User.status == "active")
    ).scalar_one_or_none()
    synced = session.execute(
        select(ExtSyncObject).where(ExtSyncObject.object_type == "user", ExtSyncObject.name == name)
    ).scalar_one_or_none()
    if user is None or synced is None:
        raise DelegatedError(403, "grant_not_active")
    import json

    expires = json.loads(synced.spec_json or "{}").get("expiresAt")
    if expires is not None and datetime.fromtimestamp(int(expires) / 1000, tz=UTC) <= datetime.now(
        UTC
    ):
        raise DelegatedError(403, "grant_expired")
    return user


def run_delegated(session: Session, entry_key_id: str, body: dict[str, Any]) -> dict[str, Any]:
    grant_id = str(body.get("grantId") or "")
    sql = str(body.get("sql") or "")
    request_id = str(body.get("requestId") or "")
    if not grant_id or not sql or not request_id:
        raise DelegatedError(400, "grantId, sql and requestId are required")
    if len(request_id) > MAX_REQUEST_ID:
        raise DelegatedError(400, "requestId_too_long")
    channel = str(body.get("channel") or "jdbc").strip().lower()
    if not _CHANNEL.fullmatch(channel):
        raise DelegatedError(400, "invalid_channel")
    # PA-8: refuse blocked sources and frozen grants before looking at the grant at all
    refusal = enforce.delegated_check(session, grant_id, str(body.get("clientIp") or ""))
    if refusal is not None:
        raise DelegatedError(403, str(refusal["reason"]))
    clock = StageClock()
    user = _grant_user(session, grant_id)
    identity = load_runtime_identity_for_user(session, user_id=user.id)
    ctx = ctxmod.load(session, user_id=user.id, role_ids=identity.roles)
    if not ctx.scopes:
        raise DelegatedError(403, "grant_has_no_scope")
    clock.mark("load_scope")

    raw_database = str(body.get("database") or "").strip()
    grant_rows = [
        row
        for row in ctxmod.grant_table_rows(session, ctx.scopes)
        if path_visible_in_session(row["path"], raw_database)
    ]
    datasource_ids = sorted({row["datasource_id"] for row in grant_rows})
    if not datasource_ids:
        raise DelegatedError(404, "database_not_found")
    if len(datasource_ids) > 1:
        raise DelegatedError(409, "datasource_ambiguous")
    datasource_id = datasource_ids[0]
    clock.mark("grant_tables")
    # The selected database is the default schema for names the client left unqualified. Qualify
    # before the guard so authorization and the statement sent to the datasource use the same names.
    datasource = session.get(Datasource, datasource_id)
    dialect = dialect_for(datasource.type) if datasource is not None else None
    if datasource is not None:
        sql = qualify_session_database(sql, raw_database, dialect)
    allowed_ids = {row["id"] for row in grant_rows}
    paths = sql_table_paths(sql, dialect)
    if paths is None:
        work_ids = [row["id"] for row in grant_rows]
    else:
        matched = match_table_paths(load_table_index(session, datasource_id), paths)
        work_ids = workset_resource_ids(matched, allowed_ids)
    clock.mark("workset")

    svc = GatewayRuntimeService(session)
    result = pipeline.run(
        svc,
        identity=identity,
        api_key_id=entry_key_id,
        datasource_id=datasource_id,
        resource_ids=work_ids,
        query=sql,
        limit=_delegated_limit(body),
        event_type="query_execution",
        request_id=request_id,
        audit_extra={
            "channel": channel,
            "request_id": request_id,
            "client_ip": str(body.get("clientIp") or ""),
            "grant_id": grant_id,
            **({"database": raw_database} if raw_database else {}),
        },
        stage_clock=clock,
    )
    if result is None:
        raise DelegatedError(403, "grant_has_no_scope")
    session.commit()
    return result


def _delegated_limit(body: dict[str, Any]) -> int:
    raw = body.get("limit")
    if raw:
        return int(raw)
    return min(_JDBC_MAX_LIMIT, get_settings().runtime_query_max_limit)
