"""The extended ``execute_query`` flow (PA-1/3/4/5).

``GatewayRuntimeService.execute_query`` delegates here when the extension is enabled and the
caller's roles were synced by the management service (``run`` returns ``None`` otherwise, and the
upstream flow continues untouched). The flow keeps the upstream stages and adds, in order: the
dialect-aware guard, closed column scope, masked-column position rules, row-filter injection with a
second verification pass, admission control, a *committed* audit row before execution, a watchdog
with server-side ``KILL QUERY``, and a completion record.
"""

import json
import logging
import re
import threading
import time
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from sqlalchemy import exc as sa_exc
from sqlalchemy import select

from adg.app.log_config import kv
from adg.app.settings import get_settings
from adg.connectors.base import QueryResult
from adg.connectors.errors import ConnectorDependencyError, ConnectorOperationError
from adg.connectors.query_limits import MAX_QUERY_TIMEOUT_SECONDS
from adg.control_plane.models.datasource import Datasource
from adg.control_plane.models.resource import Resource, ResourceField
from adg.policy.runtime import IdentityContext
from adg.sql_guard.guard import ProjectionLineage, projection_lineage
from adg_ext import clientip, guard
from adg_ext import context as ctxmod
from adg_ext.admission import Admission, AdmissionRejected, Ticket
from adg_ext.analyze import FilterDef, TableView, referenced_databases, rewrite
from adg_ext.caller import stamp as stamp_caller
from adg_ext.config import get_ext_settings
from adg_ext.credential_usage import note_api_key
from adg_ext.fingerprint import sql_fingerprint, sql_fingerprint_tree
from adg_ext.identity import stored_catalog
from adg_ext.killer import kill_query
from adg_ext.metrics import get_query_metrics, reset_query_metrics
from adg_ext.models import ExtDatasourceCapacity
from adg_ext.redis_share import get_share
from adg_ext.stage_clock import StageClock

if TYPE_CHECKING:
    from adg.gateway_runtime.tools import GatewayRuntimeService

logger = logging.getLogger(__name__)

_TIME_TYPE = re.compile(r"date|time", re.IGNORECASE)
_INFRA_CODES = {1040, 2002, 2003, 2006, 2013, 2055}
_INFRA_CLASSES = {
    "NewConnectionError",
    "MaxRetryError",
    "ConnectTimeoutError",
    "ReadTimeoutError",
    "ProtocolError",
}
_admission: Admission | None = None
_admission_lock = threading.Lock()
DEFAULT_DATASOURCE_CONNECTION_BUDGET = 32
DEFAULT_DATASOURCE_QUERY_CONCURRENCY = 16


def effective_datasource_limit() -> int:
    """Process deployment hard cap applied above every datasource contract."""

    return get_settings().runtime_datasource_pool_global_max_connections


def effective_datasource_capacity(
    capacity: ExtDatasourceCapacity | None,
) -> tuple[int, int]:
    """Return effective ``(connection budget, query concurrency)`` under deployment caps."""

    runtime = get_settings()
    deployment_connections = runtime.runtime_datasource_pool_global_max_connections
    connection_budget = (
        min(DEFAULT_DATASOURCE_CONNECTION_BUDGET, deployment_connections)
        if capacity is None
        else min(capacity.connection_budget, deployment_connections)
    )
    requested_queries = (
        DEFAULT_DATASOURCE_QUERY_CONCURRENCY
        if capacity is None
        else capacity.max_query_concurrency
    )
    query_concurrency = min(connection_budget, requested_queries)
    return max(1, connection_budget), max(1, query_concurrency)


def _elapsed_ms(started: float) -> int:
    """Whole milliseconds since ``started`` (``time.monotonic``)."""

    return max(0, int((time.monotonic() - started) * 1000))


def release_connection(session: Any) -> None:
    """Return the session's pooled connection (ends the read transaction).

    Loaded objects stay usable (the session factory sets ``expire_on_commit=False``); the next
    statement checks a connection out again. Nothing is pending here, so this writes nothing.
    """

    session.commit()


def admission_rejection_kind(reason: str) -> str:
    """Separate datasource capacity pressure from user/grant admission limits."""

    return "datasource_capacity_rejected" if reason == "datasource_busy" else "permission_rejected"


def get_admission() -> Admission:
    global _admission
    with _admission_lock:
        if _admission is None:
            s = get_ext_settings()
            _admission = Admission(
                datasource_limit=effective_datasource_limit(),
                breaker_threshold=s.breaker_failure_threshold,
                breaker_open_seconds=s.breaker_open_seconds,
            )
        return _admission


def reset_admission() -> None:
    """Drop controller state (tests)."""

    global _admission
    with _admission_lock:
        _admission = None
    reset_query_metrics()


def is_infra_failure(error: BaseException) -> bool:
    """Whether a connector failure says the datasource is unhealthy (vs. a bad query)."""

    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, OSError | TimeoutError) or type(current).__name__ in _INFRA_CLASSES:
            return True
        orig = getattr(current, "orig", current)
        args = getattr(orig, "args", ())
        if args and isinstance(args[0], int) and args[0] in _INFRA_CODES:
            return True
        current = current.__cause__ or current.__context__
    return False


def build_views(
    svc: "GatewayRuntimeService",
    ctx: ctxmod.ExtContext,
    resources: list[Resource],
) -> tuple[list[TableView], set[str]]:
    """Describe the touched resources; also returns the date/time column names (time-range rule)."""

    session = svc._session
    ids = [r.id for r in resources]
    columns: dict[str, set[str]] = {i: set() for i in ids}
    time_columns: set[str] = set()
    if ids:
        for rid, name, dtype in session.execute(
            select(ResourceField.resource_id, ResourceField.name, ResourceField.data_type).where(
                ResourceField.resource_id.in_(ids), ResourceField.status == "active"
            )
        ):
            columns[rid].add(name.lower())
            if _TIME_TYPE.search(dtype or ""):
                time_columns.add(name.lower())
    views: list[TableView] = []
    for resource in resources:
        scopes = ctx.scopes.get(resource.id, [])
        view = TableView(
            path=resource.path,
            catalog=_catalog_of_resource(session, resource),
            resource_id=resource.id,
            restricted=bool(scopes),
            columns=frozenset(columns[resource.id]),
        )
        if scopes:
            view.allow = frozenset(c for s in scopes for c in s.allow)
            view.deny = frozenset(c for s in scopes for c in s.deny)
            for s in scopes:
                view.mask.update(s.mask)
            filters = {f.role_id: f for f in ctx.row_filters.get(resource.id, [])}
            view.filters = [
                FilterDef(f.where, f.params) if (f := filters.get(s.role_id)) else None
                for s in scopes
            ]
        views.append(view)
    return views, time_columns


def _note_hit_databases(meta: dict[str, Any], sql: str, dialect: str | None) -> None:
    """Record the databases the statement names.

    Unqualified SQL keeps the client-selected database.
    """

    found = referenced_databases(sql, dialect)
    if found:
        meta["databases"] = found
        return
    if isinstance(meta.get("databases"), list) and meta["databases"]:
        return
    selected = meta.get("database")
    if isinstance(selected, str) and selected.strip():
        meta["databases"] = [selected.strip()]


def _person_values(session: Any, dimension_id: str, open_id: str) -> Any:
    """One memory hit, else one Redis GET, else the last synced snapshot. Never the full table."""

    from adg_ext.disclosure import _redis, resolve_scope, sync_name
    from adg_ext.models import ExtSyncObject

    def local() -> Any:
        row = session.execute(
            select(ExtSyncObject).where(
                ExtSyncObject.object_type == "person_scope",
                ExtSyncObject.name == sync_name(dimension_id, open_id),
            )
        ).scalar_one_or_none()
        if row is None or not row.spec_json:
            return None
        try:
            spec = json.loads(row.spec_json)
        except json.JSONDecodeError:
            return None
        if not isinstance(spec, dict):
            return None
        if isinstance(spec.get("tables"), list) and spec["tables"]:
            return {"tables": spec["tables"]}
        values = spec.get("values")
        if not isinstance(values, list):
            return None
        clean = [item for item in values if isinstance(item, str) and item]
        return clean or None

    def redis_get(key: str) -> str | None:
        client = _redis()
        if client is None:
            raise RuntimeError("redis unavailable")
        return client.get(key)

    return resolve_scope(dimension_id, open_id, redis_get=redis_get, local_get=local)


def _note_disclosure(
    ctx: ctxmod.ExtContext,
    audit_meta: dict[str, Any],
    headers: dict[str, str | None] | None,
    reason: str | None,
    values: list[str] | None,
) -> None:
    """Audit fields for disclosure; a missing header is distinct from a missed splice."""

    from adg_ext.disclosure import trace

    fields = trace(
        ctx.disclosure,
        headers,
        channel=str(audit_meta.get("channel") or "mcp"),
        reason=reason,
        values=values,
    )
    logger.info(kv(event="disclosure_query", **fields))
    audit_meta["disclosure"] = fields


def _audit_meta(request_id: str | None, audit_extra: dict[str, Any] | None) -> dict[str, Any]:
    """Metadata every audit row of one query carries: ``channel`` and (if known) ``request_id``.

    ``channel`` defaults to ``mcp`` (the MCP/HTTP runtime path never passes one); the delegated
    entry passes ``jdbc`` etc. through ``audit_extra``. An MCP call may also carry ``caller``
    from the ``X-GW-Caller`` header. JDBC rows never do.
    """

    meta: dict[str, Any] = {"channel": "mcp"}
    meta.update(audit_extra or {})
    if not meta.get("client_ip"):
        # PA-8: the MCP/HTTP path has no caller-supplied address; use the resolved request address
        resolved = clientip.current()
        if resolved:
            meta["client_ip"] = resolved
        else:
            meta.pop("client_ip", None)
    if request_id:
        meta["request_id"] = request_id
    return stamp_caller(meta)


def _record_rejection(
    svc: "GatewayRuntimeService",
    identity: IdentityContext,
    api_key_id: str,
    kind: str,
    datasource_id: str | None,
    resource_ids: list[str],
    sql_text: str | None,
    reason: str,
    meta: dict[str, Any],
) -> None:
    """Like the upstream ``_record_rejection`` but the row carries ``channel``/``request_id``."""

    svc._audit.record_event(
        user_id=identity.user_id,
        api_key_id=api_key_id,
        event_type=kind,
        decision="denied",
        datasource_id=datasource_id,
        resource_ids=resource_ids,
        query_id=None,
        sql_text=sql_text,
        reason=reason,
        metadata=dict(meta),
    )
    svc._session.flush()


class _Run:
    """Executes one statement on a worker thread, bounded by a timeout and cancellable."""

    def __init__(self, fn: Any) -> None:
        self.result: QueryResult | None = None
        self.error: BaseException | None = None
        self.elapsed_ms = 0
        self._done = threading.Event()
        self._thread = threading.Thread(target=self._go, args=(fn,), daemon=True)

    def _go(self, fn: Any) -> None:
        started = time.monotonic()
        try:
            self.result = fn()
        except BaseException as error:
            self.error = error
        finally:
            self.elapsed_ms = _elapsed_ms(started)
            self._done.set()

    def start(self) -> None:
        self._thread.start()

    def wait(self, timeout: float) -> bool:
        return self._done.wait(timeout)


_SLOT_RENEW_EVERY_SECONDS = 60.0


def _renew_admission(ticket: Ticket) -> None:
    member = ticket.redis_member
    if not member:
        return
    share = get_share()
    share.renew_slot(f"user:{ticket.user_key}", member)
    share.renew_slot(f"ds:{ticket.datasource_key}", member)


def _wait_for_query(runner: _Run, timeout: float, ticket: Ticket) -> bool:
    """Wait for the worker, refreshing the cross-replica slot on the way."""

    deadline = time.monotonic() + timeout
    next_renew = time.monotonic() + _SLOT_RENEW_EVERY_SECONDS
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        if runner.wait(min(_SLOT_RENEW_EVERY_SECONDS, remaining)):
            return True
        if time.monotonic() >= next_renew:
            _renew_admission(ticket)
            next_renew = time.monotonic() + _SLOT_RENEW_EVERY_SECONDS


def run(
    svc: "GatewayRuntimeService",
    *,
    identity: IdentityContext,
    api_key_id: str,
    datasource_id: str,
    resource_ids: list[str],
    query: str,
    limit: int,
    event_type: str,
    request_id: str | None = None,
    audit_extra: dict[str, Any] | None = None,
    disclosure_headers: dict[str, str | None] | None = None,
    stage_clock: StageClock | None = None,
) -> dict[str, Any] | None:
    """Run the extended flow; ``None`` means "not managed by the extension, use upstream"."""

    session = svc._session
    clock = stage_clock or StageClock()
    ctx = ctxmod.load(
        session,
        user_id=identity.user_id,
        role_ids=identity.roles,
        resource_ids=resource_ids,
    )
    if not ctx.managed:
        return None
    clock.mark("reload_scope")
    started_wall = time.monotonic()
    note_api_key(session, api_key_id)
    settings = get_settings()
    audit_meta = _audit_meta(request_id, audit_extra)
    dialect_name: str | None = None

    def reject(kind: str, reason: str, hint: dict[str, object] | None = None) -> dict[str, Any]:
        audit_meta["stage_ms"] = clock.snapshot()
        _note_hit_databases(audit_meta, query, dialect_name)
        get_query_metrics().rejected(reason)
        _log_rejected(identity.user_id, api_key_id, datasource_id, kind, reason, audit_meta)
        _record_rejection(
            svc, identity, api_key_id, kind, datasource_id, resource_ids, query, reason, audit_meta
        )
        out: dict[str, Any] = {"status": "rejected", "reason": reason}
        if hint:
            out["hint"] = hint
        return out

    # JDBC 不读人员、不查取值、不拼按人条件。渠道在委托请求里就是 jdbc。
    jdbc = audit_meta.get("channel") == "jdbc"
    if ctx.disclosure and not jdbc:
        if ctx.disclosure.get("conflict"):
            _note_disclosure(ctx, audit_meta, disclosure_headers, "disclosure_conflict", None)
            return reject("permission_rejected", "disclosure_conflict")
    if limit < 1:
        return reject("sql_rejected", "runtime_limit_invalid")
    if limit > settings.runtime_query_max_limit:
        return reject("sql_rejected", "runtime_limit_exceeded")
    effective_limit = min(limit, ctx.limits["maxRows"])

    datasource = svc._get_datasource(datasource_id)
    if datasource.status != "active":
        return reject("permission_rejected", "datasource_disabled")
    dialect = guard.dialect_for(datasource.type)
    dialect_name = dialect
    _note_hit_databases(audit_meta, query, dialect_name)
    # PA-8: a literal-free structural hash of the statement; the only SQL-derived value that leaves
    # the executor for risk inspection (see ``adg_ext.fingerprint``).
    parsed = None
    try:
        parsed = guard._statements(query, dialect)
    except Exception:
        parsed = None
    if parsed and len(parsed) == 1:
        fingerprint = sql_fingerprint_tree(parsed[0], dialect)
    else:
        fingerprint = sql_fingerprint(query, dialect)
    if fingerprint:
        audit_meta["sql_fingerprint"] = fingerprint
    clock.mark("parse")

    declared = svc.load_declared(resource_ids)
    denial = svc.declared_denial(identity, declared, datasource_id=datasource_id)
    clock.mark("policy")
    if denial is not None:
        return reject("permission_rejected", denial)

    time_columns = svc.granted_time_columns(datasource_id, [resource.id for resource in declared])
    reject_wildcards = settings.sql_reject_wildcard
    verdict = guard.check(
        query,
        dialect=dialect,
        default_limit=effective_limit,
        max_limit=effective_limit,
        operations=ctx.operations,
        time_columns=time_columns,
        reject_wildcards=reject_wildcards,
        statement=parsed[0] if parsed and len(parsed) == 1 else None,
    )
    clock.mark("guard")
    if not verdict.allowed:
        # The wildcard hint lists the columns the caller may use, never anything else.
        probe_views, _ = build_views(svc, ctx, declared)
        out = rewrite(
            verdict, probe_views, dialect=dialect, user_params={}, reject_wildcards=reject_wildcards
        )
        return reject("sql_rejected", ",".join(out.reasons), out.hint)

    actual = svc._resolve_guard_resources(
        identity=identity,
        datasource_id=datasource_id,
        resource_paths=verdict.result.accessed_resources,
    )
    declared_ids = set(resource_ids)
    # Unknown, undeclared and unauthorised tables answer with the same code. The suffix is
    # only the name written in the SQL, so it does not say whether that table exists.
    if len(actual) != len(verdict.result.accessed_resources) or not {r.id for r in actual}.issubset(
        declared_ids
    ):
        denied = inaccessible_tables(
            verdict.result.accessed_resources,
            actual,
            declared_ids,
            catalog_prefixes=_catalog_prefixes(svc, actual),
        )
        reason = (
            ",".join(f"table_not_accessible:{path}" for path in denied) or "table_not_accessible"
        )
        return reject("permission_rejected", reason)

    disabled_field = svc._first_disabled_field(actual, verdict.result.accessed_fields)
    if disabled_field is not None:
        return reject("permission_rejected", f"field_disabled:{disabled_field}")

    views, _ = build_views(svc, ctx, actual)
    if ctx.disclosure and not jdbc:
        from adg_ext.disclosure import bind as bind_disclosure

        reason = bind_disclosure(
            ctx.disclosure,
            views,
            ctx.user_params,
            channel=str(audit_meta.get("channel") or "mcp"),
            headers=disclosure_headers,
            lookup=lambda dimension_id, open_id: _person_values(session, dimension_id, open_id),
        )
        bound = ctx.user_params.get("gw_disclosure_values")
        _note_disclosure(
            ctx,
            audit_meta,
            disclosure_headers,
            reason,
            bound if isinstance(bound, list) else None,
        )
        if reason:
            return reject("permission_rejected", reason)
    outcome = rewrite(
        verdict,
        views,
        dialect=dialect,
        user_params=ctx.user_params,
        reject_wildcards=reject_wildcards,
    )
    if not outcome.allowed or outcome.sql is None:
        kind = (
            "permission_rejected"
            if any(
                r.startswith(("column_", "masked_", "row_filter_", "table_"))
                for r in outcome.reasons
            )
            else "sql_rejected"
        )
        return reject(kind, ",".join(outcome.reasons), outcome.hint)

    # 改写之后的 SQL 才是真正返回的列。用它做脱敏血缘，子查询上展开的 * 和 UNION 才会打到原列。
    parsed_lineage = projection_lineage(outcome.sql, dialect)
    projections = verdict.result.projections if parsed_lineage is None else parsed_lineage
    projection_rejection = svc._masking.projection_rejection(
        identity=identity, resources=actual, projections=projections
    )
    # 行过滤会把物理表包进子查询，改写后的投影几乎都带嵌套 SELECT。
    # 脱敏列能否出现在函数、WHERE、别名里，已经由改写阶段拦住。
    if projection_rejection == "masked_nested_projection_not_supported":
        projection_rejection = None
    # 物理表上的 * 只在部署关闭 reject_wildcards 时才会被展开成允许列。
    if projection_rejection == "masked_wildcard_projection_not_allowed" and not reject_wildcards:
        projection_rejection = None
    if projection_rejection is not None:
        return reject("permission_rejected", projection_rejection)
    clock.mark("rewrite")

    _note_hit_databases(audit_meta, outcome.sql or query, dialect_name)
    return _execute(
        svc,
        ctx=ctx,
        identity=identity,
        api_key_id=api_key_id,
        datasource=datasource,
        actual=actual,
        verdict=verdict,
        projections=projections,
        final_sql=outcome.sql,
        statement_limit=outcome.limit,
        effective_limit=effective_limit,
        event_type=event_type,
        original_query=query,
        request_id=request_id,
        audit_extra=audit_meta,
        started_wall=started_wall,
        stage_clock=clock,
    )


def _execute(
    svc: "GatewayRuntimeService",
    *,
    ctx: ctxmod.ExtContext,
    identity: IdentityContext,
    api_key_id: str,
    datasource: Datasource,
    actual: list[Resource],
    verdict: guard.GuardVerdict,
    projections: list[ProjectionLineage],
    final_sql: str,
    statement_limit: int | None,
    effective_limit: int,
    event_type: str,
    original_query: str,
    request_id: str | None,
    audit_extra: dict[str, Any],
    started_wall: float,
    stage_clock: StageClock,
) -> dict[str, Any]:
    session = svc._session
    datasource_id = datasource.id
    actual_ids = sorted(r.id for r in actual)
    query_id = f"qry_{uuid4()}"
    user_key = identity.user_id or api_key_id
    admission = get_admission()
    limits = ctx.limits
    capacity = session.get(ExtDatasourceCapacity, datasource_id)
    connection_budget, datasource_limit = effective_datasource_capacity(capacity)

    def rejected(kind: str, reason: str, state: dict[str, int] | None = None) -> dict[str, Any]:
        get_query_metrics().rejected(reason)
        _log_rejected(
            identity.user_id, api_key_id, datasource_id, kind, reason, audit_extra, state
        )
        _record_rejection(
            svc,
            identity,
            api_key_id,
            kind,
            datasource_id,
            actual_ids,
            original_query,
            reason,
            audit_extra,
        )
        return {"status": "rejected", "reason": reason}

    # Never wait in the admission queue while holding a control-plane connection: every queued
    # request would pin a pooled connection (opened by authentication and the reads above) while the
    # running ones need one to write their audit rows, and the pool deadlocks until its timeout.
    release_connection(session)
    try:
        ticket = admission.acquire(
            user_key=user_key,
            datasource_key=datasource_id,
            max_concurrency=limits["maxConcurrency"],
            queue_size=limits["queueSize"],
            queue_timeout=float(limits["queueTimeoutSeconds"]),
            datasource_limit=datasource_limit,
            tags=frozenset(
                t
                for t in (
                    identity.user_id,
                    api_key_id,
                    f"req:{request_id}" if request_id else None,
                )
                if t
            ),
        )
    except AdmissionRejected as error:
        return rejected(
            admission_rejection_kind(error.reason),
            f"admission_{error.reason}",
            error.state,
        )

    get_share().register_run(
        request_id or "",
        lease_seconds=min(int(limits["queryTimeoutSeconds"]), MAX_QUERY_TIMEOUT_SECONDS) + 60,
    )
    final = "failed"  # the outcome label unless a branch below says otherwise
    try:
        tagged = f"/* grant={identity.user_id},req={query_id} */ {final_sql}"
        event = svc._audit.record_event(
            user_id=identity.user_id,
            api_key_id=api_key_id,
            event_type=event_type,
            decision="allowed",
            datasource_id=datasource_id,
            resource_ids=actual_ids,
            query_id=query_id,
            sql_text=verdict.result.normalized_sql,
            reason=None,
            metadata={
                "phase": "started",
                "rewritten_sql": final_sql,
                "grant": identity.user_id,
                "queue_wait_ms": int(ticket.waited_seconds * 1000),
                "max_rows": effective_limit,
                "accessed_fields": verdict.result.accessed_fields,
                **audit_extra,
            },
        )
        try:
            session.flush()
            if get_ext_settings().audit_fail_closed:
                session.commit()
        except sa_exc.TimeoutError:
            final = ""  # no connection within the pool timeout: a 503 for the caller, see router
            session.rollback()
            raise
        except Exception as error:
            logger.error(
                kv(
                    event="audit_write_failed",
                    query_id=query_id,
                    action="refuse_query",
                    error=type(error).__name__,
                )
            )
            session.rollback()
            get_query_metrics().audit_unavailable()
            get_query_metrics().rejected("audit_unavailable")
            final = ""
            return {"status": "rejected", "reason": "audit_unavailable"}

        stage_clock.mark("admit")
        outcome, engine_ms = _run_connector(
            svc,
            datasource,
            tagged,
            effective_limit,
            query_id,
            limits,
            ticket,
            connection_budget,
        )
        stage_clock.mark("engine")
        metadata: dict[str, Any] = dict(json_loads(event.metadata_json))

        if isinstance(outcome, str):  # an error type
            duration_ms = max(engine_ms, _elapsed_ms(started_wall))
            get_query_metrics().observe_duration(duration_ms / 1000, datasource_id)
            metadata.update(
                phase="completed",
                duration_ms=duration_ms,
                engine_ms=engine_ms,
                stage_ms=stage_clock.snapshot(),
            )
            final = _OUTCOME_OF_ERROR.get(outcome, "failed")
            event.decision = "error"
            event.reason = outcome
            metadata["error_type"] = outcome
            event.metadata_json = _dumps(metadata)
            _persist(session)
            logger.warning(
                kv(
                    event="query",
                    query_id=query_id,
                    grant=identity.user_id,
                    datasource=datasource_id,
                    outcome=final,
                    error=outcome,
                    ms=duration_ms,
                    engine_ms=engine_ms,
                    queue_wait_ms=int(ticket.waited_seconds * 1000),
                    request_id=request_id,
                    fingerprint=audit_extra.get("sql_fingerprint"),
                )
            )
            return {
                "query_id": query_id,
                "status": "error",
                "warnings": verdict.result.warnings,
                "duration_ms": duration_ms,
                "engine_ms": engine_ms,
                "error": {
                    "type": outcome,
                    "message": _ERROR_MESSAGES.get(outcome, "Query failed."),
                },
            }

        result = svc._enrich_result_column_types(result=outcome, resources=actual)
        result, masked_columns = svc._masking.apply_to_result(
            identity=identity,
            datasource_id=datasource_id,
            query_id=query_id,
            resources=actual,
            result=result,
            projections=projections,
        )
        rows = list(result.rows)
        truncated = (
            statement_limit is not None
            and statement_limit >= effective_limit
            and len(rows) >= effective_limit
        )
        duration_ms = max(engine_ms, _elapsed_ms(started_wall))
        stage_clock.mark("result")
        get_query_metrics().observe_duration(duration_ms / 1000, datasource_id)
        metadata.update(
            phase="completed",
            duration_ms=duration_ms,
            engine_ms=engine_ms,
            rows=len(rows),
            truncated=truncated,
            masked_columns=masked_columns,
            stage_ms=stage_clock.snapshot(),
        )
        event.metadata_json = _dumps(metadata)
        _persist(session)
        final = "completed"
        logger.info(
            kv(
                event="query",
                query_id=query_id,
                grant=identity.user_id,
                datasource=datasource_id,
                outcome=final,
                rows=len(rows),
                truncated=truncated,
                masked=len(masked_columns),
                ms=duration_ms,
                engine_ms=engine_ms,
                queue_wait_ms=int(ticket.waited_seconds * 1000),
                request_id=request_id,
                fingerprint=audit_extra.get("sql_fingerprint"),
                **{f"stage_{name}_ms": value for name, value in stage_clock.snapshot().items()},
            )
        )
        return {
            "query_id": query_id,
            "status": "success",
            "columns": list(result.columns),
            "rows": rows,
            "masking": {"masked_columns": masked_columns},
            "warnings": verdict.result.warnings,
            "truncated": truncated,
            "max_rows": effective_limit,
            "duration_ms": duration_ms,
            "engine_ms": engine_ms,
        }
    finally:
        ticket.release()
        if request_id:
            get_share().clear_run(request_id)
        if final:
            get_query_metrics().outcome(final)


_OUTCOME_OF_ERROR = {"query_timeout": "timeout", "query_cancelled": "cancelled"}

_ERROR_MESSAGES = {
    "query_timeout": "The query exceeded its time limit and was cancelled.",
    "query_cancelled": "The query was cancelled because access was revoked.",
    "datasource_unavailable": "The datasource is unavailable right now. Try again later.",
    "connector_operation_error": "Query execution failed. Reference query_id for details.",
    "connector_dependency_error": "Connector dependency is unavailable. Contact an administrator.",
    "circuit_open": "The datasource is temporarily paused after repeated failures.",
}


def _log_rejected(
    grant: str | None,
    api_key_id: str,
    datasource_id: str | None,
    kind: str,
    reason: str,
    meta: dict[str, Any],
    state: dict[str, int] | None = None,
) -> None:
    logger.info(
        kv(
            event="query_rejected",
            grant=grant,
            api_key=api_key_id,
            datasource=datasource_id,
            kind=kind,
            reason=reason,
            request_id=meta.get("request_id"),
            fingerprint=meta.get("sql_fingerprint"),
            **(state or {}),
        )
    )


_capacity_log_started = False
_capacity_log_guard = threading.Lock()


def start_capacity_log(interval_seconds: int = 60) -> None:
    """One capacity line per minute, and only while something is running or connected."""

    global _capacity_log_started
    with _capacity_log_guard:
        if _capacity_log_started:
            return
        _capacity_log_started = True
    threading.Thread(
        target=_capacity_log_loop,
        args=(max(15, interval_seconds),),
        name="capacity-log",
        daemon=True,
    ).start()


def _capacity_log_loop(interval_seconds: int) -> None:
    while True:
        time.sleep(interval_seconds)
        try:
            _log_capacity_state()
        except Exception:
            logger.warning(kv(event="capacity_state_failed", error="snapshot"))


def _log_capacity_state() -> None:
    from adg.connectors.runtime_engine_cache import global_db_connections

    view = get_admission().metrics_view()
    db_used, db_limit = global_db_connections()
    if view.running == 0 and view.queued == 0 and db_used == 0:
        return
    busiest_id = "-"
    busiest_running = 0
    busiest_limit = 0
    if view.datasource_running:
        busiest_id, busiest_running = max(view.datasource_running.items(), key=lambda item: item[1])
        busiest_limit = view.datasource_limits.get(busiest_id, 0)
    logger.info(
        kv(
            event="capacity_state",
            running=view.running,
            queued=view.queued,
            datasources=len(view.datasource_running),
            busiest=busiest_id,
            busiest_running=busiest_running,
            busiest_limit=busiest_limit,
            db_connections=db_used,
            db_connection_limit=db_limit,
        )
    )


def json_loads(text: str | None) -> dict[str, Any]:
    try:
        value = json.loads(text or "{}")
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _dumps(value: dict[str, Any]) -> str:
    return json.dumps(value, separators=(",", ":"), default=str)


def _persist(session: Any) -> None:
    try:
        session.flush()
        session.commit()
    except Exception as error:
        logger.error(kv(event="audit_completion_write_failed", error=type(error).__name__))
        session.rollback()


def _run_connector(
    svc: "GatewayRuntimeService",
    datasource: Datasource,
    sql: str,
    limit: int,
    query_id: str,
    limits: dict[str, int],
    ticket: Ticket,
    connection_budget: int,
) -> tuple[QueryResult | str, int]:
    """Execute on a worker thread; returns the result or an error-type string, plus engine ms."""

    timeout = min(float(limits["queryTimeoutSeconds"]), float(MAX_QUERY_TIMEOUT_SECONDS))
    config = dict(datasource.config())
    config["_ext_timeout_seconds"] = int(timeout)
    config["_ext_query_id"] = query_id
    config["_ext_datasource_id"] = datasource.id
    config["_ext_connection_budget"] = connection_budget
    breaker = get_admission().breaker(datasource.id)
    connector = svc._connector_registry.create(datasource.type)

    def kill() -> None:
        kill_query(datasource.type, dict(datasource.config()), query_id)

    ticket.on_cancel(kill)
    engine_started = time.monotonic()
    runner = _Run(lambda: connector.execute_query(config, sql, limit))
    runner.start()

    def engine_ms() -> int:
        return runner.elapsed_ms if runner.elapsed_ms else _elapsed_ms(engine_started)

    if not _wait_for_query(runner, timeout, ticket):
        kill()
        runner.wait(5.0)
        breaker.release_probe()
        return "query_timeout", engine_ms()
    if ticket.cancelled:
        breaker.release_probe()
        return "query_cancelled", engine_ms()
    error = runner.error
    if error is None and runner.result is not None:
        breaker.success()
        get_share().note_success(datasource.id)
        return runner.result, runner.elapsed_ms
    if isinstance(error, ConnectorDependencyError):
        breaker.release_probe()
        return "connector_dependency_error", engine_ms()
    if isinstance(error, ConnectorOperationError):
        if is_infra_failure(error):
            breaker.failure()
            get_share().note_failure(datasource.id, breaker.threshold, breaker.open_seconds)
            return "datasource_unavailable", engine_ms()
        breaker.success()  # the datasource answered; the query itself was at fault
        get_share().note_success(datasource.id)
        return "connector_operation_error", engine_ms()
    breaker.release_probe()
    logger.error(
        kv(
            event="connector_unexpected_error",
            query_id=query_id,
            datasource=datasource.id,
            error=type(error).__name__,
        )
    )
    return "connector_operation_error", engine_ms()


def _catalog_of_resource(session: Any, resource: Resource) -> str:
    current = resource
    seen: set[str] = set()
    while current.parent_id and current.parent_id not in seen:
        seen.add(current.parent_id)
        parent = session.get(Resource, current.parent_id)
        if parent is None:
            break
        if parent.kind == "catalog":
            return stored_catalog(parent.name)
        current = parent
    return ""


def _catalog_prefixes(svc: Any, actual: list[Resource]) -> set[str]:
    if not actual:
        return set()
    session = getattr(svc, "_session", None)
    if session is None:
        return set()
    names = session.execute(
        select(Resource.name).where(
            Resource.datasource_id == actual[0].datasource_id,
            Resource.kind == "catalog",
            Resource.status == "active",
        )
    ).scalars()
    return {stored_catalog(name).lower() for name in names if stored_catalog(name)}


def inaccessible_tables(
    accessed: list[str],
    actual: list[Resource],
    declared_ids: set[str],
    catalog_prefixes: set[str] | None = None,
) -> list[str]:
    """SQL paths that do not uniquely match a declared, authorised resource.

    Each result is the path written in the statement, never a name the caller did not send.
    """

    allowed = [
        resource.path for resource in actual if resource.id in declared_ids and resource.path
    ]
    denied: list[str] = []
    for path in accessed:
        token = _table_token(path)
        if not token:
            continue
        from adg_ext.identity import sql_matches_resource

        hits = [
            item
            for item in allowed
            if sql_matches_resource(path, item, catalog_prefixes)
        ]
        if len(hits) != 1:
            denied.append(token)
    return denied


def _table_token(path: str) -> str:
    cleaned = "".join(ch for ch in path if ch.isalnum() or ch in "._$")
    return cleaned[:128]
