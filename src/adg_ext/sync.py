"""Materializes the management service's objects (``/admin/ext/sync``) into ADG's native model.

Contract: ``sql-gateway/api/executor-admin.md``. Every object is addressed by a ``gw:``-prefixed
name; PUT/DELETE are idempotent and the hash it was synced at is kept so the management service
can reconcile. Object types map to ADG as: datasource_account -> Datasource
(connection only; the catalog scan runs in the background),
role -> Role + resource policies + masking policies + ``ext_role_*`` rows, row_filter ->
``ext_row_filter_policies``, user -> User + user role + ``ext_user_attributes``, credential ->
ApiKey (``runtime`` scope, externally supplied SHA-256 hash), catalog_note -> ``ext_catalog_notes``
(business meanings only; it does not change which tables or columns a role may read).
"""

import json
import logging
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from adg.app.log_config import kv
from adg.connectors.errors import ConnectorDependencyError, ConnectorOperationError
from adg.connectors.registry import ConnectorRegistry, get_connector_registry
from adg.control_plane.models.api_key import ApiKey
from adg.control_plane.models.datasource import Datasource
from adg.control_plane.models.directory import Role, User, UserRole
from adg.control_plane.models.governance import ResourcePolicy
from adg.control_plane.models.masking import MaskingPolicy
from adg.control_plane.models.resource import Resource, ResourceField
from adg.control_plane.services.api_key_service import create_api_key
from adg.control_plane.services.datasource_service import DatasourceService
from adg.control_plane.services.metadata_scan_service import MetadataScanService
from adg_ext.catalog_notes import delete_notes, replace_notes
from adg_ext.guard import dialect_for
from adg_ext.models import (
    ExtDatasourceCapacity,
    ExtRoleSpec,
    ExtRoleTable,
    ExtRowFilterPolicy,
    ExtSyncObject,
    ExtUserAttribute,
)
from adg_ext.params import ParamSpec
from adg_ext.rebind_lock import release_rebind_lock, try_acquire_rebind_lock
from adg_ext.rowfilter import compile_template

logger = logging.getLogger(__name__)


def _lock_wait(error: OperationalError) -> bool:
    orig = getattr(error, "orig", error)
    args = getattr(orig, "args", ())
    if not isinstance(args, tuple) or not args:
        return False
    return bool(args[0] == 1205)


def _json_obj(text: str | None) -> dict[str, Any]:
    try:
        value = json.loads(text or "{}")
    except json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}


def _json_list(text: str | None) -> list[str]:
    try:
        value = json.loads(text or "[]")
    except json.JSONDecodeError:
        return []
    if not isinstance(value, list):
        return []
    return [str(item) for item in value]

PREFIX = "gw:"
TYPES = (
    "datasource_account",
    "role",
    "row_filter",
    "user",
    "credential",
    "catalog_note",
    "person_scope",
)
_ENGINE_TO_CONNECTOR = {
    "mysql": "mysql",
    "starrocks": "doris",
    "doris": "doris",
    "clickhouse": "clickhouse",
    "postgres": "postgres",
    "postgresql": "postgres",
}
_MASK_STRATEGIES = {
    "hash": ("hash", {}),
    "partial": ("partial", {"prefix": 2, "suffix": 2, "fill": "*"}),
    "null": ("null", {}),
}
# Object names land in the native columns ``datasources.name``, ``roles.name``,
# ``users.external_ref`` and ``api_keys.name`` (all ``String(200)``); a longer name used to fail
# deep in the database ("Data too long" on MySQL), now it is refused up front with a 400.
MAX_NAME = 200
MAX_IDENT = 200  # resources.name / display_name, resource_fields.name / data_type
MAX_PATH = 512  # resources.path
MAX_DESCRIPTION = 4000  # free text kept as a display label (TEXT is 64 KB on MySQL)


def _fit_description(payload: dict[str, Any]) -> dict[str, Any]:
    description = payload.get("description")
    if isinstance(description, str) and len(description) > MAX_DESCRIPTION:
        return {**payload, "description": description[:MAX_DESCRIPTION]}
    return dict(payload)


def fit_snapshot(snapshot: Any, datasource: str) -> dict[str, Any]:
    """Make a scanned catalog fit the control-plane columns instead of failing the whole sync.

    A column ``data_type`` (a ClickHouse ``Enum``/``Tuple`` can be very long) is only displayed, so
    it is truncated. A database, schema, table or column whose name (or table path) is longer than
    its column cannot be stored; it is left out of the catalog, which makes it unqueryable (fail
    closed), and the omission is logged. MySQL/Doris identifiers are at most 64 characters, so
    this only ever concerns ClickHouse.
    """

    dropped: list[str] = []

    def fits(name: str, path: str) -> bool:
        return len(name) <= MAX_IDENT and len(path) <= MAX_PATH

    def relations(container: dict[str, Any], parent_path: str) -> dict[str, Any]:
        out = _fit_description(container)
        for key in ("tables", "views"):
            kept: list[dict[str, Any]] = []
            for relation in container.get(key) or []:
                name = str(relation["name"])
                path = f"{parent_path}.{name}"
                if not fits(name, path):
                    dropped.append(path[:80])
                    continue
                columns: list[dict[str, Any]] = []
                for column in relation.get("columns") or []:
                    if len(str(column["name"])) > MAX_IDENT:
                        dropped.append(f"{path}.{str(column['name'])[:40]}")
                        continue
                    data_type = str(column.get("data_type", ""))[:MAX_IDENT]
                    columns.append({**_fit_description(column), "data_type": data_type})
                kept.append({**_fit_description(relation), "columns": columns})
            if key in container:
                out[key] = kept
        return out

    catalogs: list[dict[str, Any]] = []
    for catalog in snapshot.get("catalogs") or []:
        catalog_name = str(catalog.get("name") or "")
        fitted_dbs: list[dict[str, Any]] = []
        for database in catalog.get("databases") or []:
            db_name = str(database["name"])
            parent_path = f"{catalog_name}.{db_name}"
            if not fits(db_name, parent_path):
                dropped.append(parent_path[:80])
                continue
            fitted_dbs.append(relations(database, parent_path))
        catalogs.append({**catalog, "name": catalog_name, "databases": fitted_dbs})

    databases: list[dict[str, Any]] = []
    for database in snapshot.get("databases") or []:
        db_name = str(database["name"])
        if not fits(db_name, db_name):
            dropped.append(db_name[:80])
            continue
        fitted = relations(database, db_name)
        if "schemas" in database:
            schemas: list[dict[str, Any]] = []
            for schema in database.get("schemas") or []:
                schema_path = f"{db_name}.{schema['name']}"
                if not fits(str(schema["name"]), schema_path):
                    dropped.append(schema_path[:80])
                    continue
                schemas.append(relations(schema, schema_path))
            fitted["schemas"] = schemas
        databases.append(fitted)
    if dropped:
        logger.warning(
            kv(
                event="catalog_entries_dropped",
                datasource=datasource,
                count=len(dropped),
                first=dropped[0],
                reason="exceeds_control_plane_column_width",
            )
        )
    fitted = {**snapshot, "databases": databases}
    if catalogs:
        fitted["catalogs"] = catalogs
    return fitted


def connector_target(spec: dict[str, Any]) -> tuple[str, dict[str, object]]:
    """Return the connector type and connection config stored for a datasource account."""

    engine = str(spec.get("engine", "")).lower()
    connector_type = _ENGINE_TO_CONNECTOR.get(engine)
    if connector_type is None:
        raise ExtSyncError(422, f"unsupported engine: {engine or 'missing'}")
    config: dict[str, object] = {
        "host": spec.get("host"),
        "port": spec.get("port"),
        "username": spec.get("username"),
        "password": spec.get("password"),
    }
    if spec.get("database"):
        config["database"] = spec["database"]
    extra = spec.get("extra")
    if isinstance(extra, dict) and extra.get("sslmode"):
        config["sslmode"] = str(extra["sslmode"])
    if connector_type == "postgres" and not config.get("database"):
        raise ExtSyncError(422, "postgres requires a database")
    if "databases" in spec:
        raw_databases = spec.get("databases")
        if isinstance(raw_databases, list):
            config["databases"] = [str(item).strip() for item in raw_databases if str(item).strip()]
        else:
            config["databases"] = []
    if not config["host"] or not config["username"]:
        raise ExtSyncError(422, "host and username are required")
    return connector_type, config


class ExtSyncError(Exception):
    """A sync request that cannot be applied; ``status`` is the HTTP status to answer with."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass(frozen=True)
class Remote:
    name: str
    external_id: str | None
    hash: str


def _ms(value: Any) -> datetime | None:
    if value is None:
        return None
    return datetime.fromtimestamp(int(value) / 1000, tz=UTC)


class SyncService:
    """Applies one sync request inside the caller's session (the caller commits)."""

    def __init__(self, session: Session, registry: ConnectorRegistry | None = None) -> None:
        self._s = session
        self._registry = registry or get_connector_registry()
        # Set by the HTTP layer after the live catalog was scanned with no connection held.
        self.prepared_snapshot: dict[str, Any] | None = None
        # False when this put matched what is already stored. The HTTP layer must not rebuild
        # caches for that: the previous response may have timed out after the commit.
        self.changed = False

    # ---- public API -----------------------------------------------------------------------

    def put(self, object_type: str, name: str, hash_: str, spec: dict[str, Any]) -> str:
        self._check(object_type, name)
        if len(hash_) != 64:
            raise ExtSyncError(400, "hash must be a 64 character digest")
        existing = self._find(object_type, name)
        if existing is not None and existing.hash == hash_ and existing.external_id:
            logger.debug(kv(event="sync_put", type=object_type, name=name, changed=False))
            self.changed = False
            return existing.external_id
        if object_type == "person_scope" and _older_than_stored(existing, spec):
            logger.info(
                kv(
                    event="sync_put",
                    type=object_type,
                    name=name,
                    changed=False,
                    reason="older_scope",
                )
            )
            self.changed = False
            return existing.external_id or name
        handler = getattr(self, f"_put_{object_type}")
        external_id: str = handler(name, spec, existing)
        record = existing or ExtSyncObject(object_type=object_type, name=name)
        record.hash = hash_
        record.spec_json = json.dumps(spec, separators=(",", ":"), sort_keys=True)
        record.external_id = external_id
        record.updated_at = datetime.now(UTC)
        self._s.add(record)
        self._s.flush()
        logger.info(
            kv(
                event="sync_put",
                type=object_type,
                name=name,
                changed=True,
                created=existing is None,
                external_id=external_id,
            )
        )
        self.changed = True
        return external_id

    def delete(self, object_type: str, name: str) -> None:
        self._check(object_type, name)
        existing = self._find(object_type, name)
        if existing is None:
            return
        getattr(self, f"_delete_{object_type}")(name, existing)
        self._s.delete(existing)
        self._s.flush()
        logger.info(
            kv(event="sync_delete", type=object_type, name=name, external_id=existing.external_id)
        )

    def reinstate(self, object_type: str, name: str) -> bool:
        """Lift the revocation tombstone of a user or credential (explicit, admin only).

        A revoked credential or a deleted (disabled) user is a tombstone: replaying the same
        object through ``put`` is refused (``credential_revoked`` / ``user_revoked``). Reinstating
        only makes a *new* PUT possible; it does not restore any authorization by itself: the
        user comes back active but without a role, a retired key hash can never authenticate.
        """

        if object_type not in ("user", "credential"):
            raise ExtSyncError(422, "only user and credential tombstones can be lifted")
        self._check(object_type, name)
        if self._find(object_type, name) is not None:
            return False  # not revoked: it is a live synced object
        if object_type == "user":
            user = self._s.execute(
                select(User).where(User.external_ref == name, User.status == "disabled")
            ).scalar_one_or_none()
            if user is None:
                return False
            user.status = "active"  # no role, no attributes: nothing is granted
        else:
            keys = list(
                self._s.execute(
                    select(ApiKey).where(ApiKey.name == name, ApiKey.status == "revoked")
                ).scalars()
            )
            if not keys:
                return False
            for key in keys:
                key.key_hash = f"retired:{key.id}"  # frees the unique hash, can never match
        self._s.flush()
        logger.info(kv(event="sync_reinstated", type=object_type, name=name))
        return True

    def external_id_of(self, object_type: str, name: str) -> str | None:
        existing = self._find(object_type, name) if object_type in TYPES else None
        return existing.external_id if existing else None

    def list(self, object_type: str, prefix: str) -> list[Remote]:
        if object_type not in TYPES:
            raise ExtSyncError(404, "unknown object type")
        if not prefix.startswith(PREFIX):
            raise ExtSyncError(400, "prefix must start with gw:")
        rows = self._s.execute(
            select(ExtSyncObject)
            .where(ExtSyncObject.object_type == object_type, ExtSyncObject.name.like(prefix + "%"))
            .order_by(ExtSyncObject.name)
        ).scalars()
        return [Remote(r.name, r.external_id, r.hash) for r in rows]

    # ---- helpers --------------------------------------------------------------------------

    @staticmethod
    def _check(object_type: str, name: str) -> None:
        if object_type not in TYPES:
            raise ExtSyncError(404, "unknown object type")
        if not name.startswith(PREFIX) or len(name) > MAX_NAME:
            raise ExtSyncError(
                400, f"object names must start with gw: and be at most {MAX_NAME} characters"
            )

    def _find(self, object_type: str, name: str) -> ExtSyncObject | None:
        return self._s.execute(
            select(ExtSyncObject).where(
                ExtSyncObject.object_type == object_type, ExtSyncObject.name == name
            )
        ).scalar_one_or_none()

    def _external_id(self, object_type: str, name: str, what: str) -> str:
        obj = self._find(object_type, name)
        if obj is None or not obj.external_id:
            raise ExtSyncError(409, f"{what} {name} has not been synced")
        return obj.external_id

    # ---- datasource_account ---------------------------------------------------------------

    def _put_datasource_account(
        self, name: str, spec: dict[str, Any], existing: ExtSyncObject | None
    ) -> str:
        connector_type, config = connector_target(spec)
        service = DatasourceService(self._s)
        datasource = self._datasource_for(existing)
        if datasource is None:
            datasource = service.create_datasource(
                name=name,
                connector_type=connector_type,
                config=config,
                description=str(spec.get("label") or "")[:MAX_DESCRIPTION],
            )
        else:
            service.update_datasource(
                datasource_id=datasource.id,
                name=name,
                description=str(spec.get("label") or "")[:MAX_DESCRIPTION],
                description_provided=True,
                status="active",
                config=config,
            )
            datasource.type = connector_type
        self._s.flush()
        self._sync_datasource_capacity(datasource.id, spec.get("capacity"))
        snapshot = self.prepared_snapshot
        self.prepared_snapshot = None
        if snapshot is not None:
            MetadataScanService(self._s).replace_snapshot(datasource=datasource, snapshot=snapshot)
            self.rebind_synced_roles()
        return datasource.id

    def _sync_datasource_capacity(self, datasource_id: str, raw: Any) -> None:
        existing = self._s.get(ExtDatasourceCapacity, datasource_id)
        if raw is None:
            if existing is not None:
                self._s.delete(existing)
            return
        if not isinstance(raw, dict):
            raise ExtSyncError(422, "capacity must be an object")
        try:
            connection_budget = int(raw["connectionBudget"])
            max_query_concurrency = int(raw["maxQueryConcurrency"])
        except (KeyError, TypeError, ValueError) as error:
            raise ExtSyncError(
                422, "capacity requires integer connectionBudget and maxQueryConcurrency"
            ) from error
        if connection_budget < 1 or max_query_concurrency < 1:
            raise ExtSyncError(422, "datasource capacity values must be positive")
        tier = str(raw.get("tier") or raw.get("capacityTier") or "")[:64]
        changed = (
            existing is None
            or existing.tier != tier
            or existing.connection_budget != connection_budget
            or existing.max_query_concurrency != max_query_concurrency
        )
        if existing is None:
            self._s.add(
                ExtDatasourceCapacity(
                    datasource_id=datasource_id,
                    tier=tier,
                    connection_budget=connection_budget,
                    max_query_concurrency=max_query_concurrency,
                )
            )
        else:
            existing.tier = tier
            existing.connection_budget = connection_budget
            existing.max_query_concurrency = max_query_concurrency
        self._s.flush()
        if changed:
            logger.info(
                kv(
                    event="capacity_updated",
                    datasource=datasource_id,
                    tier=tier or "-",
                    connections=connection_budget,
                    concurrency=max_query_concurrency,
                )
            )

    def require_synced_datasource(self, name: str) -> str:
        """Return the datasource id or refuse when this account has not been synced."""

        self._check("datasource_account", name)
        datasource = self._datasource_for(self._find("datasource_account", name))
        if datasource is None:
            raise ExtSyncError(404, f"datasource_account {name} has not been synced")
        return datasource.id

    def rescan(self, name: str) -> dict[str, int]:
        """Re-read the live catalog of a synced datasource; the spec and hash stay unchanged."""

        self._check("datasource_account", name)
        datasource = self._datasource_for(self._find("datasource_account", name))
        if datasource is None:
            raise ExtSyncError(404, f"datasource_account {name} has not been synced")
        return self._scan(datasource, name)

    def _scan(self, datasource: Datasource, name: str) -> dict[str, int]:
        started = time.perf_counter()
        try:
            connector = self._registry.create(datasource.type)
            snapshot = connector.scan_metadata(datasource.config())
            counts = MetadataScanService(self._s).replace_snapshot(
                datasource=datasource, snapshot=fit_snapshot(snapshot, name)
            )
        except (ConnectorDependencyError, ConnectorOperationError) as error:
            logger.warning(
                kv(
                    event="catalog_scan_failed",
                    datasource=name,
                    engine=datasource.type,
                    ms=int((time.perf_counter() - started) * 1000),
                    error=type(error).__name__,
                )
            )
            raise ExtSyncError(409, f"cannot scan datasource {name}: {error}") from error
        logger.info(
            kv(
                event="catalog_scanned",
                datasource=name,
                engine=datasource.type,
                ms=int((time.perf_counter() - started) * 1000),
                **{k: v for k, v in counts.items() if isinstance(v, int)},
            )
        )
        self.rebind_synced_roles()
        return counts

    def _datasource_for(self, existing: ExtSyncObject | None) -> Datasource | None:
        if existing is None or not existing.external_id:
            return None
        return self._s.get(Datasource, existing.external_id)

    def _delete_datasource_account(self, name: str, existing: ExtSyncObject) -> None:
        datasource = self._datasource_for(existing)
        if datasource is None:
            return
        resource_ids = list(
            self._s.execute(
                select(Resource.id).where(Resource.datasource_id == datasource.id)
            ).scalars()
        )
        self.touched_role_ids = []
        if resource_ids:
            self.touched_role_ids = list(
                dict.fromkeys(
                    self._s.execute(
                        select(ExtRoleTable.role_id).where(
                            ExtRoleTable.resource_id.in_(resource_ids)
                        )
                    ).scalars()
                )
            )
            self._s.execute(delete(ExtRoleTable).where(ExtRoleTable.resource_id.in_(resource_ids)))
            self._s.execute(
                delete(ExtRowFilterPolicy).where(ExtRowFilterPolicy.resource_id.in_(resource_ids))
            )
        self._s.execute(
            delete(ExtDatasourceCapacity).where(
                ExtDatasourceCapacity.datasource_id == datasource.id
            )
        )
        delete_notes(self._s, datasource.id)
        DatasourceService(self._s).delete_datasource(datasource.id)

    # ---- catalog notes --------------------------------------------------------------------

    def _put_catalog_note(
        self, name: str, spec: dict[str, Any], existing: ExtSyncObject | None
    ) -> str:
        datasource_name = str(spec.get("datasource") or "")
        if not datasource_name:
            raise ExtSyncError(422, "catalog_note requires datasource")
        datasource_id = self._external_id("datasource_account", datasource_name, "datasource")
        try:
            replace_notes(self._s, datasource_id, spec)
        except ValueError as error:
            raise ExtSyncError(422, str(error)) from error
        return datasource_id

    def _delete_catalog_note(self, name: str, existing: ExtSyncObject) -> None:
        delete_notes(self._s, existing.external_id)

    # ---- role -----------------------------------------------------------------------------

    def _resource_index(self, datasource_name: str) -> dict[str, Resource | None]:
        """Map ``database.table`` to the one scanned resource. Ambiguous paths stay unset."""

        datasource_id = self._external_id("datasource_account", datasource_name, "datasource")
        rows = self._s.execute(
            select(Resource).where(
                Resource.datasource_id == datasource_id,
                Resource.kind.in_(["relational_table", "relational_view"]),
                Resource.status == "active",
            )
        ).scalars()
        catalog_names = {
            row.name.lower()
            for row in self._s.execute(
                select(Resource).where(
                    Resource.datasource_id == datasource_id,
                    Resource.kind == "catalog",
                    Resource.status == "active",
                )
            ).scalars()
        }
        hits: dict[str, dict[str, Resource]] = {}
        for resource in rows:
            parts = resource.path.split(".")
            keys = {resource.path}
            external = len(parts) >= 3 and parts[0].lower() in catalog_names
            if len(parts) >= 2 and not external:
                keys.add(f"{parts[-2]}.{parts[-1]}")
            for key in keys:
                hits.setdefault(key, {})[resource.id] = resource
        index: dict[str, Resource | None] = {}
        for key, found in hits.items():
            index[key] = next(iter(found.values())) if len(found) == 1 else None
        return index

    def _field_names(self, resource_ids: Sequence[str]) -> dict[str, set[str]]:
        names: dict[str, set[str]] = {}
        unique = list(dict.fromkeys(resource_ids))
        for start in range(0, len(unique), 400):
            rows = self._s.execute(
                select(ResourceField.resource_id, ResourceField.name).where(
                    ResourceField.resource_id.in_(unique[start : start + 400])
                )
            )
            for resource_id, name in rows:
                names.setdefault(resource_id, set()).add(name)
        return names

    def _resource_for(self, datasource_name: str, database: str, table: str) -> Resource:
        datasource_id = self._external_id("datasource_account", datasource_name, "datasource")
        key = f"{database}.{table}"
        catalog_names = {
            row.name.lower()
            for row in self._s.execute(
                select(Resource).where(
                    Resource.datasource_id == datasource_id,
                    Resource.kind == "catalog",
                    Resource.status == "active",
                )
            ).scalars()
        }
        matches = [
            r
            for r in self._s.execute(
                select(Resource).where(
                    Resource.datasource_id == datasource_id,
                    Resource.kind.in_(["relational_table", "relational_view"]),
                    Resource.status == "active",
                )
            ).scalars()
            if r.path == key
            or (
                r.path.endswith(f".{key}")
                and not (r.path.count(".") >= 2 and r.path.split(".")[0].lower() in catalog_names)
            )
        ]
        if len(matches) != 1:
            raise ExtSyncError(409, f"table {key} not found in {datasource_name}")
        return matches[0]

    def rebind_synced_roles(
        self, *, wait_seconds: float = 8.0, commit_each: bool = False
    ) -> Sequence[str]:
        """Point synced grants at the resources currently stored for those table paths.

        A catalog rewrite keeps a resource id when the path is unchanged. A table that
        disappeared and came back is inserted with a new id. Role PUT is a no-op when
        the hash is unchanged, so those grants would otherwise stay on the deleted id.
        Missing tables stay unbound so the catalog write can still finish.
        """

        token = try_acquire_rebind_lock(self._s, wait_seconds=wait_seconds)
        if token is None:
            logger.info(kv(event="role_tables_rebind_skipped", reason="lock_held"))
            return []
        try:
            last_error: Exception | None = None
            for attempt in range(3):
                try:
                    if commit_each:
                        return self._rebind_synced_roles_locked(commit_each=True)
                    with self._s.begin_nested():
                        return self._rebind_synced_roles_locked()
                except OperationalError as error:
                    last_error = error
                    if not _lock_wait(error) or attempt == 2:
                        raise
                    self._s.rollback()
                    logger.warning(
                        kv(event="role_tables_rebind_retry", attempt=attempt + 1)
                    )
                    time.sleep(0.2 * (attempt + 1))
            if last_error is not None:
                raise last_error
            return []
        finally:
            release_rebind_lock(self._s, token)

    def _rebind_synced_roles_locked(self, *, commit_each: bool = False) -> Sequence[str]:
        rebound = []
        roles = [
            row
            for row in self._s.execute(
                select(ExtSyncObject).where(ExtSyncObject.object_type == "role")
            ).scalars()
        ]
        for row in roles:
            if not row.external_id:
                continue
            try:
                spec = json.loads(row.spec_json or "{}")
            except json.JSONDecodeError:
                continue
            if not isinstance(spec, dict):
                continue
            role = self._s.get(Role, row.external_id)
            if role is None:
                continue
            if self._role_bindings_current(role, spec):
                rebound.append(role.id)
                continue
            self._bind_role_tables(role, spec, missing_ok=True)
            rebound.append(role.id)
            if commit_each:
                self._s.commit()
        filters = list(
            self._s.execute(
                select(ExtSyncObject).where(ExtSyncObject.object_type == "row_filter")
            ).scalars()
        )
        for row in filters:
            try:
                spec = json.loads(row.spec_json or "{}")
            except json.JSONDecodeError:
                continue
            if not isinstance(spec, dict):
                continue
            try:
                role_id = self._external_id("role", str(spec.get("role", "")), "role")
            except ExtSyncError:
                continue
            if self._row_filters_current(role_id, spec):
                continue
            self._write_row_filters(role_id, spec, missing_ok=True)
            if commit_each:
                self._s.commit()
        if rebound:
            logger.info(kv(event="role_tables_rebound", roles=len(rebound)))
        return rebound

    def _put_role(self, name: str, spec: dict[str, Any], existing: ExtSyncObject | None) -> str:
        role = self._s.execute(select(Role).where(Role.name == name)).scalar_one_or_none()
        if role is None:
            description = str(spec.get("profileName") or "")[:MAX_DESCRIPTION]
            role = Role(name=name, description=description, status="active")
            self._s.add(role)
            self._s.flush()
        role.status = "active"
        self._bind_role_tables(role, spec, missing_ok=False)
        return role.id

    def _role_bindings_current(self, role: Role, spec: dict[str, Any]) -> bool:
        """True when the stored grant already matches this spec and the live catalog."""

        operations = dict(spec.get("operations") or {})
        if spec.get("disclosure") and "disclosure" not in operations:
            operations["disclosure"] = spec["disclosure"]
        spec_row = self._s.get(ExtRoleSpec, role.id)
        if spec_row is None:
            return False
        if _json_obj(spec_row.operations_json) != operations:
            return False
        if _json_obj(spec_row.limits_json) != dict(spec.get("limits") or {}):
            return False
        desired: dict[str, dict[str, Any]] = {}
        indexes: dict[str, dict[str, Resource | None]] = {}
        for table in list(spec.get("tables") or []):
            datasource_name = str(table["datasource"])
            index = indexes.get(datasource_name)
            if index is None:
                try:
                    index = self._resource_index(datasource_name)
                except ExtSyncError:
                    return False
                indexes[datasource_name] = index
            from adg_ext.identity import resource_path, stored_catalog

            key = resource_path(
                stored_catalog(table.get("catalog")),
                str(table["database"]),
                str(table["table"]),
            )
            resource = index.get(key)
            if resource is None:
                continue
            allow = sorted({str(c) for c in table.get("allow") or []})
            deny = sorted({str(c) for c in table.get("deny") or []})
            mask = {str(k): str(v) for k, v in (table.get("mask") or {}).items()}
            desired[resource.id] = {"allow": allow, "deny": deny, "mask": mask}
        current_rows = list(
            self._s.execute(select(ExtRoleTable).where(ExtRoleTable.role_id == role.id)).scalars()
        )
        if {row.resource_id for row in current_rows} != set(desired):
            return False
        for row in current_rows:
            wanted = desired[row.resource_id]
            if _json_list(row.allow_json) != wanted["allow"]:
                return False
            if _json_list(row.deny_json) != wanted["deny"]:
                return False
            if _json_obj(row.mask_json) != wanted["mask"]:
                return False
        policy_ids = {
            row.resource_id
            for row in self._s.execute(
                select(ResourcePolicy).where(
                    ResourcePolicy.subject_type == "role",
                    ResourcePolicy.subject_id == role.id,
                    ResourcePolicy.effect == "allow",
                    ResourcePolicy.action == "read",
                )
            ).scalars()
            if row.resource_id
        }
        if policy_ids != set(desired):
            return False
        expected_masks = {
            (resource_id, column, _MASK_STRATEGIES[method][0])
            for resource_id, wanted in desired.items()
            for column, method in dict(wanted["mask"]).items()
            if method in _MASK_STRATEGIES
        }
        current_masks = {
            (row.resource_id, row.field_name, row.strategy)
            for row in self._s.execute(
                select(MaskingPolicy).where(
                    MaskingPolicy.subject_type == "role",
                    MaskingPolicy.subject_id == role.id,
                )
            ).scalars()
        }
        return current_masks == expected_masks

    def _row_filters_current(self, role_id: str, spec: dict[str, Any]) -> bool:
        desired: dict[str, str] = {}
        for item in spec.get("filters") or []:
            from adg_ext.identity import stored_catalog

            catalog = stored_catalog(item.get("catalog"))
            database = str(item["database"])
            if catalog:
                database = f"{catalog}.{database}"
            try:
                resource = self._resource_for(str(item["datasource"]), database, str(item["table"]))
            except ExtSyncError:
                continue
            desired[resource.id] = str(item["where"])
        current = {
            row.resource_id: row.where_text
            for row in self._s.execute(
                select(ExtRowFilterPolicy).where(ExtRowFilterPolicy.role_id == role_id)
            ).scalars()
        }
        return current == desired

    def _bind_role_tables(self, role: Role, spec: dict[str, Any], *, missing_ok: bool) -> None:
        self._clear_role(role.id)
        operations = dict(spec.get("operations") or {})
        if spec.get("disclosure") and "disclosure" not in operations:
            operations["disclosure"] = spec["disclosure"]
        spec_row = ExtRoleSpec(
            role_id=role.id,
            operations_json=json.dumps(operations, separators=(",", ":")),
            limits_json=json.dumps(spec.get("limits") or {}, separators=(",", ":")),
        )
        self._s.add(spec_row)
        tables = list(spec.get("tables") or [])
        indexes: dict[str, dict[str, Resource | None]] = {}
        resolved = []
        for table in tables:
            datasource_name = str(table["datasource"])
            index = indexes.get(datasource_name)
            if index is None:
                try:
                    index = self._resource_index(datasource_name)
                except ExtSyncError:
                    if missing_ok:
                        continue
                    raise
                indexes[datasource_name] = index
            from adg_ext.identity import resource_path, stored_catalog

            key = resource_path(
                stored_catalog(table.get("catalog")),
                str(table["database"]),
                str(table["table"]),
            )
            resource = index.get(key)
            if resource is None:
                if missing_ok:
                    logger.warning(
                        kv(
                            event="role_table_unbound",
                            role=role.name,
                            table=key,
                            datasource=datasource_name,
                        )
                    )
                    continue
                raise ExtSyncError(409, f"table {key} not found in {datasource_name}")
            resolved.append((table, resource))
        field_names = self._field_names([resource.id for _, resource in resolved])
        for table, resource in resolved:
            allow = sorted({str(c) for c in table.get("allow") or []})
            deny = sorted({str(c) for c in table.get("deny") or []})
            mask: dict[str, str] = {str(k): str(v) for k, v in (table.get("mask") or {}).items()}
            self._s.add(
                ExtRoleTable(
                    role_id=role.id,
                    resource_id=resource.id,
                    allow_json=json.dumps(allow),
                    deny_json=json.dumps(deny),
                    mask_json=json.dumps(mask, sort_keys=True),
                )
            )
            self._s.add(
                ResourcePolicy(
                    subject_type="role",
                    subject_id=role.id,
                    effect="allow",
                    action="read",
                    resource_id=resource.id,
                )
            )
            known = field_names.get(resource.id, set())
            for column, method in mask.items():
                if method not in _MASK_STRATEGIES:
                    if missing_ok:
                        continue
                    raise ExtSyncError(422, f"unsupported mask method {method}")
                if column not in known:
                    if missing_ok:
                        continue
                    raise ExtSyncError(409, f"column {column} not found in {resource.path}")
                strategy, config = _MASK_STRATEGIES[method]
                self._s.add(
                    MaskingPolicy(
                        resource_id=resource.id,
                        field_name=column,
                        subject_type="role",
                        subject_id=role.id,
                        strategy=strategy,
                        config_json=json.dumps(config, separators=(",", ":")),
                    )
                )
        self._s.flush()

    def _clear_role(self, role_id: str) -> None:
        self._s.execute(delete(ExtRoleSpec).where(ExtRoleSpec.role_id == role_id))
        self._s.execute(delete(ExtRoleTable).where(ExtRoleTable.role_id == role_id))
        self._s.execute(
            delete(ResourcePolicy).where(
                ResourcePolicy.subject_type == "role", ResourcePolicy.subject_id == role_id
            )
        )
        self._s.execute(
            delete(MaskingPolicy).where(
                MaskingPolicy.subject_type == "role", MaskingPolicy.subject_id == role_id
            )
        )

    def _delete_role(self, name: str, existing: ExtSyncObject) -> None:
        role = self._s.execute(select(Role).where(Role.name == name)).scalar_one_or_none()
        if role is None:
            return
        self._clear_role(role.id)
        self._s.execute(delete(ExtRowFilterPolicy).where(ExtRowFilterPolicy.role_id == role.id))
        self._s.execute(delete(UserRole).where(UserRole.role_id == role.id))
        self._s.delete(role)

    # ---- row_filter -----------------------------------------------------------------------

    def _put_row_filter(
        self, name: str, spec: dict[str, Any], existing: ExtSyncObject | None
    ) -> str:
        role_name = str(spec.get("role", ""))
        role_id = self._external_id("role", role_name, "role")
        self._write_row_filters(role_id, spec, missing_ok=False)
        return existing.external_id if existing and existing.external_id else name

    def _write_row_filters(self, role_id: str, spec: dict[str, Any], *, missing_ok: bool) -> None:
        params = [
            ParamSpec(
                str(p["name"]),
                str(p["type"]),
                bool(p.get("required", True)),
                p.get("maxSize"),
            )
            for p in spec.get("params") or []
        ]
        self._s.execute(delete(ExtRowFilterPolicy).where(ExtRowFilterPolicy.role_id == role_id))
        for f in spec.get("filters") or []:
            from adg_ext.identity import stored_catalog

            catalog = stored_catalog(f.get("catalog"))
            database = str(f["database"])
            if catalog:
                database = f"{catalog}.{database}"
            try:
                resource = self._resource_for(str(f["datasource"]), database, str(f["table"]))
            except ExtSyncError:
                if missing_ok:
                    logger.warning(
                        kv(
                            event="row_filter_unbound",
                            role=role_id,
                            table=f"{database}.{f.get('table')}",
                            datasource=str(f.get("datasource") or ""),
                        )
                    )
                    continue
                raise
            datasource = self._s.get(Datasource, resource.datasource_id)
            dialect = dialect_for(datasource.type if datasource else "")
            try:
                compile_template(str(f["where"]), params, dialect=dialect)
            except Exception as error:
                reason = getattr(error, "reason", "row_filter_template_invalid")
                raise ExtSyncError(
                    422, f"row filter on {resource.path} rejected: {reason}"
                ) from error
            self._s.add(
                ExtRowFilterPolicy(
                    role_id=role_id,
                    resource_id=resource.id,
                    where_text=str(f["where"]),
                    params_json=json.dumps(
                        [
                            {
                                "name": p.name,
                                "type": p.type,
                                "required": p.required,
                                "maxSize": p.max_size,
                            }
                            for p in params
                        ]
                    ),
                )
            )
        self._s.flush()

    def _delete_row_filter(self, name: str, existing: ExtSyncObject) -> None:
        try:
            spec = json.loads(existing.spec_json)
            role = self._find("role", str(spec.get("role", "")))
        except ValueError:
            return
        if role is not None and role.external_id:
            self._s.execute(
                delete(ExtRowFilterPolicy).where(ExtRowFilterPolicy.role_id == role.external_id)
            )

    # ---- user -----------------------------------------------------------------------------

    def _put_user(self, name: str, spec: dict[str, Any], existing: ExtSyncObject | None) -> str:
        role_id = self._external_id("role", str(spec.get("role", "")), "role")
        user = self._s.execute(select(User).where(User.external_ref == name)).scalar_one_or_none()
        if user is None:
            display = str(spec.get("principalName") or name)[:MAX_IDENT]  # cosmetic: users.name
            user = User(name=display, external_ref=name)
            self._s.add(user)
        elif user.status != "active":
            # a deleted (disabled) grant stays dead until the tombstone is lifted explicitly
            raise ExtSyncError(409, "user_revoked")
        user.status = "active"
        self._s.flush()
        self._s.execute(delete(UserRole).where(UserRole.user_id == user.id))
        self._s.add(UserRole(user_id=user.id, role_id=role_id))
        attribute = self._s.get(ExtUserAttribute, user.id)
        params = json.dumps(spec.get("params") or {}, separators=(",", ":"), sort_keys=True)
        limits = json.dumps(spec.get("limits") or {}, separators=(",", ":"), sort_keys=True)
        audience = _audience_json(spec)
        if attribute is None:
            self._s.add(
                ExtUserAttribute(
                    user_id=user.id,
                    params_json=params,
                    limits_json=limits,
                    audience_json=audience,
                )
            )
        else:
            attribute.params_json = params
            attribute.limits_json = limits
            attribute.audience_json = audience
        self._s.flush()
        return user.id

    def _delete_user(self, name: str, existing: ExtSyncObject) -> None:
        user = self._s.execute(select(User).where(User.external_ref == name)).scalar_one_or_none()
        if user is None:
            return
        self._s.execute(delete(UserRole).where(UserRole.user_id == user.id))
        self._s.execute(delete(ExtUserAttribute).where(ExtUserAttribute.user_id == user.id))
        user.status = "disabled"
        for key in self._s.execute(select(ApiKey).where(ApiKey.user_id == user.id)).scalars():
            key.status = "revoked"

    # ---- credential -----------------------------------------------------------------------

    def _put_credential(
        self, name: str, spec: dict[str, Any], existing: ExtSyncObject | None
    ) -> str:
        user_name = str(spec.get("user", ""))
        user_id = self._external_id("user", user_name, "user")
        key_hash = str(spec.get("keyHash", ""))
        expires_at = _ms(spec.get("expiresAt"))
        record = (
            self._s.get(ApiKey, existing.external_id) if existing and existing.external_id else None
        )
        if record is not None and record.status != "active":
            # revoked (credential or user deleted, or revoked on the executor): never revive it
            raise ExtSyncError(409, "credential_revoked")
        clash = self._s.execute(
            select(ApiKey).where(ApiKey.key_hash == key_hash)
        ).scalar_one_or_none()
        if clash is not None and (record is None or clash.id != record.id):
            # the hash belongs to another key; a revoked one is the replay of a revoked credential
            raise ExtSyncError(
                409, "credential_revoked" if clash.status != "active" else "key_hash_conflict"
            )
        try:
            if record is None:
                record, _ = create_api_key(
                    self._s,
                    name=name,
                    scopes=["runtime"],
                    expires_at=expires_at,
                    user_id=user_id,
                    key_hash=key_hash,
                )
            else:
                if len(key_hash) != 64:
                    raise ValueError("key_hash must be a SHA-256 hex digest")
                record.key_hash = key_hash
                record.user_id = user_id
                record.status = "active"
                record.expires_at = expires_at
        except ValueError as error:
            raise ExtSyncError(422, str(error)) from error
        except IntegrityError as error:  # lost a race on the unique key hash
            raise ExtSyncError(409, "key_hash_conflict") from error
        self._s.flush()
        return record.id

    def _delete_credential(self, name: str, existing: ExtSyncObject) -> None:
        record = self._s.get(ApiKey, existing.external_id) if existing.external_id else None
        if record is not None:
            record.status = "revoked"

    def _put_person_scope(
        self, name: str, spec: dict[str, Any], existing: ExtSyncObject | None
    ) -> str:
        from adg_ext.disclosure import remember

        dimension = str(spec.get("dimensionId") or "")
        open_id = str(spec.get("openId") or "")
        values = [item for item in (spec.get("values") or []) if isinstance(item, str) and item]
        tables = spec.get("tables")
        if dimension and open_id and isinstance(tables, list) and tables:
            from adg_ext.disclosure import remember_tables

            remember_tables(dimension, open_id, tables, _scope_at(spec))
        elif dimension and open_id and values:
            remember(dimension, open_id, values, _scope_at(spec))
        return name

    def _delete_person_scope(self, name: str, existing: ExtSyncObject) -> None:
        from adg_ext.disclosure import forget

        spec = json.loads(existing.spec_json or "{}")
        if isinstance(spec, dict):
            forget(
                str(spec.get("dimensionId") or ""),
                str(spec.get("openId") or ""),
                _scope_at(spec),
            )


def _audience_json(spec: dict[str, Any]) -> str | None:
    """Store listed or directory audience. Any other shape clears it."""

    audience = spec.get("audience")
    if not isinstance(audience, dict):
        return None
    if audience.get("mode") == "directory":
        return json.dumps({"mode": "directory"}, separators=(",", ":"))
    if audience.get("mode") != "listed":
        return None
    raw = audience.get("openIds")
    ids = [item for item in raw if isinstance(item, str)] if isinstance(raw, list) else []
    return json.dumps({"mode": "listed", "openIds": ids}, separators=(",", ":"))


def _older_than_stored(existing: ExtSyncObject | None, spec: dict[str, Any]) -> bool:
    """An older snapshot must not roll a per-table scope back into one shared list."""

    if existing is None or not existing.spec_json:
        return False
    try:
        current = json.loads(existing.spec_json)
    except json.JSONDecodeError:
        return False
    if not isinstance(current, dict):
        return False
    return _scope_at(current) > _scope_at(spec)


def _scope_at(spec: dict[str, Any]) -> int:
    try:
        return int(spec.get("updatedAt") or 0)
    except (TypeError, ValueError):
        return 0
