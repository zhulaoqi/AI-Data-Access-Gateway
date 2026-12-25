"""Background catalog scans.

The remote database is read with no control-plane connection checked out. Each database is then
committed on its own. ``PUT .../datasource_account`` writes the connection and returns. The
management service can hand over a catalog it already scanned; otherwise a background scan fills
the directory. ``GET .../rescan`` reports whether that catalog is ready. Accounts that share the
same live catalog receive one snapshot.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from adg.app.log_config import kv
from adg.connectors.errors import ConnectorDependencyError, ConnectorOperationError
from adg.connectors.registry import ConnectorRegistry
from adg.control_plane.services.metadata_scan_service import CatalogGone, persist_snapshot
from adg.runtime_cache import refresh_catalog, refresh_subject_policies
from adg_ext.context import refresh_role
from adg_ext.models import ExtSyncObject
from adg_ext.sync import (
    ExtSyncError,
    SyncService,
    fit_snapshot,
)

logger = logging.getLogger(__name__)

_STALE_SECONDS = 2 * 60 * 60


class ScanSuperseded(Exception):
    """This worker lost the single-flight slot to a newer scan."""


@dataclass
class _Job:
    generation: int
    status: str
    pending: bool
    database: str | None
    databases_done: int
    databases_total: int
    resources: int
    fields: int
    error: str | None
    updated_at: float
    members: set[str] = field(default_factory=set)
    snapshot: dict[str, Any] | None = None
    applied: set[str] = field(default_factory=set)


class CatalogJobs:
    """One running scan per live catalog. Accounts that share it wait for the same result."""

    def __init__(self, session_factory: sessionmaker[Session], registry: ConnectorRegistry) -> None:
        self._factory = session_factory
        self._registry = registry
        self._lock = threading.Lock()
        self._jobs: dict[str, _Job] = {}
        self._running: set[str] = set()
        self._names: dict[str, str] = {}

    def kick(self, name: str) -> dict[str, object]:
        fingerprint = self._fingerprint_of(name)
        with self._lock:
            self._expire(fingerprint)
            self._names[name] = fingerprint
            job = self._jobs.get(fingerprint)
            if fingerprint in self._running and job is not None:
                if name in job.members:
                    job.pending = True
                job.members.add(name)
                job.updated_at = time.time()
                return _view(job)
            if (
                job is not None
                and job.status == "completed"
                and job.snapshot is not None
                and name not in job.applied
            ):
                snapshot = job.snapshot
                members = set(job.members)
                members.add(name)
            else:
                snapshot = None
                members = {name} if job is None else set(job.members) | {name}
            generation = 1 if job is None else job.generation + 1
            job = _Job(
                generation=generation,
                status="queued",
                pending=False,
                database=None,
                databases_done=0,
                databases_total=0,
                resources=0,
                fields=0,
                error=None,
                updated_at=time.time(),
                members=members,
                snapshot=snapshot,
                applied=set() if snapshot is None or job is None else set(job.applied),
            )
            self._jobs[fingerprint] = job
            self._running.add(fingerprint)
            threading.Thread(
                target=self._run,
                args=(fingerprint, generation),
                name=f"catalog-scan-{fingerprint[:12]}",
                daemon=True,
            ).start()
            return _view(job)

    def accept(self, name: str, snapshot: dict[str, Any]) -> dict[str, object]:
        """Apply a catalog the management service already scanned. Do not read StarRocks again."""

        fitted = fit_snapshot(snapshot, name)
        fingerprint = self._fingerprint_of(name)
        with self._lock:
            self._expire(fingerprint)
            self._names[name] = fingerprint
            job = self._jobs.get(fingerprint)
            generation = 1 if job is None else job.generation + 1
            members = {name} if job is None else set(job.members) | {name}
            job = _Job(
                generation=generation,
                status="queued",
                pending=False,
                database=None,
                databases_done=0,
                databases_total=0,
                resources=0,
                fields=0,
                error=None,
                updated_at=time.time(),
                members=members,
                snapshot=fitted,
                applied=set(),
            )
            self._jobs[fingerprint] = job
            self._running.add(fingerprint)
            threading.Thread(
                target=self._run,
                args=(fingerprint, generation),
                name=f"catalog-apply-{fingerprint[:12]}",
                daemon=True,
            ).start()
            return _view(job)

    def get(self, name: str) -> dict[str, object] | None:
        fingerprint = self._names.get(name)
        if fingerprint is None:
            try:
                fingerprint = self._fingerprint_of(name)
            except ExtSyncError:
                return None
            with self._lock:
                self._names[name] = fingerprint
        with self._lock:
            self._expire(fingerprint)
            job = self._jobs.get(fingerprint)
            if job is None:
                return None
            if name not in job.members and name not in job.applied:
                return None
            return _view(job)

    def _fingerprint_of(self, name: str) -> str:
        with self._factory() as session:
            service = SyncService(session, self._registry)
            datasource = service._datasource_for(service._find("datasource_account", name))
            if datasource is None:
                raise ExtSyncError(404, f"datasource_account {name} has not been synced")
            return catalog_fingerprint(datasource.type, datasource.config())

    def _expire(self, fingerprint: str) -> None:
        job = self._jobs.get(fingerprint)
        if job is None or fingerprint not in self._running:
            return
        if time.time() - job.updated_at <= _STALE_SECONDS:
            return
        job.generation += 1
        job.status = "failed"
        job.error = "scan timed out"
        job.updated_at = time.time()
        self._running.discard(fingerprint)

    def _owns(self, fingerprint: str, generation: int) -> bool:
        with self._lock:
            job = self._jobs.get(fingerprint)
            return job is not None and job.generation == generation and fingerprint in self._running

    def _run(self, fingerprint: str, generation: int) -> None:
        while self._owns(fingerprint, generation):
            try:
                with self._lock:
                    job = self._jobs[fingerprint]
                    job.pending = False
                    job.status = "reading"
                    job.error = None
                    job.database = None
                    job.databases_done = 0
                    job.databases_total = 0
                    job.updated_at = time.time()
                    reuse = job.snapshot
                if reuse is not None:
                    self._apply(fingerprint, generation, reuse)
                else:
                    self._execute(fingerprint, generation)
            except ScanSuperseded:
                return
            except Exception as error:
                logger.warning(
                    kv(
                        event="catalog_scan_failed",
                        datasource=fingerprint[:12],
                        error=type(error).__name__,
                    )
                )
                with self._lock:
                    current = self._jobs.get(fingerprint)
                    if current is None or current.generation != generation:
                        return
                    if current.pending:
                        current.snapshot = None
                        current.applied.clear()
                        continue
                    current.status = "failed"
                    current.error = "cannot scan datasource"
                    current.updated_at = time.time()
                    self._running.discard(fingerprint)
                    return
            else:
                with self._lock:
                    current = self._jobs.get(fingerprint)
                    if current is None or current.generation != generation:
                        return
                    if current.pending:
                        current.snapshot = None
                        current.applied.clear()
                        continue
                    current.status = "completed"
                    current.database = None
                    current.updated_at = time.time()
                    self._running.discard(fingerprint)
                    return

    def _execute(self, fingerprint: str, generation: int) -> None:
        started = time.perf_counter()
        source_name, config, connector_type = self._scan_source(fingerprint)
        connector = self._registry.create(connector_type)
        try:
            snapshot = fit_snapshot(connector.scan_metadata(config), source_name)
        except (ConnectorDependencyError, ConnectorOperationError):
            raise
        with self._lock:
            job = self._jobs.get(fingerprint)
            if job is not None and job.generation == generation:
                job.snapshot = snapshot
        self._apply(fingerprint, generation, snapshot)
        logger.info(
            kv(
                event="catalog_scanned",
                datasource=source_name,
                engine=connector_type,
                ms=int((time.perf_counter() - started) * 1000),
            )
        )

    def _scan_source(self, fingerprint: str) -> tuple[str, dict[str, object], str]:
        with self._lock:
            job = self._jobs[fingerprint]
            names = list(job.members)
        last_error: ExtSyncError | None = None
        for name in names:
            try:
                with self._factory() as session:
                    service = SyncService(session, self._registry)
                    datasource = service._datasource_for(service._find("datasource_account", name))
                    if datasource is None:
                        continue
                    if catalog_fingerprint(datasource.type, datasource.config()) != fingerprint:
                        continue
                    return name, datasource.config(), datasource.type
            except ExtSyncError as error:
                last_error = error
        if last_error is not None:
            raise last_error
        raise ExtSyncError(404, "datasource_account has not been synced")

    def _apply(self, fingerprint: str, generation: int, snapshot: dict[str, Any]) -> None:
        targets = self._targets(fingerprint)
        databases = snapshot.get("databases") or []
        catalogs = snapshot.get("catalogs") or []
        total = (len(databases) if isinstance(databases, list) else 0) + (
            len(catalogs) if isinstance(catalogs, list) else 0
        )
        last_counts = {"resources": 0, "fields": 0}

        def progress(index: int, count: int, database: str) -> None:
            if not self._owns(fingerprint, generation):
                raise ScanSuperseded()
            with self._lock:
                job = self._jobs[fingerprint]
                job.status = "writing"
                job.database = database
                job.databases_done = index
                job.databases_total = count
                job.updated_at = time.time()

        for name, datasource_id in targets:
            with self._lock:
                job = self._jobs.get(fingerprint)
                if job is None or job.generation != generation:
                    raise ScanSuperseded()
                if name in job.applied:
                    continue
            try:
                counts = persist_snapshot(self._factory, datasource_id, snapshot, progress)
            except CatalogGone:
                logger.info(kv(event="catalog_scan_skipped", datasource=name, reason="deleted"))
                continue
            with self._factory() as session:
                role_ids = SyncService(session, self._registry).rebind_synced_roles(
                    commit_each=True
                )
                session.commit()
                refresh_catalog(session, datasource_id)
                for role_id in role_ids:
                    refresh_subject_policies(session, "role", role_id)
                    refresh_role(session, role_id)
            last_counts = {
                "resources": int(counts["resources"]),
                "fields": int(counts["fields"]),
            }
            with self._lock:
                job = self._jobs.get(fingerprint)
                if job is not None and job.generation == generation:
                    job.applied.add(name)
                    job.members.add(name)
                    job.resources = last_counts["resources"]
                    job.fields = last_counts["fields"]
                    job.databases_done = total
                    job.databases_total = total
                    job.updated_at = time.time()
            logger.info(
                kv(
                    event="catalog_applied",
                    datasource=name,
                    resources=last_counts["resources"],
                    fields=last_counts["fields"],
                )
            )

    def _targets(self, fingerprint: str) -> list[tuple[str, str]]:
        with self._lock:
            job = self._jobs[fingerprint]
            members = set(job.members)
        found: dict[str, str] = {}
        with self._factory() as session:
            service = SyncService(session, self._registry)
            rows = session.execute(
                select(ExtSyncObject).where(ExtSyncObject.object_type == "datasource_account")
            ).scalars()
            for row in rows:
                datasource = service._datasource_for(row)
                if datasource is None:
                    continue
                if catalog_fingerprint(datasource.type, datasource.config()) != fingerprint:
                    continue
                found[row.name] = datasource.id
                members.add(row.name)
        with self._lock:
            current = self._jobs.get(fingerprint)
            if current is not None:
                current.members.update(members)
        return [(name, found[name]) for name in sorted(found)]

    def _expire_name(self, name: str) -> None:
        fingerprint = self._names.get(name)
        if fingerprint is not None:
            self._expire(fingerprint)


def catalog_fingerprint(connector_type: str, config: dict[str, object]) -> str:
    """Identify one live catalog. Capacity and labels do not change what is scanned."""

    databases = config.get("databases")
    if isinstance(databases, list):
        pinned: object = sorted(str(item) for item in databases)
    else:
        pinned = databases
    payload = {
        "type": connector_type,
        "host": str(config.get("host") or ""),
        "port": str(config.get("port") or ""),
        "username": str(config.get("username") or ""),
        "password": str(config.get("password") or ""),
        "database": str(config.get("database") or ""),
        "databases": pinned,
        "sslmode": str(config.get("sslmode") or ""),
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(raw.encode()).hexdigest()


def _view(job: _Job) -> dict[str, object]:
    body: dict[str, object] = {
        "status": job.status,
        "pending": job.pending,
        "databasesDone": job.databases_done,
        "databasesTotal": job.databases_total,
        "resources": job.resources,
        "fields": job.fields,
    }
    if job.database is not None:
        body["database"] = job.database
    if job.error is not None:
        body["error"] = job.error
    return body
