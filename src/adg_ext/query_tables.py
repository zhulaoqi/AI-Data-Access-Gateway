"""Resolve the tables one statement actually names."""

from __future__ import annotations

from typing import Any

import sqlglot
from sqlglot import exp
from sqlglot.optimizer.scope import traverse_scope


def sql_table_paths(sql: str, dialect: str | None) -> list[str] | None:
    """Physical table paths in ``sql``, or ``None`` when the statement cannot be parsed."""

    try:
        statements = [item for item in sqlglot.parse(sql, read=dialect) if item is not None]
    except sqlglot.errors.SqlglotError:
        return None
    if len(statements) != 1:
        return None
    statement = statements[0]
    if not isinstance(statement, exp.Expression):
        return None
    paths: set[str] = set()
    for scope in traverse_scope(statement):
        for table in scope.tables:
            source = scope.sources.get(table.alias_or_name)
            if not isinstance(source, exp.Table):
                continue
            catalog = str(table.catalog) if table.catalog else ""
            if catalog.lower() == "default_catalog":
                catalog = ""
            path = ".".join(part for part in (catalog, table.db, table.name) if part)
            if path:
                paths.add(path)
    return sorted(paths)


def workset_resource_ids(
    matched: list[dict[str, Any]], allowed_ids: set[str]
) -> list[str]:
    """Keep catalog hits that this grant is allowed to read, in catalog order."""

    found: list[str] = []
    seen: set[str] = set()
    for row in matched:
        resource_id = str(row.get("id") or "")
        if not resource_id or resource_id not in allowed_ids or resource_id in seen:
            continue
        seen.add(resource_id)
        found.append(resource_id)
    return found
