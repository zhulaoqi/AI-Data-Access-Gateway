"""Catalog-aware table identity.

Empty catalog means no catalog layer, or StarRocks ``default_catalog``. Default-catalog
paths stay ``database.table`` so existing scans, grants and SQL keep working. External
catalogs use ``catalog.database.table``.
"""

from __future__ import annotations

STARROCKS_DEFAULT = "default_catalog"


def stored_catalog(catalog: str | None) -> str:
    if catalog is None:
        return ""
    trimmed = str(catalog).strip()
    if not trimmed or trimmed.lower() == STARROCKS_DEFAULT:
        return ""
    return trimmed


def is_default_catalog(catalog: str | None) -> bool:
    return stored_catalog(catalog) == ""


def resource_path(catalog: str | None, database: str, table: str) -> str:
    stored = stored_catalog(catalog)
    if not stored:
        return f"{database}.{table}"
    return f"{stored}.{database}.{table}"


def split_table_ref(
    catalog: str | None, database: str | None, table: str
) -> tuple[str, str | None, str]:
    """Normalize a parsed table reference.

    ``default_catalog.db.table`` becomes the same identity as ``db.table``.
    """

    stored = stored_catalog(catalog)
    if stored:
        return stored, database, table
    return "", database, table


def path_from_parts(catalog: str | None, database: str | None, table: str) -> str:
    stored, db, name = split_table_ref(catalog, database, table)
    if db:
        return resource_path(stored, db, name)
    return name


def normalize_sql_path(path: str) -> str:
    """Drop a leading ``default_catalog`` so old two-part identity stays stable."""

    parts = [p for p in path.split(".") if p]
    if len(parts) >= 3 and parts[0].lower() == STARROCKS_DEFAULT:
        return ".".join(parts[1:])
    return ".".join(parts)


def path_visible_in_session(path: str, database: str | None) -> bool:
    """Whether a granted table stays in scope for the JDBC session database.

    Default-catalog tables are ``database.table`` and stay limited to the selected
    schema. External catalog tables are ``catalog.database.table`` and remain
    queryable by three-part name while the session sits on a default-catalog
    database such as ``info``. Selecting ``catalog.database`` keeps only that
    external database. An empty session keeps the whole grant.
    """

    selected = (database or "").strip().lower()
    if not selected:
        return True
    stored = normalize_sql_path(path).lower()
    if not stored:
        return False
    if stored.startswith(selected + "."):
        return True
    return "." not in selected and stored.count(".") >= 2


def sql_matches_resource(
    sql_path: str, resource_path: str, catalog_prefixes: set[str] | None = None
) -> bool:
    """Whether a SQL table path names this scanned resource.

    Unqualified and two-part SQL keep the old suffix match. Two-part SQL does not
    bind ``catalog.db.table`` when ``catalog`` is an external catalog.
    """

    sql = normalize_sql_path(sql_path).lower()
    resource = normalize_sql_path(resource_path).lower()
    if not sql or not resource:
        return False
    if resource == sql:
        return True
    if not resource.endswith("." + sql):
        return False
    leftover = resource[: -(len(sql) + 1)]
    prefixes = {p.lower() for p in (catalog_prefixes or set())}
    return leftover.split(".")[0] not in prefixes
