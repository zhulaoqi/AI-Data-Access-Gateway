"""Result-column types reported by the database driver.

MySQL, Doris and PostgreSQL share one SQLAlchemy path. ``result.keys()`` has names
only, and the three drivers do not use the same type codes, so the caller passes the
connector type. Anything unrecognized, mis-sized or unreadable stays ``unknown`` and
the existing catalog fallback remains responsible for it.
"""

from __future__ import annotations

from typing import Any

_MYSQL_TYPES = {
    0: "decimal",
    1: "tinyint",
    2: "smallint",
    3: "int",
    4: "float",
    5: "double",
    8: "bigint",
    9: "int",
    10: "date",
    11: "time",
    12: "datetime",
    13: "year",
    15: "varchar",
    16: "varchar",
    245: "json",
    246: "decimal",
    247: "varchar",
    248: "varchar",
    249: "varchar",
    250: "varchar",
    251: "varchar",
    252: "varchar",
    253: "varchar",
    254: "varchar",
    255: "varchar",
}
_MYSQL_NUMERIC = {"tinyint", "smallint", "int", "bigint", "decimal", "float", "double", "year"}
_UNSIGNED = 0x20

# PostgreSQL type OIDs. Arrays, ranges and enums stay unknown.
_POSTGRES_TYPES = {
    16: "boolean",
    17: "varchar",
    20: "bigint",
    21: "smallint",
    23: "int",
    25: "varchar",
    26: "bigint",
    700: "float",
    701: "double",
    1042: "varchar",
    1043: "varchar",
    1082: "date",
    1083: "time",
    1114: "datetime",
    1184: "timestamp",
    1700: "decimal",
    2950: "varchar",
    114: "json",
    3802: "json",
}


def describe_columns(result: Any, connector_type: str) -> list[dict[str, Any]]:
    """Column metadata aligned with ``result.keys()``. Failure yields all unknown."""

    try:
        names = [str(name) for name in result.keys()]
    except Exception:
        return []
    specs = _driver_specs(result, connector_type)
    return _align(names, specs)


def mysql_field_specs(fields: Any) -> list[dict[str, Any]] | None:
    """Map pymysql field packets. ``None`` means the caller should not trust the list."""

    if not fields:
        return None
    specs: list[dict[str, Any]] = []
    for field in fields:
        spec = _mysql_field(field)
        if spec is None:
            return None
        specs.append(spec)
    return specs


def postgres_description_specs(description: Any) -> list[dict[str, Any]] | None:
    """Map a DB-API description. ``None`` means the caller should not trust the list."""

    if not description:
        return None
    specs: list[dict[str, Any]] = []
    for column in description:
        spec = _postgres_column(column)
        if spec is None:
            return None
        specs.append(spec)
    return specs


def _driver_specs(result: Any, connector_type: str) -> list[dict[str, Any]] | None:
    try:
        cursor = getattr(result, "cursor", None)
        if cursor is None:
            return None
        if connector_type in {"mysql", "doris"}:
            fields = getattr(getattr(cursor, "_result", None), "fields", None)
            return mysql_field_specs(fields)
        if connector_type == "postgres":
            return postgres_description_specs(getattr(cursor, "description", None))
    except Exception:
        return None
    return None


def _align(names: list[str], specs: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    if not specs or len(specs) != len(names):
        return [{"name": name, "data_type": "unknown"} for name in names]
    columns: list[dict[str, Any]] = []
    for name, spec in zip(names, specs, strict=True):
        column: dict[str, Any] = {
            "name": name,
            "data_type": spec.get("data_type") or "unknown",
        }
        for key in ("precision", "scale", "unsigned"):
            if key in spec:
                column[key] = spec[key]
        columns.append(column)
    return columns


def _mysql_field(field: Any) -> dict[str, Any] | None:
    type_code = getattr(field, "type_code", None)
    if not isinstance(type_code, int):
        return None
    data_type = _MYSQL_TYPES.get(type_code, "unknown")
    spec: dict[str, Any] = {"data_type": data_type}
    flags = getattr(field, "flags", 0)
    if (
        isinstance(flags, int)
        and flags & _UNSIGNED
        and data_type in _MYSQL_NUMERIC
        and data_type not in {"float", "double"}
    ):
        spec["unsigned"] = True
    if data_type != "decimal":
        return spec
    scale = getattr(field, "scale", None)
    length = getattr(field, "length", None)
    if isinstance(scale, int) and 0 <= scale <= 30:
        spec["scale"] = scale
        if isinstance(length, int) and length >= scale + 2:
            precision = length - 2
            if scale <= precision <= 65:
                spec["precision"] = precision
    return spec


def _postgres_column(column: Any) -> dict[str, Any] | None:
    if isinstance(column, tuple):
        if len(column) < 2 or not isinstance(column[1], int):
            return None
        type_code = column[1]
        precision = column[4] if len(column) > 4 else None
        scale = column[5] if len(column) > 5 else None
    else:
        type_code = getattr(column, "type_code", None)
        if not isinstance(type_code, int):
            return None
        precision = getattr(column, "precision", None)
        scale = getattr(column, "scale", None)
    spec: dict[str, Any] = {"data_type": _POSTGRES_TYPES.get(type_code, "unknown")}
    if spec["data_type"] != "decimal":
        return spec
    if isinstance(precision, int) and 1 <= precision <= 65:
        spec["precision"] = precision
    if isinstance(scale, int) and 0 <= scale <= 30:
        spec["scale"] = scale
        if "precision" in spec and spec["precision"] < scale:
            spec.pop("precision")
    return spec
