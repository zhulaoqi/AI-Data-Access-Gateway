import socket

import pytest
from pytest import MonkeyPatch

from adg.connectors.doris import adapter
from adg.connectors.doris.adapter import DorisConnector
from adg.connectors.errors import ConnectorOperationError


@pytest.fixture(autouse=True)
def resolve_test_database_host(monkeypatch: MonkeyPatch) -> None:
    """Keep connector unit tests independent from workstation DNS."""

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("203.0.113.8", 0))
        ],
    )


class FakeResult:
    def __init__(self, rows: list[dict[str, object]]) -> None:
        self._rows = rows

    def mappings(self) -> "FakeResult":
        return self

    def all(self) -> list[dict[str, object]]:
        return self._rows


class FakeConnection:
    def __init__(self) -> None:
        self.statements: list[tuple[str, dict[str, object] | None]] = []
        self.external_catalogs = False
        self.external_information_schema = True

    def __enter__(self) -> "FakeConnection":
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def execute(
        self,
        statement: object,
        parameters: dict[str, object] | None = None,
    ) -> FakeResult:
        sql = str(statement)
        self.statements.append((sql, parameters))
        if sql.strip().upper().startswith("SELECT 1 FROM") and "information_schema" in sql:
            if self.external_catalogs and not self.external_information_schema:
                raise RuntimeError("external information_schema unsupported")
            return FakeResult([{"1": 1}])
        if sql.strip().upper() == "SHOW CATALOGS":
            if self.external_catalogs:
                return FakeResult(
                    [
                        {"Catalog": "default_catalog"},
                        {"Catalog": "hive_cat"},
                        {"Catalog": "other_cat"},
                    ]
                )
            return FakeResult([{"Catalog": "default_catalog"}])
        if self.external_catalogs and "information_schema" in sql and "`hive_cat`" in sql:
            if not self.external_information_schema:
                raise RuntimeError("external information_schema unsupported")
            if "COLUMNS" in sql.upper():
                return FakeResult(
                    [
                        {
                            "TABLE_NAME": "facts",
                            "table_name": "facts",
                            "TABLE_TYPE": "BASE TABLE",
                            "COLUMN_NAME": "id",
                            "column_name": "id",
                            "COLUMN_TYPE": "bigint",
                            "DATA_TYPE": "bigint",
                            "data_type": "bigint",
                            "IS_NULLABLE": "NO",
                            "is_nullable": "NO",
                            "ORDINAL_POSITION": 1,
                            "ordinal_position": 1,
                            "COLUMN_COMMENT": "pk",
                            "column_comment": "pk",
                            "TABLE_COMMENT": "external facts",
                            "table_comment": "external facts",
                        }
                    ]
                )
            return FakeResult(
                [
                    {
                        "TABLE_NAME": "facts",
                        "table_name": "facts",
                        "TABLE_TYPE": "BASE TABLE",
                        "table_type": "BASE TABLE",
                        "TABLE_COMMENT": "external facts",
                        "table_comment": "external facts",
                    }
                ]
            )
        if self.external_catalogs and "information_schema" in sql and "`other_cat`" in sql:
            if not self.external_information_schema:
                raise RuntimeError("external information_schema unsupported")
            return FakeResult([])
        if sql.upper().startswith("SHOW DATABASES FROM"):
            return FakeResult([{"Database": "dw"}])
        if sql.upper().startswith("SHOW FULL TABLES FROM") or sql.upper().startswith(
            "SHOW TABLES FROM"
        ):
            if "`other_cat`" in sql or ".`skip`" in sql:
                return FakeResult([])
            return FakeResult([{"Tables_in_dw": "facts", "Table_type": "BASE TABLE"}])
        if sql.upper().startswith("SHOW TABLE STATUS FROM"):
            return FakeResult([{"Name": "facts", "Comment": "external facts"}])
        if sql.upper().startswith("DESC "):
            return FakeResult([{"Field": "id", "Type": "bigint", "Null": "NO", "Comment": "pk"}])
        if "information_schema.SCHEMATA" in sql:
            return FakeResult(
                [
                    {"schema_name": "analytics"},
                    {"schema_name": "warehouse"},
                ]
            )
        if "information_schema.TABLES" in sql:
            schema = str((parameters or {}).get("schema", "warehouse"))
            if schema == "analytics":
                return FakeResult(
                    [
                        {
                            "table_name": "visits",
                            "table_type": "BASE TABLE",
                            "table_comment": "Web visits.",
                        },
                    ]
                )
            return FakeResult(
                [
                    {
                        "table_name": "orders",
                        "table_type": "BASE TABLE",
                        "table_comment": "Orders imported from Doris.",
                    },
                    {
                        "table_name": "daily_sales",
                        "table_type": "VIEW",
                        "table_comment": "Daily sales rollup.",
                    },
                ]
            )
        if "information_schema.COLUMNS" in sql:
            schema = str((parameters or {}).get("schema", "warehouse"))
            if schema == "analytics":
                return FakeResult(
                    [
                        {
                            "table_name": "visits",
                            "column_name": "id",
                            "data_type": "largeint",
                            "is_nullable": "NO",
                            "ordinal_position": 1,
                            "column_comment": "visit id",
                        },
                    ]
                )
            return FakeResult(
                [
                    {
                        "table_name": "orders",
                        "column_name": "id",
                        "data_type": "largeint",
                        "is_nullable": "NO",
                        "ordinal_position": 1,
                        "column_comment": "primary key",
                    },
                    {
                        "table_name": "orders",
                        "column_name": "created_at",
                        "data_type": "datetimev2",
                        "is_nullable": "YES",
                        "ordinal_position": 2,
                        "column_comment": None,
                    },
                    {
                        "table_name": "daily_sales",
                        "column_name": "total",
                        "data_type": "decimal",
                        "is_nullable": "YES",
                        "ordinal_position": 1,
                        "column_comment": "daily total",
                    },
                ]
            )
        raise AssertionError(f"unexpected SQL: {sql}")


class FakeEngine:
    def __init__(self, connection: FakeConnection) -> None:
        self.connection = connection

    def connect(self) -> FakeConnection:
        return self.connection

    def dispose(self) -> None:
        return None


def test_doris_scan_metadata_uses_raw_information_schema(monkeypatch: MonkeyPatch) -> None:
    connection = FakeConnection()

    def fake_create_engine(url: object, **kwargs: object) -> FakeEngine:
        return FakeEngine(connection)

    monkeypatch.setattr(adapter, "create_engine", fake_create_engine, raising=False)
    monkeypatch.setattr(DorisConnector, "_require_dependency", lambda self: None)

    snapshot = DorisConnector().scan_metadata({"database": "warehouse"})

    assert snapshot == {
        "databases": [
            {
                "name": "warehouse",
                "tables": [
                    {
                        "name": "orders",
                        "kind": "table",
                        "description": "Orders imported from Doris.",
                        "columns": [
                            {
                                "name": "id",
                                "data_type": "largeint",
                                "nullable": False,
                                "ordinal_position": 1,
                                "description": "primary key",
                            },
                            {
                                "name": "created_at",
                                "data_type": "datetimev2",
                                "nullable": True,
                                "ordinal_position": 2,
                                "description": None,
                            },
                        ],
                    }
                ],
                "views": [
                    {
                        "name": "daily_sales",
                        "kind": "view",
                        "description": "Daily sales rollup.",
                        "columns": [
                            {
                                "name": "total",
                                "data_type": "decimal",
                                "nullable": True,
                                "ordinal_position": 1,
                                "description": "daily total",
                            },
                        ],
                    }
                ],
            }
        ]
    }
    assert all(
        parameters == {"schema": "warehouse"}
        for sql, parameters in connection.statements
        if "information_schema" in sql
    )


def test_doris_scan_metadata_uses_the_pinned_database_list(monkeypatch: MonkeyPatch) -> None:
    connection = FakeConnection()

    def fake_create_engine(url: object, **kwargs: object) -> FakeEngine:
        return FakeEngine(connection)

    monkeypatch.setattr(adapter, "create_engine", fake_create_engine, raising=False)
    monkeypatch.setattr(DorisConnector, "_require_dependency", lambda self: None)

    snapshot = DorisConnector().scan_metadata({"databases": ["analytics"]})

    assert [database["name"] for database in snapshot["databases"]] == ["analytics"]
    assert all("SCHEMATA" not in sql for sql, _parameters in connection.statements)


def test_doris_scan_metadata_discovers_all_accessible_databases_when_database_is_blank(
    monkeypatch: MonkeyPatch,
) -> None:
    connection = FakeConnection()

    def fake_create_engine(url: object, **kwargs: object) -> FakeEngine:
        return FakeEngine(connection)

    monkeypatch.setattr(adapter, "create_engine", fake_create_engine, raising=False)
    monkeypatch.setattr(DorisConnector, "_require_dependency", lambda self: None)

    snapshot = DorisConnector().scan_metadata({})

    assert [database["name"] for database in snapshot["databases"]] == ["analytics", "warehouse"]
    assert snapshot["databases"][0]["tables"] == [
        {
            "name": "visits",
            "kind": "table",
            "description": "Web visits.",
            "columns": [
                {
                    "name": "id",
                    "data_type": "largeint",
                    "nullable": False,
                    "ordinal_position": 1,
                    "description": "visit id",
                }
            ],
        }
    ]


def test_doris_scan_metadata_passes_mysql_wire_timeouts(monkeypatch: MonkeyPatch) -> None:
    connection = FakeConnection()
    captured_kwargs: list[dict[str, object]] = []

    class TimeoutSettingsStub:
        runtime_datasource_connect_timeout_seconds = 8
        runtime_datasource_read_timeout_seconds = 31
        runtime_datasource_write_timeout_seconds = 32
        metadata_scan_max_databases = 25
        datasource_network_allowlist = ""

    def fake_create_engine(url: object, **kwargs: object) -> FakeEngine:
        captured_kwargs.append(kwargs)
        return FakeEngine(connection)

    monkeypatch.setattr(adapter, "get_settings", lambda: TimeoutSettingsStub())
    monkeypatch.setattr(adapter, "create_engine", fake_create_engine, raising=False)
    monkeypatch.setattr(DorisConnector, "_require_dependency", lambda self: None)

    DorisConnector().scan_metadata({"host": "db.internal", "database": "warehouse"})

    assert captured_kwargs == [
        {"connect_args": {"connect_timeout": 8, "read_timeout": 240, "write_timeout": 32}}
    ]


def test_doris_scan_metadata_blocks_dangerous_network_hosts(
    monkeypatch: MonkeyPatch,
) -> None:
    class BoundarySettingsStub:
        runtime_datasource_connect_timeout_seconds = 10
        runtime_datasource_read_timeout_seconds = 120
        runtime_datasource_write_timeout_seconds = 120
        metadata_scan_max_databases = 25
        datasource_network_allowlist = ""

    monkeypatch.setattr(adapter, "get_settings", lambda: BoundarySettingsStub())
    monkeypatch.setattr(DorisConnector, "_require_dependency", lambda self: None)

    with pytest.raises(ConnectorOperationError, match="datasource_network_blocked"):
        DorisConnector().scan_metadata({"host": "169.254.169.254"})


def test_doris_scan_metadata_scans_only_pinned_external_catalog_databases(
    monkeypatch: MonkeyPatch,
) -> None:
    connection = FakeConnection()
    connection.external_catalogs = True

    def fake_create_engine(url: object, **kwargs: object) -> FakeEngine:
        return FakeEngine(connection)

    monkeypatch.setattr(adapter, "create_engine", fake_create_engine, raising=False)
    monkeypatch.setattr(DorisConnector, "_require_dependency", lambda self: None)

    snapshot = DorisConnector().scan_metadata(
        {"databases": ["analytics", "hive_cat.dw", "other_cat.skip"]}
    )

    assert [database["name"] for database in snapshot["databases"]] == ["analytics"]
    assert snapshot["catalogs"] == [
        {
            "name": "hive_cat",
            "databases": [
                {
                    "name": "dw",
                    "tables": [
                        {
                            "name": "facts",
                            "kind": "table",
                            "description": "external facts",
                            "columns": [
                                {
                                    "name": "id",
                                    "data_type": "bigint",
                                    "nullable": False,
                                    "ordinal_position": 1,
                                    "description": "pk",
                                }
                            ],
                        }
                    ],
                    "views": [],
                }
            ],
        },
        {
            "name": "other_cat",
            "databases": [
                {
                    "name": "skip",
                    "tables": [],
                    "views": [],
                }
            ],
        },
    ]
    joined = "\n".join(sql for sql, _parameters in connection.statements)
    assert "`hive_cat`.information_schema.COLUMNS" in joined
    assert "SHOW DATABASES FROM" not in joined
    assert "DESC " not in joined
    assert not any(
        "information_schema.COLUMNS" in sql and "LIMIT" in sql.upper()
        for sql, _parameters in connection.statements
    )


def test_doris_scan_metadata_falls_back_to_desc_when_external_information_schema_fails(
    monkeypatch: MonkeyPatch,
) -> None:
    connection = FakeConnection()
    connection.external_catalogs = True
    connection.external_information_schema = False

    def fake_create_engine(url: object, **kwargs: object) -> FakeEngine:
        return FakeEngine(connection)

    monkeypatch.setattr(adapter, "create_engine", fake_create_engine, raising=False)
    monkeypatch.setattr(DorisConnector, "_require_dependency", lambda self: None)

    snapshot = DorisConnector().scan_metadata({"databases": ["hive_cat.dw"]})

    assert snapshot["databases"] == []
    assert snapshot["catalogs"][0]["databases"][0]["tables"][0]["name"] == "facts"
    assert any(sql.startswith("DESC ") for sql, _parameters in connection.statements)


def test_doris_scan_metadata_falls_back_when_external_information_schema_is_empty(
    monkeypatch: MonkeyPatch,
) -> None:
    connection = FakeConnection()
    connection.external_catalogs = True

    original = connection.execute

    def execute(statement: object, parameters: dict[str, object] | None = None):
        sql = str(statement)
        if (
            "`hive_cat`" in sql
            and "information_schema" in sql
            and "SELECT 1 FROM" not in sql.upper()
        ):
            connection.statements.append((sql, parameters))
            return FakeResult([])
        return original(statement, parameters)

    connection.execute = execute  # type: ignore[method-assign]

    def fake_create_engine(url: object, **kwargs: object) -> FakeEngine:
        return FakeEngine(connection)

    monkeypatch.setattr(adapter, "create_engine", fake_create_engine, raising=False)
    monkeypatch.setattr(DorisConnector, "_require_dependency", lambda self: None)

    snapshot = DorisConnector().scan_metadata({"databases": ["hive_cat.dw"]})

    assert snapshot["catalogs"][0]["databases"][0]["tables"][0]["name"] == "facts"
    assert any(sql.startswith("DESC ") for sql, _parameters in connection.statements)


def test_doris_scan_metadata_rejects_database_discovery_over_limit(
    monkeypatch: MonkeyPatch,
) -> None:
    connection = FakeConnection()

    class ScanSettingsStub:
        runtime_datasource_connect_timeout_seconds = 10
        runtime_datasource_read_timeout_seconds = 120
        runtime_datasource_write_timeout_seconds = 120
        metadata_scan_max_databases = 1
        datasource_network_allowlist = ""

    def fake_create_engine(url: object, **kwargs: object) -> FakeEngine:
        return FakeEngine(connection)

    monkeypatch.setattr(adapter, "get_settings", lambda: ScanSettingsStub())
    monkeypatch.setattr(adapter, "create_engine", fake_create_engine, raising=False)
    monkeypatch.setattr(DorisConnector, "_require_dependency", lambda self: None)

    with pytest.raises(ConnectorOperationError, match="metadata_scan_database_limit_exceeded"):
        DorisConnector().scan_metadata({"host": "db.internal"})
