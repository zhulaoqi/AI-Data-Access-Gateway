from typing import Any

from sqlalchemy import create_engine, text

from adg.app.settings import get_settings
from adg.connectors.base import MetadataSnapshot
from adg.connectors.errors import ConnectorDependencyError, ConnectorOperationError
from adg.connectors.relational import RelationalConnector, pinned_scan_databases


class DorisConnector(RelationalConnector):
    """Doris connector that reuses the MySQL wire-protocol driver path."""

    connector_type = "doris"
    sqlalchemy_drivername = "mysql+pymysql"
    dependency_name = "pymysql"
    install_extra = "doris"

    def scan_metadata(self, config: dict[str, object]) -> MetadataSnapshot:
        """Scan Doris metadata without SQLAlchemy's MySQL DDL parser."""

        self._require_dependency()
        connection_config = self._validated_connection_config(config)
        pinned = pinned_scan_databases(connection_config)
        database_name = str(connection_config.get("database", "")).strip()

        try:
            engine = create_engine(
                self._build_url(connection_config),
                connect_args=self._doris_one_shot_connect_args(),
            )
            with engine.connect() as connection:
                if pinned is not None:
                    if not pinned:
                        raise ConnectorOperationError("metadata_scan_databases_empty")
                    if len(pinned) > get_settings().metadata_scan_max_databases:
                        raise ConnectorOperationError("metadata_scan_database_limit_exceeded")
                    database_names = [name for name in pinned if "." not in name]
                    external_targets = [name for name in pinned if "." in name]
                elif database_name:
                    database_names = [database_name]
                    external_targets = []
                else:
                    database_names = self._list_database_names(connection)
                    if len(database_names) > get_settings().metadata_scan_max_databases:
                        raise ConnectorOperationError("metadata_scan_database_limit_exceeded")
                    external_targets = []
                databases = [
                    self._scan_database(connection, scanned_database_name)
                    for scanned_database_name in database_names
                ]
                catalogs = self._scan_pinned_external_catalogs(
                    connection, external_targets, connection_config
                )
        except ConnectorDependencyError:
            raise
        except ConnectorOperationError:
            raise
        except Exception as error:
            raise ConnectorOperationError(str(error)) from error

        snapshot: dict[str, object] = {"databases": databases}
        if catalogs:
            snapshot["catalogs"] = catalogs
        return snapshot

    def _doris_one_shot_connect_args(self) -> dict[str, object]:
        """Return MySQL wire-protocol timeout options for Doris scan connections."""

        settings = get_settings()
        # 大库的 information_schema 经常超过普通查询的 120 秒。扫描在后台进行，连接单独放宽。
        scan_read_timeout = max(settings.runtime_datasource_read_timeout_seconds, 240)
        return {
            "connect_timeout": settings.runtime_datasource_connect_timeout_seconds,
            "read_timeout": scan_read_timeout,
            "write_timeout": settings.runtime_datasource_write_timeout_seconds,
        }

    def _scan_pinned_external_catalogs(
        self,
        connection: Any,
        targets: list[str],
        connection_config: dict[str, object],
    ) -> list[dict[str, object]]:
        """Scan only the external ``catalog.db`` entries from the issued scan list."""

        grouped: dict[str, list[str]] = {}
        for item in targets:
            catalog_name, _, database_name = item.partition(".")
            catalog_name = catalog_name.strip()
            database_name = database_name.strip()
            if not catalog_name or not database_name or catalog_name.lower() == "default_catalog":
                continue
            grouped.setdefault(catalog_name, []).append(database_name)
        catalogs: list[dict[str, object]] = []
        for catalog_name, database_names in grouped.items():
            scanned = []
            failures = 0
            # JDBC / Hive 等外部 catalog 的 information_schema 经常空结果或卡住。先用短超时探测，
            # 不可用就整库走 SHOW / DESC，避免先空等扫描连接的 240 秒再逐表 DESC。
            use_information_schema = self._external_information_schema_ready(
                connection_config, catalog_name
            )
            for database_name in database_names:
                if failures >= 2:
                    break
                try:
                    scanned.append(
                        self._scan_catalog_database(
                            connection,
                            catalog_name,
                            database_name,
                            use_information_schema=use_information_schema,
                        )
                    )
                    failures = 0
                except Exception:
                    failures += 1
            catalogs.append({"name": catalog_name, "databases": scanned})
        return catalogs

    def _external_information_schema_ready(
        self, connection_config: dict[str, object], catalog_name: str
    ) -> bool:
        """Return whether this catalog answers information_schema quickly."""

        catalog = self._quote_ident(catalog_name)
        probe_args = dict(self._doris_one_shot_connect_args())
        probe_args["read_timeout"] = 15
        engine = create_engine(self._build_url(connection_config), connect_args=probe_args)
        try:
            with engine.connect() as probe:
                probe.execute(
                    text(f"SELECT 1 FROM {catalog}.information_schema.tables LIMIT 1")
                ).mappings().all()
            return True
        except Exception:
            return False
        finally:
            engine.dispose()

    def _list_database_names(self, connection: Any) -> list[str]:
        """Discover user-accessible Doris databases from information_schema."""

        rows = connection.execute(
            text(
                """
                SELECT SCHEMA_NAME AS schema_name
                FROM information_schema.SCHEMATA
                WHERE SCHEMA_NAME NOT IN (
                    'information_schema',
                    'mysql',
                    'performance_schema',
                    'sys'
                )
                ORDER BY SCHEMA_NAME
                """
            )
        ).mappings().all()
        return [str(row["schema_name"]) for row in rows if str(row["schema_name"]).strip()]

    def _scan_catalog_database(
        self,
        connection: Any,
        catalog_name: str,
        database_name: str,
        *,
        use_information_schema: bool = True,
    ) -> dict[str, object]:
        """Read tables and columns from an external catalog with SHOW / DESC."""

        if use_information_schema:
            batched = self._scan_catalog_database_information_schema(
                connection, catalog_name, database_name
            )
            if batched is not None and self._catalog_snapshot_has_relations(batched):
                return batched
            # information_schema 对 JDBC catalog 经常成功但返回空表。空库用 SHOW TABLES 核对，
            # 真有表就改走逐表 DESC，避免把整库扫成空目录。
            if batched is not None and not self._catalog_database_has_tables(
                connection, catalog_name, database_name
            ):
                return batched

        qualified = f"{self._quote_ident(catalog_name)}.{self._quote_ident(database_name)}"
        try:
            relations = (
                connection.execute(text(f"SHOW FULL TABLES FROM {qualified}")).mappings().all()
            )
            full = True
        except Exception:
            relations = connection.execute(text(f"SHOW TABLES FROM {qualified}")).mappings().all()
            full = False

        comments = self._catalog_table_comments(connection, qualified)
        tables: list[dict[str, object]] = []
        views: list[dict[str, object]] = []
        for relation in relations:
            values = list(relation.values())
            relation_name = str(values[0]).strip() if values else ""
            if not relation_name:
                continue
            table_type = str(values[1]).upper() if full and len(values) > 1 else ""
            columns = self._catalog_table_columns(
                connection, catalog_name, database_name, relation_name
            )
            payload: dict[str, object] = {
                "name": relation_name,
                "kind": "view" if "VIEW" in table_type else "table",
                "description": self._normalize_comment(comments.get(relation_name)),
                "columns": columns,
            }
            if payload["kind"] == "view":
                views.append(payload)
            else:
                tables.append(payload)
        return {
            "name": database_name,
            "tables": tables,
            "views": views,
        }

    def _catalog_snapshot_has_relations(self, snapshot: dict[str, object]) -> bool:
        tables = snapshot.get("tables") or []
        views = snapshot.get("views") or []
        return bool(tables) or bool(views)

    def _catalog_database_has_tables(
        self, connection: Any, catalog_name: str, database_name: str
    ) -> bool:
        qualified = f"{self._quote_ident(catalog_name)}.{self._quote_ident(database_name)}"
        try:
            rows = connection.execute(text(f"SHOW TABLES FROM {qualified}")).mappings().all()
        except Exception:
            return True
        return any(self._first_value(row) for row in rows)

    def _scan_catalog_database_information_schema(
        self, connection: Any, catalog_name: str, database_name: str
    ) -> dict[str, object] | None:
        """Read one external database from catalog.information_schema. None means fallback."""

        catalog = self._quote_ident(catalog_name)
        try:
            relations = (
                connection.execute(
                    text(
                        f"""
                        SELECT
                            TABLE_NAME AS table_name,
                            TABLE_TYPE AS table_type,
                            TABLE_COMMENT AS table_comment
                        FROM {catalog}.information_schema.TABLES
                        WHERE TABLE_SCHEMA = :schema
                        ORDER BY TABLE_NAME
                        """
                    ),
                    {"schema": database_name},
                )
                .mappings()
                .all()
            )
            columns = (
                connection.execute(
                    text(
                        f"""
                        SELECT
                            TABLE_NAME AS table_name,
                            COLUMN_NAME AS column_name,
                            DATA_TYPE AS data_type,
                            COLUMN_TYPE AS column_type,
                            IS_NULLABLE AS is_nullable,
                            ORDINAL_POSITION AS ordinal_position,
                            COLUMN_COMMENT AS column_comment
                        FROM {catalog}.information_schema.COLUMNS
                        WHERE TABLE_SCHEMA = :schema
                        ORDER BY TABLE_NAME, ORDINAL_POSITION
                        """
                    ),
                    {"schema": database_name},
                )
                .mappings()
                .all()
            )
        except Exception:
            return None

        columns_by_relation: dict[str, list[dict[str, object]]] = {}
        for column in columns:
            relation_name = str(column["table_name"])
            columns_by_relation.setdefault(relation_name, []).append(
                {
                    "name": str(column["column_name"]),
                    "data_type": str(column.get("column_type") or column["data_type"]),
                    "nullable": str(column["is_nullable"]).upper() in {"YES", "TRUE"},
                    "ordinal_position": int(column["ordinal_position"]),
                    "description": self._normalize_comment(column["column_comment"]),
                }
            )
        tables: list[dict[str, object]] = []
        views: list[dict[str, object]] = []
        for relation in relations:
            relation_name = str(relation["table_name"])
            payload: dict[str, object] = {
                "name": relation_name,
                "kind": "view" if "VIEW" in str(relation["table_type"]).upper() else "table",
                "description": self._normalize_comment(relation["table_comment"]),
                "columns": columns_by_relation.get(relation_name, []),
            }
            if payload["kind"] == "view":
                views.append(payload)
            else:
                tables.append(payload)
        return {"name": database_name, "tables": tables, "views": views}

    def _catalog_table_columns(
        self,
        connection: Any,
        catalog_name: str,
        database_name: str,
        table_name: str,
    ) -> list[dict[str, object]]:
        """Describe one external-catalog table. DESC accepts catalog.database.table."""

        sql = (
            "DESC "
            f"{self._quote_ident(catalog_name)}."
            f"{self._quote_ident(database_name)}."
            f"{self._quote_ident(table_name)}"
        )
        rows = connection.execute(text(sql)).mappings().all()
        columns: list[dict[str, object]] = []
        for index, row in enumerate(rows, start=1):
            field = self._row_value(row, "Field", "field") or self._first_value(row)
            if not field:
                continue
            nullable = self._row_value(row, "Null", "null")
            columns.append(
                {
                    "name": field,
                    "data_type": self._row_value(row, "Type", "type"),
                    "nullable": nullable.upper() in {"YES", "TRUE"},
                    "ordinal_position": index,
                    "description": self._normalize_comment(
                        self._row_value(row, "Comment", "comment")
                    ),
                }
            )
        return columns

    def _catalog_table_comments(
        self, connection: Any, qualified_database: str
    ) -> dict[str, str]:
        """Read table comments when the external catalog supports TABLE STATUS."""

        try:
            rows = (
                connection.execute(text(f"SHOW TABLE STATUS FROM {qualified_database}"))
                .mappings()
                .all()
            )
        except Exception:
            return {}
        comments: dict[str, str] = {}
        for row in rows:
            name = self._row_value(row, "Name", "name") or self._first_value(row)
            if name:
                comments[name] = self._row_value(row, "Comment", "comment")
        return comments

    def _quote_ident(self, identifier: str) -> str:
        return "`" + identifier.replace("`", "``") + "`"

    def _row_value(self, row: dict[str, object], *keys: str) -> str:
        lowered = {str(key).lower(): value for key, value in row.items()}
        for key in keys:
            if key.lower() in lowered and lowered[key.lower()] is not None:
                return str(lowered[key.lower()]).strip()
        return ""

    def _first_value(self, row: dict[str, object]) -> str:
        if not row:
            return ""
        first = next(iter(row.values()), "")
        return str(first).strip() if first is not None else ""

    def _scan_database(self, connection: Any, database_name: str) -> dict[str, object]:
        """Read Doris table and column metadata for one database."""

        relations = connection.execute(
            text(
                """
                SELECT
                    TABLE_NAME AS table_name,
                    TABLE_TYPE AS table_type,
                    TABLE_COMMENT AS table_comment
                FROM information_schema.TABLES
                WHERE TABLE_SCHEMA = :schema
                ORDER BY TABLE_NAME
                """
            ),
            {"schema": database_name},
        ).mappings().all()
        columns = connection.execute(
            text(
                """
                SELECT
                    TABLE_NAME AS table_name,
                    COLUMN_NAME AS column_name,
                    DATA_TYPE AS data_type,
                    IS_NULLABLE AS is_nullable,
                    ORDINAL_POSITION AS ordinal_position,
                    COLUMN_COMMENT AS column_comment
                FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA = :schema
                ORDER BY TABLE_NAME, ORDINAL_POSITION
                """
            ),
            {"schema": database_name},
        ).mappings().all()

        columns_by_relation: dict[str, list[dict[str, object]]] = {}
        for column in columns:
            relation_name = str(column["table_name"])
            columns_by_relation.setdefault(relation_name, []).append(
                {
                    "name": str(column["column_name"]),
                    "data_type": str(column["data_type"]),
                    "nullable": str(column["is_nullable"]).upper() == "YES",
                    "ordinal_position": int(column["ordinal_position"]),
                    "description": column["column_comment"] or None,
                }
            )

        tables: list[dict[str, object]] = []
        views: list[dict[str, object]] = []
        for relation in relations:
            relation_name = str(relation["table_name"])
            relation_payload: dict[str, object] = {
                "name": relation_name,
                "kind": "view" if str(relation["table_type"]).upper() == "VIEW" else "table",
                "description": self._normalize_comment(relation["table_comment"]),
                "columns": columns_by_relation.get(relation_name, []),
            }
            if relation_payload["kind"] == "view":
                views.append(relation_payload)
            else:
                tables.append(relation_payload)

        return {
            "name": database_name,
            "tables": tables,
            "views": views,
        }

    def _normalize_comment(self, value: object) -> str | None:
        """Convert empty database comments to null descriptions."""

        text_value = str(value).strip() if value is not None else ""
        return text_value or None
