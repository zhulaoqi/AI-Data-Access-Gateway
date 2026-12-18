from types import SimpleNamespace

from adg.connectors.result_types import (
    describe_columns,
    mysql_field_specs,
    postgres_description_specs,
)


def test_mysql_decimal_keeps_precision_scale_and_unsigned() -> None:
    specs = mysql_field_specs(
        [
            SimpleNamespace(type_code=246, flags=0x20, scale=2, length=12),
            SimpleNamespace(type_code=253, flags=0, scale=0, length=255),
            SimpleNamespace(type_code=8, flags=0x20, scale=0, length=20),
        ]
    )
    assert specs == [
        {"data_type": "decimal", "unsigned": True, "scale": 2, "precision": 10},
        {"data_type": "varchar"},
        {"data_type": "bigint", "unsigned": True},
    ]


def test_mysql_unknown_code_stays_unknown_without_dropping_the_row() -> None:
    specs = mysql_field_specs([SimpleNamespace(type_code=999, flags=0, scale=0, length=0)])
    assert specs == [{"data_type": "unknown"}]


def test_mysql_field_without_a_type_code_rejects_the_whole_list() -> None:
    assert mysql_field_specs([SimpleNamespace(flags=0)]) is None


def test_postgres_numeric_uses_precision_and_scale() -> None:
    specs = postgres_description_specs(
        [
            SimpleNamespace(type_code=1700, precision=12, scale=4),
            ("id", 23, None, None, None, None, True),
            SimpleNamespace(type_code=3906, precision=None, scale=None),
        ]
    )
    assert specs == [
        {"data_type": "decimal", "precision": 12, "scale": 4},
        {"data_type": "int"},
        {"data_type": "unknown"},
    ]


def test_describe_columns_falls_back_when_the_driver_list_does_not_line_up() -> None:
    class Result:
        def keys(self):
            return ["id", "name"]

        cursor = SimpleNamespace(_result=SimpleNamespace(fields=[]))

    assert describe_columns(Result(), "doris") == [
        {"name": "id", "data_type": "unknown"},
        {"name": "name", "data_type": "unknown"},
    ]


def test_describe_columns_uses_mysql_fields_by_position() -> None:
    class Result:
        def keys(self):
            return ["amount"]

        cursor = SimpleNamespace(
            _result=SimpleNamespace(
                fields=[SimpleNamespace(type_code=246, flags=0, scale=2, length=12)]
            )
        )

    assert describe_columns(Result(), "mysql") == [
        {"name": "amount", "data_type": "decimal", "scale": 2, "precision": 10}
    ]
