from adg_ext.identity import is_default_catalog, resource_path, stored_catalog


def test_blank_and_default_catalog_collapse() -> None:
    assert stored_catalog(None) == ""
    assert stored_catalog("") == ""
    assert stored_catalog("default_catalog") == ""
    assert stored_catalog("DEFAULT_CATALOG") == ""
    assert is_default_catalog("default_catalog")


def test_external_catalog_keeps_name() -> None:
    assert stored_catalog("hive_cat") == "hive_cat"
    assert not is_default_catalog("hive_cat")


def test_default_path_stays_two_part() -> None:
    assert resource_path("", "shop", "orders") == "shop.orders"
    assert resource_path("default_catalog", "shop", "orders") == "shop.orders"
    assert resource_path(None, "shop", "orders") == "shop.orders"


def test_external_path_is_three_part() -> None:
    assert resource_path("hive_cat", "sales", "orders") == "hive_cat.sales.orders"


def test_two_part_sql_does_not_bind_external_catalog() -> None:
    from adg_ext.identity import sql_matches_resource

    assert sql_matches_resource("shop.orders", "shop.orders")
    assert sql_matches_resource("public.orders", "warehouse.public.orders")
    assert not sql_matches_resource("sales.orders", "hive_cat.sales.orders", {"hive_cat"})
    assert sql_matches_resource("hive_cat.sales.orders", "hive_cat.sales.orders", {"hive_cat"})
    assert sql_matches_resource("default_catalog.shop.orders", "shop.orders")
    assert sql_matches_resource("orders", "sales.orders")
    assert not sql_matches_resource("orders", "hive_cat.sales.orders", {"hive_cat"})
