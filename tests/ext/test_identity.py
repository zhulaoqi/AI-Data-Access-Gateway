from adg_ext.identity import (
    is_default_catalog,
    path_visible_in_session,
    resource_path,
    stored_catalog,
)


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


def test_session_database_keeps_external_catalog_tables() -> None:
    external = (
        "dataeye_bi_sr_catalog."
        "dataeye_d5ac770799ae42dd906ec1f335edbe8a."
        "upload_ncc_kunlun_summary"
    )
    assert path_visible_in_session("info.account_advertiser", "info")
    assert path_visible_in_session(external, "info")
    assert path_visible_in_session(external, "")
    assert path_visible_in_session(
        external, "dataeye_bi_sr_catalog.dataeye_d5ac770799ae42dd906ec1f335edbe8a"
    )
    assert not path_visible_in_session("other.jobs", "info")
    assert not path_visible_in_session(
        external, "dataeye_bi_sr_catalog.other_db"
    )
    assert not path_visible_in_session("info.account_advertiser", "other")


def test_two_part_sql_does_not_bind_external_catalog() -> None:
    from adg_ext.identity import sql_matches_resource

    assert sql_matches_resource("shop.orders", "shop.orders")
    assert sql_matches_resource("public.orders", "warehouse.public.orders")
    assert not sql_matches_resource("sales.orders", "hive_cat.sales.orders", {"hive_cat"})
    assert sql_matches_resource("hive_cat.sales.orders", "hive_cat.sales.orders", {"hive_cat"})
    assert sql_matches_resource("default_catalog.shop.orders", "shop.orders")
    assert sql_matches_resource("orders", "sales.orders")
    assert not sql_matches_resource("orders", "hive_cat.sales.orders", {"hive_cat"})
