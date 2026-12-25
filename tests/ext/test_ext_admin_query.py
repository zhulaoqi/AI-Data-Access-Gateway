from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.ext.test_ext_audit_query import ADMIN, ENTRY, Env, run_env


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Env]:
    yield from run_env(f"sqlite:///{tmp_path / 'admin-query.db'}", monkeypatch)


def test_admin_query_rejects_entry_key(env: Env) -> None:
    r = env.client.post(
        "/admin/ext/query",
        json={"grantId": "g1", "sql": "SELECT 1"},
        headers=ENTRY,
    )
    assert r.status_code == 403


def test_admin_query_requires_grant_and_sql(env: Env) -> None:
    r = env.client.post("/admin/ext/query", json={"sql": "SELECT 1"}, headers=ADMIN)
    assert r.status_code == 400
    assert "grantId" in r.text
