from collections.abc import Generator

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from adg.control_plane.db import (
    create_engine_from_url,
    create_session_factory,
)
from adg.control_plane.models import Base


@pytest.fixture
def sqlite_engine() -> Engine:
    engine = create_engine_from_url("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return engine


@pytest.fixture
def session_factory(sqlite_engine: Engine) -> sessionmaker[Session]:
    return create_session_factory(sqlite_engine)


@pytest.fixture
def db_session(session_factory: sessionmaker[Session]) -> Generator[Session, None, None]:
    with session_factory() as session:
        yield session


@pytest.fixture(autouse=True)
def _clear_query_process_caches() -> Generator[None, None, None]:
    from adg.runtime_cache import drop_local_hot, drop_policy_models
    from adg_ext import context as ctxmod

    ctxmod._ROLE_LOCAL.clear()
    ctxmod._PARSED_ROLE.clear()
    ctxmod._ROLE_VER.clear()
    ctxmod.drop_grant_rows()
    drop_policy_models()
    drop_local_hot()
    yield
    ctxmod._ROLE_LOCAL.clear()
    ctxmod._PARSED_ROLE.clear()
    ctxmod._ROLE_VER.clear()
    ctxmod.drop_grant_rows()
    drop_policy_models()
    drop_local_hot()
