"""One rebind at a time across executor replicas.

Role rebind deletes and rewrites the same grant rows. Four replicas starting together
otherwise wait on each other's row locks until MySQL raises 1205.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid

from sqlalchemy import text
from sqlalchemy.orm import Session

from adg_ext.redis_share import get_client

logger = logging.getLogger(__name__)

_REDIS_KEY = "{sqlgw}:lock:role_rebind"
_MYSQL_NAME = "sqlgw_role_rebind"
_TTL_SECONDS = 60
_PROCESS = threading.Lock()
_RELEASE_REDIS = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
"""


def try_acquire_rebind_lock(session: Session, wait_seconds: float = 8.0) -> str | None:
    """Return a lock token, or ``None`` when another replica still holds the lock."""

    deadline = time.monotonic() + max(0.0, wait_seconds)
    while True:
        token = _try_once(session)
        if token is not None:
            return token
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.05)


def release_rebind_lock(session: Session, token: str | None) -> None:
    if not token:
        return
    kind, _, value = token.partition(":")
    if kind == "redis":
        client = get_client()
        if client is None:
            return
        try:
            client.eval(_RELEASE_REDIS, 1, _REDIS_KEY, value)
        except Exception:
            logger.warning("event=role_rebind_unlock_failed", exc_info=True)
        return
    if kind == "mysql":
        try:
            session.execute(text("SELECT RELEASE_LOCK(:name)"), {"name": _MYSQL_NAME})
        except Exception:
            logger.warning("event=role_rebind_unlock_failed", exc_info=True)
        return
    if kind == "process" and _PROCESS.locked():
        _PROCESS.release()


def _try_once(session: Session) -> str | None:
    client = get_client()
    if client is not None:
        token = uuid.uuid4().hex
        try:
            stored = client.set(_REDIS_KEY, token, nx=True, ex=_TTL_SECONDS)
        except Exception:
            logger.warning("event=role_rebind_lock_failed", exc_info=True)
            stored = False
        if stored:
            return f"redis:{token}"
        if stored is False:
            return None
    bind = session.get_bind()
    dialect = getattr(getattr(bind, "dialect", None), "name", "")
    if dialect in {"mysql", "mariadb"}:
        got = session.execute(
            text("SELECT GET_LOCK(:name, 0)"),
            {"name": _MYSQL_NAME},
        ).scalar()
        if got == 1:
            return "mysql:1"
        return None
    if _PROCESS.acquire(blocking=False):
        return "process:1"
    return None
