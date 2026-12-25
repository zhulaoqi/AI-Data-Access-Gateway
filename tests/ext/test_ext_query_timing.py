"""Query audit timing: total duration covers the whole task; engine time is the connector call."""

import time
from types import SimpleNamespace
from typing import Any

from adg.connectors.base import QueryResult
from adg_ext.pipeline import _elapsed_ms, _Run, _run_connector


class _Ticket:
    cancelled = False
    redis_member = None

    def on_cancel(self, callback: Any) -> None:
        self._cancel = callback


class _Breaker:
    threshold = 3
    open_seconds = 1

    def success(self) -> None:
        return None

    def failure(self) -> None:
        return None

    def release_probe(self) -> None:
        return None


class _Admission:
    def breaker(self, datasource_id: str) -> _Breaker:
        return _Breaker()


def test_elapsed_ms_is_non_negative() -> None:
    started = time.monotonic()
    time.sleep(0.02)
    assert _elapsed_ms(started) >= 15


def test_worker_records_engine_time_around_the_connector_call() -> None:
    def slow() -> QueryResult:
        time.sleep(0.05)
        return QueryResult(columns=[], rows=[])

    runner = _Run(slow)
    runner.start()
    assert runner.wait(1)
    assert runner.elapsed_ms >= 40
    assert runner.elapsed_ms < 400


def test_run_connector_engine_ms_follows_execute_query(monkeypatch: Any) -> None:
    class Connector:
        def execute_query(self, config: dict[str, object], sql: str, limit: int) -> QueryResult:
            time.sleep(0.05)
            return QueryResult(columns=[{"name": "n"}], rows=[{"n": 1}])

    monkeypatch.setattr("adg_ext.pipeline.get_admission", lambda: _Admission())
    monkeypatch.setattr(
        "adg_ext.pipeline.get_share",
        lambda: SimpleNamespace(note_success=lambda *_: None),
    )
    svc = SimpleNamespace(
        _connector_registry=SimpleNamespace(create=lambda _type: Connector()),
    )
    datasource = SimpleNamespace(id="ds1", type="mysql", config=lambda: {})
    outcome, engine_ms = _run_connector(
        svc,  # type: ignore[arg-type]
        datasource,  # type: ignore[arg-type]
        "SELECT 1",
        10,
        "qry_timing",
        {"queryTimeoutSeconds": 5},
        _Ticket(),  # type: ignore[arg-type]
        8,
    )
    assert isinstance(outcome, QueryResult)
    assert engine_ms >= 40
    assert engine_ms < 400
