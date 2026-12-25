"""Per-query stage timings. Values are whole milliseconds."""

from __future__ import annotations

import time


class StageClock:
    """Record how long each named step took since the previous mark."""

    def __init__(self) -> None:
        self._started = time.monotonic()
        self._mark = self._started
        self._stages: dict[str, int] = {}

    def mark(self, name: str) -> None:
        now = time.monotonic()
        self._stages[name] = max(0, int((now - self._mark) * 1000))
        self._mark = now

    def snapshot(self) -> dict[str, int]:
        return dict(self._stages)
