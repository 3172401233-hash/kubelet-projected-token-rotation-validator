"""A monotonic deterministic clock used by the logical rotation timeline."""

from __future__ import annotations


class VirtualClock:
    def __init__(self, now_ms: int = 0) -> None:
        if now_ms < 0:
            raise ValueError("clock must start at or after zero")
        self._now_ms = now_ms

    @property
    def now_ms(self) -> int:
        return self._now_ms

    def set(self, now_ms: int) -> int:
        if now_ms < self._now_ms:
            raise ValueError("virtual clock cannot move backwards")
        self._now_ms = now_ms
        return self._now_ms

    def advance(self, delta_ms: int) -> int:
        if delta_ms < 0:
            raise ValueError("clock advance must be non-negative")
        return self.set(self._now_ms + delta_ms)
