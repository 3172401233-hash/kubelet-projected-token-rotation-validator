"""Hard-capacity containers with conservative byte accounting."""

from __future__ import annotations

from collections import OrderedDict, deque
from typing import Any, Callable, Generic, Iterator, TypeVar

from .errors import CapacityExceeded

K = TypeVar("K")
V = TypeVar("V")
T = TypeVar("T")


def estimate_bytes(value: Any) -> int:
    """Estimate owned UTF-8/object bytes for reports and byte budgets."""
    if value is None:
        return 0
    if isinstance(value, str):
        return len(value.encode("utf-8")) + 49
    if isinstance(value, (bytes, bytearray)):
        return len(value) + 33
    if isinstance(value, int):
        return 28
    if isinstance(value, float):
        return 24
    if isinstance(value, bool):
        return 24
    if isinstance(value, (list, tuple, set, frozenset)):
        return sum(estimate_bytes(item) for item in value) + 56
    if isinstance(value, dict):
        return (
            sum(estimate_bytes(key) for key in value)
            + sum(estimate_bytes(item) for item in value.values())
            + 64
        )
    size_method = getattr(value, "memory_size", None)
    if callable(size_method):
        try:
            return int(size_method())
        except Exception:
            return 128
    return 128


class MemoryStats:
    """Mutable peak/rejection counters for one bounded resource."""

    def __init__(self, name: str, max_entries: int, max_bytes: int | None = None) -> None:
        self.name = name
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self.current_entries = 0
        self.current_bytes = 0
        self.peak_entries = 0
        self.peak_bytes = 0
        self.total_added = 0
        self.evictions = 0
        self.rejections = 0

    def observe(self, entries: int, bytes_used: int) -> None:
        self.current_entries = entries
        self.current_bytes = bytes_used
        self.peak_entries = max(self.peak_entries, entries)
        self.peak_bytes = max(self.peak_bytes, bytes_used)

    def reject(self) -> None:
        self.rejections += 1

    def evict(self, count: int = 1) -> None:
        self.evictions += count

    def snapshot(self) -> dict[str, int | str | None]:
        return {
            "name": self.name,
            "max_entries": self.max_entries,
            "max_bytes": self.max_bytes,
            "current_entries": self.current_entries,
            "current_bytes": self.current_bytes,
            "peak_entries": self.peak_entries,
            "peak_bytes": self.peak_bytes,
            "total_added": self.total_added,
            "evictions": self.evictions,
            "rejections": self.rejections,
        }


class BoundedLRUCache(Generic[K, V]):
    """LRU map whose entry and estimated-byte counts can never exceed limits."""

    def __init__(
        self,
        name: str,
        max_entries: int,
        max_bytes: int | None = None,
        *,
        size_fn: Callable[[V], int] | None = None,
    ) -> None:
        if max_entries <= 0:
            raise ValueError("max_entries must be positive")
        if max_bytes is not None and max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        self.name = name
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self._size_fn = size_fn or estimate_bytes
        self._data: OrderedDict[K, V] = OrderedDict()
        self._sizes: dict[K, int] = {}
        self.stats = MemoryStats(name, max_entries, max_bytes)

    def _size_of(self, value: V) -> int:
        try:
            return max(0, int(self._size_fn(value)))
        except Exception:
            return estimate_bytes(value)

    def _remove(self, key: K) -> V:
        value = self._data.pop(key)
        size = self._sizes.pop(key)
        self.stats.current_bytes -= size
        self.stats.current_entries = len(self._data)
        self.stats.observe(len(self._data), self.stats.current_bytes)
        return value

    def __len__(self) -> int:
        return len(self._data)

    def __contains__(self, key: object) -> bool:
        return key in self._data

    def __iter__(self) -> Iterator[K]:
        return iter(self._data)

    def __getitem__(self, key: K) -> V:
        value = self._data[key]
        self._data.move_to_end(key)
        return value

    def get(self, key: K, default: V | None = None) -> V | None:
        if key not in self._data:
            return default
        value = self._data[key]
        self._data.move_to_end(key)
        return value

    def peek(self, key: K) -> V | None:
        return self._data.get(key)

    def put(self, key: K, value: V) -> None:
        size = self._size_of(value)
        if self.max_bytes is not None and size > self.max_bytes:
            self.stats.reject()
            raise CapacityExceeded(self.name, self.max_bytes or 0, size, "bytes")

        if key in self._data:
            old_size = self._sizes[key]
            self._data[key] = value
            self._data.move_to_end(key)
            self._sizes[key] = size
            self.stats.current_bytes += size - old_size
            self.stats.observe(len(self._data), self.stats.current_bytes)
            return

        while self._data and (
            len(self._data) >= self.max_entries
            or (self.max_bytes is not None and self.stats.current_bytes + size > self.max_bytes)
        ):
            oldest = next(iter(self._data))
            self._remove(oldest)
            self.stats.evict()

        self._data[key] = value
        self._sizes[key] = size
        self.stats.current_entries = len(self._data)
        self.stats.current_bytes += size
        self.stats.total_added += 1
        self.stats.observe(len(self._data), self.stats.current_bytes)

    def pop(self, key: K) -> V:
        return self._remove(key)

    def discard(self, key: K) -> None:
        if key in self._data:
            self.pop(key)

    def keys(self) -> Any:
        return self._data.keys()

    def values(self) -> Any:
        return self._data.values()

    def items(self) -> Any:
        return self._data.items()

    def snapshot(self) -> dict[K, V]:
        return dict(self._data)

    def clear(self) -> None:
        self._data.clear()
        self._sizes.clear()
        self.stats.current_entries = 0
        self.stats.current_bytes = 0

    def memory_snapshot(self) -> dict[str, int | str | None]:
        return self.stats.snapshot()


class BoundedQueue(Generic[T]):
    """FIFO queue with a hard entry/byte cap; overflow is rejected, not dropped."""

    def __init__(
        self,
        name: str,
        max_entries: int,
        max_bytes: int | None = None,
        *,
        size_fn: Callable[[T], int] | None = None,
    ) -> None:
        if max_entries <= 0:
            raise ValueError("max_entries must be positive")
        self.name = name
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self._size_fn = size_fn or estimate_bytes
        self._items: deque[T] = deque()
        self._sizes: deque[int] = deque()
        self.current_bytes = 0
        self.stats = MemoryStats(name, max_entries, max_bytes)

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self) -> Iterator[T]:
        return iter(self._items)

    def append(self, item: T) -> None:
        size = max(0, int(self._size_fn(item)))
        if len(self._items) >= self.max_entries:
            self.stats.reject()
            raise CapacityExceeded(self.name, self.max_entries, len(self._items) + 1)
        if self.max_bytes is not None and self.current_bytes + size > self.max_bytes:
            self.stats.reject()
            raise CapacityExceeded(self.name, self.max_bytes, self.current_bytes + size, "bytes")
        self._items.append(item)
        self._sizes.append(size)
        self.current_bytes += size
        self.stats.total_added += 1
        self.stats.observe(len(self._items), self.current_bytes)

    def popleft(self) -> T:
        item = self._items.popleft()
        self.current_bytes -= self._sizes.popleft()
        self.stats.observe(len(self._items), self.current_bytes)
        return item

    def peek(self) -> T | None:
        return self._items[0] if self._items else None

    def snapshot(self) -> list[T]:
        return list(self._items)

    def clear(self) -> None:
        self._items.clear()
        self._sizes.clear()
        self.current_bytes = 0
        self.stats.observe(0, 0)

    def memory_snapshot(self) -> dict[str, int | str | None]:
        return self.stats.snapshot()


class BoundedRing(Generic[T]):
    """Lossy-at-oldest audit/trace ring with strict entry and byte caps."""

    def __init__(self, name: str, capacity: int, max_bytes: int | None = None) -> None:
        self.name = name
        self.capacity = capacity
        self.max_bytes = max_bytes
        self._items: deque[T] = deque(maxlen=capacity)
        self._sizes: deque[int] = deque(maxlen=capacity)
        self.bytes_used = 0
        self.stats = MemoryStats(name, capacity, max_bytes)

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self) -> Iterator[T]:
        return iter(self._items)

    def append(self, item: T) -> None:
        size = estimate_bytes(item)
        if self.max_bytes is not None:
            while self._items and self.bytes_used + size > self.max_bytes:
                self._items.popleft()
                self.bytes_used -= self._sizes.popleft()
                self.stats.evict()
            if size > self.max_bytes:
                self.stats.reject()
                raise CapacityExceeded(self.name, self.max_bytes or 0, size, "bytes")
        if len(self._items) >= self.capacity:
            self._items.popleft()
            self.bytes_used -= self._sizes.popleft()
            self.stats.evict()
        self._items.append(item)
        self._sizes.append(size)
        self.bytes_used += size
        self.stats.total_added += 1
        self.stats.observe(len(self._items), self.bytes_used)

    def snapshot(self) -> list[T]:
        return list(self._items)

    def clear(self) -> None:
        self._items.clear()
        self._sizes.clear()
        self.bytes_used = 0

    def memory_snapshot(self) -> dict[str, int | str | None]:
        return self.stats.snapshot()
