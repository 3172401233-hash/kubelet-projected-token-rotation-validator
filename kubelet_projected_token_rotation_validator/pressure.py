"""Deterministic memory-capacity pressure cases."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .bounded import BoundedLRUCache, BoundedQueue, BoundedRing
from .config import PressureConfig
from .errors import CapacityExceeded


@dataclass(frozen=True, slots=True)
class PressureItem:
    label: str
    payload: bytes

    def memory_size(self) -> int:
        return 128 + len(self.label.encode("utf-8")) + len(self.payload)


def _fill_cache(cache: BoundedLRUCache[str, PressureItem], count: int, payload_size: int) -> None:
    for index in range(count):
        cache.put(f"item-{index:04d}", PressureItem(f"item-{index:04d}", b"x" * payload_size))


def run_memory_pressure(config: PressureConfig | None = None) -> dict[str, Any]:
    limits = config or PressureConfig()
    rejection_resources: list[str] = []
    overflow_details: dict[str, Any] = {}

    token_cache = BoundedLRUCache[str, PressureItem](
        "token-registry", limits.max_token_records, limits.token_max_bytes
    )
    _fill_cache(token_cache, limits.max_token_records + 40, payload_size=96)

    projection_cache = BoundedLRUCache[str, PressureItem](
        "projected-volumes", limits.max_projection_volumes, limits.projection_max_bytes
    )
    _fill_cache(projection_cache, limits.max_projection_volumes + 40, payload_size=192)

    auth_cache = BoundedLRUCache[str, PressureItem](
        "auth-cache", limits.max_auth_cache_entries_per_api, limits.auth_cache_max_bytes_per_api
    )
    _fill_cache(auth_cache, limits.max_auth_cache_entries_per_api + 80, payload_size=64)

    revocation_registry = BoundedLRUCache[str, PressureItem](
        "revocation-registry", limits.max_revocation_records, limits.revocation_registry_max_bytes
    )
    _fill_cache(revocation_registry, limits.max_revocation_records + 40, payload_size=80)

    trace_ring = BoundedRing[PressureItem](
        "trace-events", limits.max_trace_events, limits.trace_max_bytes
    )
    for index in range(limits.max_trace_events + 120):
        trace_ring.append(PressureItem(f"event-{index:04d}", b"t" * 48))

    revocation_queue = BoundedQueue[PressureItem](
        "revocation-wait-queue", limits.max_revocation_waiters, limits.revocation_queue_max_bytes
    )
    for index in range(limits.max_revocation_waiters):
        revocation_queue.append(PressureItem(f"wait-{index:04d}", b"q" * 32))
    try:
        revocation_queue.append(PressureItem("wait-overflow", b"q" * 32))
    except CapacityExceeded as exc:
        rejection_resources.append("revocation-wait-queue:entries")
        overflow_details["revocation-wait-queue:entries"] = str(exc)

    byte_token_cache = BoundedLRUCache[str, PressureItem](
        "token-byte-budget", max_entries=8, max_bytes=1_024
    )
    try:
        byte_token_cache.put("oversized-token", PressureItem("oversized-token", b"t" * 2_048))
    except CapacityExceeded as exc:
        rejection_resources.append("token-byte-budget:bytes")
        overflow_details["token-byte-budget:bytes"] = str(exc)

    byte_queue = BoundedQueue[PressureItem](
        "revocation-queue-byte-budget", max_entries=100, max_bytes=1_024
    )
    try:
        byte_queue.append(PressureItem("oversized-revocation", b"r" * 2_048))
    except CapacityExceeded as exc:
        rejection_resources.append("revocation-queue-byte-budget:bytes")
        overflow_details["revocation-queue-byte-budget:bytes"] = str(exc)

    memory = {
        "token-registry": token_cache.memory_snapshot(),
        "projected-volumes": projection_cache.memory_snapshot(),
        "auth-cache": auth_cache.memory_snapshot(),
        "revocation-registry": revocation_registry.memory_snapshot(),
        "trace-events": trace_ring.memory_snapshot(),
        "revocation-wait-queue": revocation_queue.memory_snapshot(),
        "token-byte-budget": byte_token_cache.memory_snapshot(),
        "revocation-queue-byte-budget": byte_queue.memory_snapshot(),
    }

    expected = [
        "revocation-wait-queue:entries",
        "token-byte-budget:bytes",
        "revocation-queue-byte-budget:bytes",
    ]
    bounds_ok = all(
        snapshot["peak_entries"] <= int(snapshot["max_entries"])
        and (
            snapshot["max_bytes"] is None
            or snapshot["peak_bytes"] <= int(snapshot["max_bytes"])
        )
        for snapshot in memory.values()
    )
    overflow_ok = all(resource in rejection_resources for resource in expected)
    return {
        "cap_reproduction_ok": bounds_ok and overflow_ok,
        "bounds_ok": bounds_ok,
        "overflow_ok": overflow_ok,
        "rejection_resources": rejection_resources,
        "expected_rejection_resources": expected,
        "overflow_details": overflow_details,
        "pressure_config": limits.as_dict(),
        "memory": memory,
    }
