"""Revocation registry and bounded fan-out wait queue."""

from __future__ import annotations

from typing import Any, Callable

from .bounded import BoundedLRUCache, BoundedQueue
from .config import ValidatorConfig
from .models import RevocationRecord, RevocationWaiter, TokenClaims


class RevocationRegistry:
    """Local or authoritative revocation view with bounded storage."""

    def __init__(self, name: str, config: ValidatorConfig | None = None) -> None:
        self.name = name
        self.config = config or ValidatorConfig()
        self.records = BoundedLRUCache[str, RevocationRecord](
            f"{name}-revocation-records",
            self.config.max_revocation_records,
            self.config.revocation_registry_max_bytes,
            size_fn=lambda record: record.memory_size(),
        )

    @staticmethod
    def token_key(token_id: str) -> str:
        return f"token:{token_id}"

    @staticmethod
    def sa_key(namespace: str, service_account_uid: str) -> str:
        return f"sa:{namespace}/{service_account_uid}"

    def add(self, record: RevocationRecord) -> None:
        if record.scope == "token" and record.token_id:
            key = self.token_key(record.token_id)
        else:
            key = self.sa_key(record.namespace, record.service_account_uid)
        self.records.put(key, record)

    def is_token_revoked(self, claims: TokenClaims) -> bool:
        return self.records.peek(self.token_key(claims.token_id)) is not None

    def is_token_id_revoked(self, token_id: str) -> bool:
        return self.records.peek(self.token_key(token_id)) is not None

    def is_service_account_revoked(self, claims: TokenClaims) -> bool:
        return self.records.peek(self.sa_key(claims.namespace, claims.service_account_uid)) is not None

    def is_service_account_key_revoked(self, namespace: str, service_account_uid: str) -> bool:
        return self.records.peek(self.sa_key(namespace, service_account_uid)) is not None

    def memory_snapshot(self) -> dict[str, Any]:
        return self.records.memory_snapshot()


class RevocationManager:
    """Creates revocation records and schedules per-API waiters."""

    def __init__(self, config: ValidatorConfig | None = None) -> None:
        self.config = config or ValidatorConfig()
        self.registry = RevocationRegistry("authoritative", self.config)
        self.queue = BoundedQueue[RevocationWaiter](
            "revocation-wait-queue",
            self.config.max_revocation_waiters,
            self.config.revocation_queue_max_bytes,
            size_fn=lambda waiter: waiter.memory_size(),
        )
        self.sequence = 0
        self.waiter_sequence = 0
        self.enqueue_failures = 0
        self.delivered_count = 0

    def request_revocation(
        self,
        record: RevocationRecord,
        api_ids: list[str],
        now_ms: int,
        delivery_delays_ms: dict[str, int] | None = None,
    ) -> list[RevocationWaiter]:
        self.registry.add(record)
        waiters: list[RevocationWaiter] = []
        delays = delivery_delays_ms or {}
        for api_id in api_ids:
            self.waiter_sequence += 1
            delay = int(delays.get(api_id, 0))
            waiter = RevocationWaiter(
                waiter_id=f"wait-{self.waiter_sequence:05d}",
                record=record,
                api_id=api_id,
                enqueued_at_ms=now_ms,
                available_at_ms=now_ms + delay,
            )
            try:
                self.queue.append(waiter)
            except Exception:
                self.enqueue_failures += 1
                raise
            waiters.append(waiter)
        return waiters

    def drain_due(
        self,
        now_ms: int,
        apply: Callable[[RevocationRecord, str, int], int | None],
    ) -> list[RevocationWaiter]:
        delivered: list[RevocationWaiter] = []
        while len(self.queue):
            waiter = self.queue.peek()
            if waiter is None or waiter.available_at_ms > now_ms:
                break
            self.queue.popleft()
            waiter.attempts += 1
            apply(waiter.record, waiter.api_id, now_ms)
            waiter.status = "delivered"
            waiter.delivered_at_ms = now_ms
            self.delivered_count += 1
            delivered.append(waiter)
        return delivered

    def pending_waiters(self) -> list[RevocationWaiter]:
        return self.queue.snapshot()

    def memory_snapshot(self) -> dict[str, Any]:
        return {
            "queue": self.queue.memory_snapshot(),
            "registry": self.registry.memory_snapshot(),
            "enqueue_failures": self.enqueue_failures,
            "delivered_count": self.delivered_count,
        }
