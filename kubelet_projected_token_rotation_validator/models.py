"""Domain objects for pods, API replicas, caches and revocation propagation."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .tokens import TokenClaims


@dataclass(frozen=True, slots=True)
class VolumeIdentity:
    """Namespace-qualified projected volume identity.

    The relative file name ``token`` is intentionally not the identity.  In a
    real kubelet layout the pod UID and volume name form the directory scope;
    namespace and ServiceAccount are additionally bound into the token claims.
    """

    namespace: str
    service_account: str
    service_account_uid: str
    pod_name: str
    pod_uid: str
    volume_name: str
    token_file_name: str = "token"

    @property
    def key(self) -> str:
        return f"{self.namespace}/{self.pod_uid}/{self.volume_name}"

    @property
    def subject_key(self) -> str:
        return f"{self.namespace}/{self.service_account_uid}"

    def memory_size(self) -> int:
        return 192 + sum(
            len(value.encode())
            for value in (
                self.namespace,
                self.service_account,
                self.service_account_uid,
                self.pod_name,
                self.pod_uid,
                self.volume_name,
                self.token_file_name,
            )
        )


@dataclass(slots=True)
class ServiceAccountRecord:
    namespace: str
    name: str
    uid: str
    created_at_ms: int
    deleted_at_ms: int | None = None
    deletion_epoch: int = 0

    @property
    def key(self) -> str:
        return f"{self.namespace}/{self.uid}"

    @property
    def name_key(self) -> str:
        return f"{self.namespace}/{self.name}"

    @property
    def active(self) -> bool:
        return self.deleted_at_ms is None

    def memory_size(self) -> int:
        return 128 + len(self.namespace.encode()) + len(self.name.encode()) + len(self.uid.encode())


@dataclass(slots=True)
class PodRecord:
    identity: VolumeIdentity
    node_id: str
    restart_generation: int = 1
    registered_at_ms: int = 0

    @property
    def key(self) -> str:
        return self.identity.key


@dataclass(frozen=True, slots=True)
class AuthRequest:
    request_id: str
    token_string: str
    audience: str
    now_ms: int
    requested_api_id: str | None = None
    source_pod_key: str | None = None
    expected_namespace: str | None = None
    expected_service_account: str | None = None


@dataclass(frozen=True, slots=True)
class AuthDecision:
    request_id: str
    accepted: bool
    code: str
    api_id: str
    now_ms: int
    latency_us: int
    cache_hit: bool = False
    token_id: str | None = None
    fingerprint: str | None = None
    namespace: str | None = None
    service_account: str | None = None
    generation: int | None = None
    reason: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "accepted": self.accepted,
            "code": self.code,
            "api_id": self.api_id,
            "now_ms": self.now_ms,
            "latency_us": self.latency_us,
            "cache_hit": self.cache_hit,
            "token_id": self.token_id,
            "fingerprint": self.fingerprint,
            "namespace": self.namespace,
            "service_account": self.service_account,
            "generation": self.generation,
            "reason": self.reason,
        }


@dataclass(slots=True)
class AuthCacheEntry:
    fingerprint: str
    token_id: str
    namespace: str
    service_account: str
    service_account_uid: str
    audience: str
    generation: int
    expires_at_ms: int
    cached_at_ms: int
    revocation_epoch: int

    def is_fresh(self, now_ms: int) -> bool:
        return now_ms < self.expires_at_ms

    def memory_size(self) -> int:
        return 256 + sum(
            len(value.encode())
            for value in (
                self.fingerprint,
                self.token_id,
                self.namespace,
                self.service_account,
                self.service_account_uid,
                self.audience,
            )
        )


@dataclass(frozen=True, slots=True)
class RevocationRecord:
    revocation_id: str
    scope: str  # token or service_account
    reason: str
    requested_at_ms: int
    namespace: str
    service_account: str
    service_account_uid: str
    token_id: str | None = None
    generation: int | None = None
    deletion_epoch: int = 0

    @property
    def sa_key(self) -> str:
        return f"{self.namespace}/{self.service_account_uid}"

    def memory_size(self) -> int:
        return 224 + sum(
            len(value.encode())
            for value in (
                self.revocation_id,
                self.scope,
                self.reason,
                self.namespace,
                self.service_account,
                self.service_account_uid,
                self.token_id or "",
            )
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "revocation_id": self.revocation_id,
            "scope": self.scope,
            "reason": self.reason,
            "requested_at_ms": self.requested_at_ms,
            "namespace": self.namespace,
            "service_account": self.service_account,
            "service_account_uid": self.service_account_uid,
            "token_id": self.token_id,
            "generation": self.generation,
            "deletion_epoch": self.deletion_epoch,
        }


@dataclass(slots=True)
class RevocationWaiter:
    waiter_id: str
    record: RevocationRecord
    api_id: str
    enqueued_at_ms: int
    available_at_ms: int
    status: str = "pending"
    delivered_at_ms: int | None = None
    attempts: int = 0

    def memory_size(self) -> int:
        return 160 + len(self.waiter_id.encode()) + len(self.api_id.encode()) + self.record.memory_size()

    def as_dict(self) -> dict[str, Any]:
        return {
            "waiter_id": self.waiter_id,
            "revocation_id": self.record.revocation_id,
            "api_id": self.api_id,
            "enqueued_at_ms": self.enqueued_at_ms,
            "available_at_ms": self.available_at_ms,
            "status": self.status,
            "delivered_at_ms": self.delivered_at_ms,
            "attempts": self.attempts,
        }


@dataclass(frozen=True, slots=True)
class ProjectionRead:
    key: str
    path: str
    read_at_ms: int
    complete: bool
    accepted: bool
    code: str
    token_id: str | None = None
    generation: int | None = None
    namespace: str | None = None
    service_account: str | None = None
    fingerprint: str | None = None
    bytes_read: int = 0
    reason: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "path": self.path,
            "read_at_ms": self.read_at_ms,
            "complete": self.complete,
            "accepted": self.accepted,
            "code": self.code,
            "token_id": self.token_id,
            "generation": self.generation,
            "namespace": self.namespace,
            "service_account": self.service_account,
            "fingerprint": self.fingerprint,
            "bytes_read": self.bytes_read,
            "reason": self.reason,
        }


@dataclass(slots=True)
class TraceEvent:
    sequence: int
    at_ms: int
    kind: str
    message: str
    data: dict[str, Any] = field(default_factory=dict)

    def memory_size(self) -> int:
        return 160 + len(self.kind.encode()) + len(self.message.encode()) + sum(
            len(str(key).encode()) + len(str(value).encode()) for key, value in self.data.items()
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "sequence": self.sequence,
            "at_ms": self.at_ms,
            "kind": self.kind,
            "message": self.message,
            "data": self.data,
        }
