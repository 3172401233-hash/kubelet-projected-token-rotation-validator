"""Configuration and hard resource/SLO limits for the validator."""

from __future__ import annotations

from dataclasses import dataclass, asdict


@dataclass(frozen=True, slots=True)
class ValidatorConfig:
    """Thresholds shared by the deterministic scenario and acceptance gates."""

    project: str = "kubelet-projected-token-rotation-validator"
    audience: str = "https://kubernetes.default.svc"
    token_ttl_ms: int = 3_600_000
    rotation_convergence_deadline_ms: int = 3_000
    revocation_convergence_deadline_ms: int = 1_200
    min_throughput_ratio: float = 0.85
    max_p99_ratio: float = 1.10

    max_token_records: int = 4_096
    token_max_bytes: int = 8 * 1024 * 1024

    max_projection_volumes: int = 512
    projection_max_bytes: int = 16 * 1024 * 1024
    max_volume_events: int = 256

    max_api_servers: int = 8
    max_auth_cache_entries_per_api: int = 1_024
    auth_cache_max_bytes_per_api: int = 4 * 1024 * 1024

    max_revocation_waiters: int = 1_024
    revocation_queue_max_bytes: int = 4 * 1024 * 1024
    max_revocation_records: int = 4_096
    revocation_registry_max_bytes: int = 8 * 1024 * 1024

    max_trace_events: int = 4_096
    trace_max_bytes: int = 8 * 1024 * 1024

    workload_samples: int = 4_096
    positive_probe_count: int = 180

    def as_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class PressureConfig:
    """Small caps used by the memory-pressure reproduction."""

    max_token_records: int = 16
    token_max_bytes: int = 4_096
    max_projection_volumes: int = 16
    projection_max_bytes: int = 4_096
    max_auth_cache_entries_per_api: int = 32
    auth_cache_max_bytes_per_api: int = 4_096
    max_revocation_waiters: int = 16
    revocation_queue_max_bytes: int = 4_096
    max_revocation_records: int = 32
    revocation_registry_max_bytes: int = 4_096
    max_trace_events: int = 64
    trace_max_bytes: int = 8_192

    def as_dict(self) -> dict[str, int]:
        return asdict(self)
