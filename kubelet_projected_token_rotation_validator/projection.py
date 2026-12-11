"""Atomic projected-token volume publication and naive control implementation."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any

from .bounded import BoundedLRUCache, BoundedRing
from .config import ValidatorConfig
from .errors import TokenError
from .models import ProjectionRead, TraceEvent, VolumeIdentity
from .tokens import Token, TokenIssuer


class ProjectedVolume:
    """A kubelet-style projected token volume with atomic symlink publication.

    The stable ``token`` path always points through ``..data`` to a fully
    written and fsynced version directory.  Rotation creates a new version and
    atomically renames the ``..data`` symlink; a reader therefore observes
    either the old complete token or the new complete token, never a prefix.
    """

    def __init__(
        self,
        identity: VolumeIdentity,
        root: Path | str,
        *,
        audience: str | None = None,
        max_events: int = 256,
    ) -> None:
        self.identity = identity
        self.audience = audience
        self.root = Path(root) / "pods" / identity.pod_uid / "volumes" / identity.volume_name
        self.versions_dir = self.root / "versions"
        self.data_link = self.root / "..data"
        self.token_path = self.root / identity.token_file_name
        self.versions_dir.mkdir(parents=True, exist_ok=True)
        self.current: Token | None = None
        self.read_count = 0
        self.failed_read_count = 0
        self.publish_count = 0
        self.events = BoundedRing[dict[str, Any]]("volume-events", max_events, max_bytes=256 * 1024)
        self._link_sequence = 0

    def _fsync_directory(self, directory: Path) -> None:
        try:
            fd = os.open(str(directory), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        except OSError:
            return
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)

    def _assert_identity(self, token: Token) -> None:
        claims = token.claims
        expected = self.identity
        if not (
            claims.namespace == expected.namespace
            and claims.service_account == expected.service_account
            and claims.service_account_uid == expected.service_account_uid
            and claims.pod_name == expected.pod_name
            and claims.pod_uid == expected.pod_uid
            and claims.volume_name == expected.volume_name
        ):
            raise ValueError(
                "token identity does not match projected volume: "
                f"expected={expected.key} actual={claims.namespace}/{claims.pod_uid}/{claims.volume_name}"
            )
        if self.audience is not None and claims.audience != self.audience:
            raise ValueError("token audience does not match projected volume")

    def publish(self, token: Token, now_ms: int) -> dict[str, Any]:
        self._assert_identity(token)
        self.publish_count += 1
        self._link_sequence += 1
        sequence = self._link_sequence
        version_name = f"gen-{token.claims.generation}-{token.claims.token_id}"
        version_dir = self.versions_dir / version_name
        version_dir.mkdir(parents=True, exist_ok=True)

        token_temp = version_dir / f".{self.identity.token_file_name}.tmp-{os.getpid()}-{sequence}"
        payload = token.token_string + "\n"
        with token_temp.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        published_token = version_dir / self.identity.token_file_name
        os.replace(token_temp, published_token)
        self._fsync_directory(version_dir)

        data_temp = self.root / f"..data.tmp-{os.getpid()}-{sequence}"
        if data_temp.is_symlink() or data_temp.exists():
            data_temp.unlink()
        os.symlink(f"versions/{version_name}", data_temp)
        os.replace(data_temp, self.data_link)
        self._fsync_directory(self.root)

        token_link_temp = self.root / f".token-link.tmp-{os.getpid()}-{sequence}"
        if token_link_temp.is_symlink() or token_link_temp.exists():
            token_link_temp.unlink()
        os.symlink("..data/token", token_link_temp)
        os.replace(token_link_temp, self.token_path)
        self._fsync_directory(self.root)

        self.current = token
        event = {
            "at_ms": now_ms,
            "generation": token.claims.generation,
            "token_id": token.claims.token_id,
            "fingerprint": token.sha256_fingerprint,
            "path": str(self.token_path),
            "version_dir": str(version_dir),
            "bytes": len(payload.encode("utf-8")),
        }
        self.events.append(event)
        return event

    def read(self, now_ms: int, issuer: TokenIssuer) -> ProjectionRead:
        self.read_count += 1
        path_text = str(self.token_path)
        try:
            raw = self.token_path.read_bytes()
            token_text = raw.decode("utf-8").strip()
            claims = issuer.verify_string(token_text)
            self._assert_identity(Token(claims=claims, token_string=token_text, signature=b""))
            return ProjectionRead(
                key=self.identity.key,
                path=path_text,
                read_at_ms=now_ms,
                complete=True,
                accepted=True,
                code="PROJECTED_TOKEN_COMPLETE",
                token_id=claims.token_id,
                generation=claims.generation,
                namespace=claims.namespace,
                service_account=claims.service_account,
                fingerprint=hashlib.sha256(token_text.encode("utf-8")).hexdigest(),
                bytes_read=len(raw),
                reason="stable path resolves to one fully published version",
            )
        except TokenError as exc:
            self.failed_read_count += 1
            complete = exc.code != "TOKEN_MALFORMED"
            return ProjectionRead(
                key=self.identity.key,
                path=path_text,
                read_at_ms=now_ms,
                complete=complete,
                accepted=False,
                code=exc.code,
                bytes_read=len(raw) if "raw" in locals() else 0,
                reason=str(exc),
            )
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            self.failed_read_count += 1
            return ProjectionRead(
                key=self.identity.key,
                path=path_text,
                read_at_ms=now_ms,
                complete=False,
                accepted=False,
                code="PROJECTION_READ_ERROR",
                bytes_read=len(raw) if "raw" in locals() else 0,
                reason=f"{type(exc).__name__}: {exc}",
            )

    def real_token_path(self) -> str:
        return str(Path(os.path.realpath(self.token_path)))

    def memory_size(self) -> int:
        current_size = self.current.memory_size() if self.current is not None else 0
        event_size = sum(len(str(event).encode()) for event in self.events.snapshot())
        return 512 + len(str(self.root).encode()) + current_size + event_size


class KubeletProjector:
    """Owns namespace/pod-scoped projected volumes and their bounded registry."""

    def __init__(self, root: Path | str, config: ValidatorConfig | None = None) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.config = config or ValidatorConfig()
        self.volumes = BoundedLRUCache[str, ProjectedVolume](
            "projected-volumes",
            self.config.max_projection_volumes,
            self.config.projection_max_bytes,
            size_fn=lambda volume: volume.memory_size(),
        )

    def register(self, identity: VolumeIdentity, *, audience: str | None = None) -> ProjectedVolume:
        existing = self.volumes.peek(identity.key)
        if existing is not None:
            return existing
        volume = ProjectedVolume(identity, self.root, audience=audience, max_events=self.config.max_volume_events)
        self.volumes.put(identity.key, volume)
        return volume

    def get(self, key: str) -> ProjectedVolume:
        volume = self.volumes.get(key)
        if volume is None:
            raise KeyError(f"unknown projected volume: {key}")
        return volume

    def publish(self, identity: VolumeIdentity, token: Token, now_ms: int) -> dict[str, Any]:
        volume = self.register(identity, audience=token.claims.audience)
        return volume.publish(token, now_ms)

    def read(self, key: str, now_ms: int, issuer: TokenIssuer) -> ProjectionRead:
        return self.get(key).read(now_ms, issuer)

    def keys(self) -> list[str]:
        return list(self.volumes.keys())

    def resource_snapshot(self) -> dict[str, Any]:
        return self.volumes.memory_snapshot()


class NaiveProjectionBus:
    """Reproduces the unsafe implementation: one path keyed only by volume name.

    It also writes directly through the stable path, so an interrupted update
    leaves a prefix that readers can open.  It has no namespace or pod-UID
    scope and therefore lets a later namespace reuse the same path.
    """

    def __init__(self, root: Path | str) -> None:
        self.root = Path(root) / "naive-shared"
        self.root.mkdir(parents=True, exist_ok=True)
        self.partial_reads = 0
        self.cross_namespace_reads = 0

    def path_for(self, volume_name: str) -> Path:
        path = self.root / volume_name / "token"
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def write_partial(self, volume_name: str, token_string: str, *, fraction: float = 0.42) -> int:
        cut = max(1, min(len(token_string) - 1, int(len(token_string) * fraction)))
        path = self.path_for(volume_name)
        path.write_text(token_string[:cut], encoding="utf-8")
        return cut

    def write_full(self, volume_name: str, token_string: str) -> None:
        path = self.path_for(volume_name)
        with path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(token_string)
            handle.flush()
            os.fsync(handle.fileno())

    def read_raw(self, volume_name: str) -> str:
        return self.path_for(volume_name).read_text(encoding="utf-8")

    def read_claims(self, volume_name: str, issuer: TokenIssuer) -> tuple[TokenClaims | None, str, int]:
        raw = self.read_raw(volume_name).strip()
        try:
            return issuer.verify_string(raw), "OK", len(raw.encode())
        except TokenError as exc:
            self.partial_reads += 1
            return None, exc.code, len(raw.encode())


class TraceRecorder:
    """Bounded in-memory trace plus optional JSONL sink."""

    def __init__(self, config: ValidatorConfig | None = None, path: Path | str | None = None) -> None:
        self.config = config or ValidatorConfig()
        self.events = BoundedRing[TraceEvent](
            "trace-events", self.config.max_trace_events, self.config.trace_max_bytes
        )
        self.path = Path(path) if path is not None else None
        self._handle = None
        self.sequence = 0
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._handle = self.path.open("w", encoding="utf-8")

    def record(self, at_ms: int, kind: str, message: str, **data: Any) -> TraceEvent:
        self.sequence += 1
        event = TraceEvent(self.sequence, at_ms, kind, message, data)
        self.events.append(event)
        if self._handle is not None:
            self._handle.write(json_dumps(event.as_dict()) + "\n")
            self._handle.flush()
        return event

    def close(self) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None

    def snapshot(self) -> list[dict[str, Any]]:
        return [event.as_dict() for event in self.events.snapshot()]

    def memory_snapshot(self) -> dict[str, int | str | None]:
        return self.events.memory_snapshot()


def json_dumps(value: Any) -> str:
    import json

    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
