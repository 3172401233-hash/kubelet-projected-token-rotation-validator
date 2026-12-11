"""Multi-replica API authentication with bounded caches and local revocation views."""

from __future__ import annotations

import hashlib
from typing import Any

from .bounded import BoundedLRUCache
from .config import ValidatorConfig
from .errors import TokenError
from .models import AuthCacheEntry, AuthDecision, AuthRequest, RevocationRecord
from .revocation import RevocationRegistry
from .tokens import TokenIssuer


class ApiServer:
    def __init__(self, server_id: str, issuer: TokenIssuer, config: ValidatorConfig | None = None) -> None:
        self.server_id = server_id
        self.issuer = issuer
        self.config = config or ValidatorConfig()
        self.cache = BoundedLRUCache[str, AuthCacheEntry](
            f"auth-cache-{server_id}",
            self.config.max_auth_cache_entries_per_api,
            self.config.auth_cache_max_bytes_per_api,
            size_fn=lambda entry: entry.memory_size(),
        )
        self.revocation = RevocationRegistry(f"api-{server_id}", self.config)
        self.revocation_epoch = 0
        self.request_sequence = 0
        self.restart_count = 0
        self.restarted_at_ms: int | None = None
        self.cache_invalidations = 0

    @staticmethod
    def fingerprint(token_string: str) -> str:
        return hashlib.sha256(token_string.encode("utf-8")).hexdigest()

    def restart(self, now_ms: int) -> None:
        self.cache.clear()
        self.restart_count += 1
        self.restarted_at_ms = now_ms

    def apply_revocation(self, record: RevocationRecord, now_ms: int | None = None) -> int:
        self.revocation.add(record)
        self.revocation_epoch += 1
        invalidated = 0
        for fingerprint in list(self.cache.keys()):
            entry = self.cache.peek(fingerprint)
            if entry is None:
                continue
            matches_token = record.scope == "token" and entry.token_id == record.token_id
            matches_sa = (
                record.scope == "service_account"
                and entry.namespace == record.namespace
                and entry.service_account_uid == record.service_account_uid
            )
            if matches_token or matches_sa:
                self.cache.discard(fingerprint)
                invalidated += 1
        self.cache_invalidations += invalidated
        return invalidated

    def _decision(
        self,
        request: AuthRequest,
        *,
        accepted: bool,
        code: str,
        latency_us: int,
        cache_hit: bool = False,
        claims: Any = None,
        reason: str = "",
    ) -> AuthDecision:
        return AuthDecision(
            request_id=request.request_id,
            accepted=accepted,
            code=code,
            api_id=self.server_id,
            now_ms=request.now_ms,
            latency_us=latency_us,
            cache_hit=cache_hit,
            token_id=getattr(claims, "token_id", None),
            fingerprint=self.fingerprint(request.token_string) if request.token_string else None,
            namespace=getattr(claims, "namespace", None),
            service_account=getattr(claims, "service_account", None),
            generation=getattr(claims, "generation", None),
            reason=reason,
        )

    def authenticate(self, request: AuthRequest) -> AuthDecision:
        self.request_sequence += 1
        sequence = self.request_sequence
        fingerprint = self.fingerprint(request.token_string)
        cached = self.cache.get(fingerprint)

        if cached is not None and cached.is_fresh(request.now_ms):
            if cached.audience != request.audience:
                return self._decision(
                    request,
                    accepted=False,
                    code="AUDIENCE_MISMATCH",
                    latency_us=31 + sequence % 5,
                    cache_hit=True,
                    claims=cached,
                    reason=f"cached audience {cached.audience!r} != request {request.audience!r}",
                )
            if self.revocation.is_token_id_revoked(cached.token_id):
                self.cache.discard(fingerprint)
                return self._decision(
                    request,
                    accepted=False,
                    code="TOKEN_REVOKED",
                    latency_us=34 + sequence % 5,
                    cache_hit=True,
                    claims=cached,
                    reason="token is present in local revocation view",
                )
            if self.revocation.is_service_account_key_revoked(cached.namespace, cached.service_account_uid):
                self.cache.discard(fingerprint)
                return self._decision(
                    request,
                    accepted=False,
                    code="SERVICE_ACCOUNT_REVOKED",
                    latency_us=35 + sequence % 5,
                    cache_hit=True,
                    claims=cached,
                    reason="service account deletion is present in local revocation view",
                )
            return self._decision(
                request,
                accepted=True,
                code="AUTH_OK",
                latency_us=28 + (sequence % 7),
                cache_hit=True,
                claims=cached,
                reason="bounded authenticated cache entry is fresh and revocation-checked",
            )

        if cached is not None:
            self.cache.discard(fingerprint)

        try:
            claims = self.issuer.verify_string(request.token_string)
        except TokenError as exc:
            return self._decision(
                request,
                accepted=False,
                code=exc.code,
                latency_us=92 + sequence % 23,
                reason=str(exc),
            )

        if claims.audience != request.audience:
            return self._decision(
                request,
                accepted=False,
                code="AUDIENCE_MISMATCH",
                latency_us=126 + sequence % 19,
                claims=claims,
                reason=f"token audience {claims.audience!r} != requested {request.audience!r}",
            )
        if request.now_ms >= claims.expires_at_ms:
            return self._decision(
                request,
                accepted=False,
                code="TOKEN_EXPIRED",
                latency_us=118 + sequence % 19,
                claims=claims,
                reason=f"token expired at {claims.expires_at_ms} ms",
            )
        if request.now_ms < claims.issued_at_ms:
            return self._decision(
                request,
                accepted=False,
                code="TOKEN_NOT_YET_VALID",
                latency_us=118 + sequence % 19,
                claims=claims,
                reason=f"token becomes valid at {claims.issued_at_ms} ms",
            )
        if self.revocation.is_token_revoked(claims):
            return self._decision(
                request,
                accepted=False,
                code="TOKEN_REVOKED",
                latency_us=132 + sequence % 19,
                claims=claims,
                reason="token id is revoked",
            )
        if self.revocation.is_service_account_revoked(claims):
            return self._decision(
                request,
                accepted=False,
                code="SERVICE_ACCOUNT_REVOKED",
                latency_us=133 + sequence % 19,
                claims=claims,
                reason="service account is deleted and revoked",
            )

        entry = AuthCacheEntry(
            fingerprint=fingerprint,
            token_id=claims.token_id,
            namespace=claims.namespace,
            service_account=claims.service_account,
            service_account_uid=claims.service_account_uid,
            audience=claims.audience,
            generation=claims.generation,
            expires_at_ms=claims.expires_at_ms,
            cached_at_ms=request.now_ms,
            revocation_epoch=self.revocation_epoch,
        )
        self.cache.put(fingerprint, entry)
        return self._decision(
            request,
            accepted=True,
            code="AUTH_OK",
            latency_us=142 + (sequence % 29),
            cache_hit=False,
            claims=claims,
            reason="signature, audience, validity, identity and revocation checks passed",
        )

    def resource_snapshot(self) -> dict[str, Any]:
        return {
            "server_id": self.server_id,
            "cache": self.cache.memory_snapshot(),
            "revocation": self.revocation.memory_snapshot(),
            "revocation_epoch": self.revocation_epoch,
            "cache_invalidations": self.cache_invalidations,
            "request_count": self.request_sequence,
            "restart_count": self.restart_count,
        }


class ApiCluster:
    def __init__(self, issuer: TokenIssuer, config: ValidatorConfig | None = None, api_ids: list[str] | None = None) -> None:
        self.config = config or ValidatorConfig()
        self.issuer = issuer
        ids = api_ids or [f"api-{index + 1}" for index in range(3)]
        if len(ids) > self.config.max_api_servers:
            raise ValueError("API replica count exceeds configured cap")
        self.api_ids = list(ids)
        self.servers: dict[str, ApiServer] = {
            api_id: ApiServer(api_id, issuer, self.config) for api_id in self.api_ids
        }
        self.round_robin = 0

    def get(self, api_id: str) -> ApiServer:
        return self.servers[api_id]

    def authenticate(self, request: AuthRequest) -> AuthDecision:
        api_id = request.requested_api_id
        if api_id is None:
            api_id = self.api_ids[self.round_robin % len(self.api_ids)]
            self.round_robin += 1
        if api_id not in self.servers:
            raise KeyError(f"unknown API server: {api_id}")
        return self.servers[api_id].authenticate(request)

    def restart(self, api_id: str, now_ms: int) -> None:
        self.servers[api_id].restart(now_ms)

    def apply_revocation(self, record: RevocationRecord, api_id: str, now_ms: int | None = None) -> int:
        return self.servers[api_id].apply_revocation(record, now_ms)

    def resource_snapshot(self) -> dict[str, Any]:
        return {api_id: server.resource_snapshot() for api_id, server in self.servers.items()}
