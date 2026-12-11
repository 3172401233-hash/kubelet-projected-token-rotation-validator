"""Self-contained signed projected-service-account token model.

The validator does not contact Kubernetes.  Tokens use the same compact
header.payload.signature shape as a JWT and HMAC-SHA256 so parsing, tamper
detection, expiry and audience checks are executable in the standard library.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass, field
from typing import Any

from .errors import TokenParseError, TokenSignatureError


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64url_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    try:
        return base64.urlsafe_b64decode(value + padding)
    except Exception as exc:  # pragma: no cover - defensive decoding boundary
        raise TokenParseError("token is not valid base64url") from exc


def canonical_json(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


@dataclass(frozen=True, slots=True)
class TokenClaims:
    issuer: str
    audience: str
    namespace: str
    service_account: str
    service_account_uid: str
    pod_name: str
    pod_uid: str
    volume_name: str
    token_id: str
    generation: int
    issued_at_ms: int
    expires_at_ms: int
    sa_deletion_epoch: int = 0

    @property
    def subject(self) -> str:
        return f"system:serviceaccount:{self.namespace}:{self.service_account}"

    @property
    def identity_key(self) -> str:
        return f"{self.namespace}/{self.service_account_uid}"

    def to_payload(self) -> dict[str, Any]:
        return {
            "iss": self.issuer,
            "aud": self.audience,
            "sub": self.subject,
            "iat": self.issued_at_ms // 1000,
            "nbf": self.issued_at_ms // 1000,
            "exp": self.expires_at_ms // 1000,
            "jti": self.token_id,
            "k8s": {
                "namespace": self.namespace,
                "serviceaccount": {"name": self.service_account, "uid": self.service_account_uid},
                "pod": {"name": self.pod_name, "uid": self.pod_uid},
                "volume": self.volume_name,
                "generation": self.generation,
                "sa_deletion_epoch": self.sa_deletion_epoch,
            },
        }

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> "TokenClaims":
        try:
            k8s = payload["k8s"]
            sa = k8s["serviceaccount"]
            pod = k8s["pod"]
            return cls(
                issuer=str(payload["iss"]),
                audience=str(payload["aud"]),
                namespace=str(k8s["namespace"]),
                service_account=str(sa["name"]),
                service_account_uid=str(sa["uid"]),
                pod_name=str(pod["name"]),
                pod_uid=str(pod["uid"]),
                volume_name=str(k8s["volume"]),
                token_id=str(payload["jti"]),
                generation=int(k8s["generation"]),
                issued_at_ms=int(payload["iat"]) * 1000,
                expires_at_ms=int(payload["exp"]) * 1000,
                sa_deletion_epoch=int(k8s.get("sa_deletion_epoch", 0)),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise TokenParseError("token claims are missing or malformed") from exc

    def memory_size(self) -> int:
        return 224 + sum(
            len(value.encode("utf-8"))
            for value in (
                self.issuer,
                self.audience,
                self.namespace,
                self.service_account,
                self.service_account_uid,
                self.pod_name,
                self.pod_uid,
                self.volume_name,
                self.token_id,
            )
        )


@dataclass(frozen=True, slots=True)
class Token:
    claims: TokenClaims
    token_string: str
    signature: bytes
    sha256_fingerprint: str = field(init=False)

    def __post_init__(self) -> None:
        digest = hashlib.sha256(self.token_string.encode("utf-8")).hexdigest()
        object.__setattr__(self, "sha256_fingerprint", digest)

    def memory_size(self) -> int:
        return self.claims.memory_size() + len(self.token_string.encode("utf-8")) + len(self.signature) + 96

    def as_public_dict(self) -> dict[str, Any]:
        return {
            "token_id": self.claims.token_id,
            "fingerprint": self.sha256_fingerprint,
            "namespace": self.claims.namespace,
            "service_account": self.claims.service_account,
            "service_account_uid": self.claims.service_account_uid,
            "pod_uid": self.claims.pod_uid,
            "audience": self.claims.audience,
            "generation": self.claims.generation,
            "issued_at_ms": self.claims.issued_at_ms,
            "expires_at_ms": self.claims.expires_at_ms,
        }


class TokenIssuer:
    """Issues and verifies compact signed projected tokens."""

    def __init__(self, secret: bytes | None = None, *, issuer: str = "https://kubernetes.example/issuer") -> None:
        self.secret = secret or secrets.token_bytes(32)
        self.issuer = issuer
        self._sequence = 0

    def issue(
        self,
        *,
        namespace: str,
        service_account: str,
        service_account_uid: str,
        pod_name: str,
        pod_uid: str,
        volume_name: str,
        audience: str,
        generation: int,
        issued_at_ms: int,
        ttl_ms: int,
        sa_deletion_epoch: int = 0,
    ) -> Token:
        if ttl_ms <= 0:
            raise ValueError("token TTL must be positive")
        self._sequence += 1
        token_id = (
            f"tok-{namespace}-{service_account}-g{generation}-{self._sequence:04d}-"
            f"{hashlib.sha256((service_account_uid + pod_uid).encode()).hexdigest()[:10]}"
        )
        claims = TokenClaims(
            issuer=self.issuer,
            audience=audience,
            namespace=namespace,
            service_account=service_account,
            service_account_uid=service_account_uid,
            pod_name=pod_name,
            pod_uid=pod_uid,
            volume_name=volume_name,
            token_id=token_id,
            generation=generation,
            issued_at_ms=issued_at_ms,
            expires_at_ms=issued_at_ms + ttl_ms,
            sa_deletion_epoch=sa_deletion_epoch,
        )
        header = {"alg": "HS256", "typ": "JWT"}
        header_b64 = b64url_encode(canonical_json(header))
        payload_b64 = b64url_encode(canonical_json(claims.to_payload()))
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        signature = hmac.new(self.secret, signing_input, hashlib.sha256).digest()
        signature_b64 = b64url_encode(signature)
        token_string = f"{header_b64}.{payload_b64}.{signature_b64}"
        return Token(claims=claims, token_string=token_string, signature=signature)

    def parse(self, token_string: str, *, verify_signature: bool = True) -> TokenClaims:
        if not isinstance(token_string, str) or token_string.count(".") != 2:
            raise TokenParseError("token must contain exactly header.payload.signature")
        header_b64, payload_b64, signature_b64 = token_string.split(".")
        try:
            header = json.loads(b64url_decode(header_b64).decode("utf-8"))
            payload = json.loads(b64url_decode(payload_b64).decode("utf-8"))
            signature = b64url_decode(signature_b64)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TokenParseError("token segments are not valid encoded JSON") from exc
        if header.get("alg") != "HS256" or header.get("typ") != "JWT":
            raise TokenParseError("unsupported token header")
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected = hmac.new(self.secret, signing_input, hashlib.sha256).digest()
        if verify_signature and not hmac.compare_digest(signature, expected):
            raise TokenSignatureError("token signature does not match issuer key")
        claims = TokenClaims.from_payload(payload)
        if claims.issuer != self.issuer:
            raise TokenParseError("unexpected token issuer")
        return claims

    def verify_string(self, token_string: str) -> TokenClaims:
        return self.parse(token_string, verify_signature=True)
