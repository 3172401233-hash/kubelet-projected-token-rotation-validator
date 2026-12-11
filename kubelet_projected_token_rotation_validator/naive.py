"""Unsafe control implementation that reproduces the task's failure modes."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from .errors import TokenError
from .projection import NaiveProjectionBus
from .tokens import TokenIssuer


class NaiveAuthApi:
    """Deliberately simplified API replica with an unbounded positive cache."""

    def __init__(self, server_id: str, issuer: TokenIssuer) -> None:
        self.server_id = server_id
        self.issuer = issuer
        self.cache: dict[str, Any] = {}

    def authenticate(self, token_string: str, audience: str, now_ms: int) -> dict[str, Any]:
        fingerprint = hashlib.sha256(token_string.encode()).hexdigest()
        cached = self.cache.get(fingerprint)
        if cached is not None:
            claims = cached
            cache_hit = True
        else:
            try:
                claims = self.issuer.verify_string(token_string)
            except TokenError as exc:
                return {"accepted": False, "code": exc.code, "api_id": self.server_id, "cache_hit": False}
            self.cache[fingerprint] = claims
            cache_hit = False

        if claims.audience != audience:
            return {"accepted": False, "code": "AUDIENCE_MISMATCH", "api_id": self.server_id,
                    "cache_hit": cache_hit, "namespace": claims.namespace}
        if now_ms >= claims.expires_at_ms:
            return {"accepted": False, "code": "TOKEN_EXPIRED", "api_id": self.server_id,
                    "cache_hit": cache_hit, "namespace": claims.namespace}
        return {
            "accepted": True,
            "code": "AUTH_OK",
            "api_id": self.server_id,
            "cache_hit": cache_hit,
            "token_id": claims.token_id,
            "namespace": claims.namespace,
            "service_account": claims.service_account,
            "generation": claims.generation,
        }


def run_naive_control(issuer: TokenIssuer, root: Path | str) -> dict[str, Any]:
    root_path = Path(root)
    root_path.mkdir(parents=True, exist_ok=True)
    bus = NaiveProjectionBus(root_path / "projection")
    audience = "https://kubernetes.default.svc"

    payment_old = issuer.issue(
        namespace="payments", service_account="payment-api", service_account_uid="sa-pay-naive",
        pod_name="payment-old", pod_uid="pod-pay-naive", volume_name="kube-api-access",
        audience=audience, generation=1, issued_at_ms=0, ttl_ms=3_600_000,
    )
    payment_new = issuer.issue(
        namespace="payments", service_account="payment-api", service_account_uid="sa-pay-naive",
        pod_name="payment-new", pod_uid="pod-pay-naive", volume_name="kube-api-access",
        audience=audience, generation=2, issued_at_ms=1_000, ttl_ms=3_600_000,
    )
    billing_token = issuer.issue(
        namespace="billing", service_account="billing-api", service_account_uid="sa-bil-naive",
        pod_name="billing-pod", pod_uid="pod-bil-naive", volume_name="kube-api-access",
        audience=audience, generation=1, issued_at_ms=0, ttl_ms=3_600_000,
    )

    pathologies: list[dict[str, Any]] = []

    partial_cut = bus.write_partial("kube-api-access", payment_new.token_string, fraction=0.42)
    partial_claims, partial_code, partial_bytes = bus.read_claims("kube-api-access", issuer)
    partial_observed = partial_claims is None and partial_code in {"TOKEN_MALFORMED", "BAD_SIGNATURE"}
    pathologies.append({
        "code": "PARTIAL_TOKEN_READ",
        "reproduced": bool(partial_observed),
        "detail": f"reader observed {partial_bytes} bytes of a {len(payment_new.token_string)}-byte update; parser={partial_code}",
        "actual_code": partial_code,
        "partial_bytes": partial_bytes,
        "full_bytes": len(payment_new.token_string.encode()),
        "cut_prefix_bytes": partial_cut,
    })

    bus.write_full("kube-api-access", payment_new.token_string)
    cross_claims, cross_code, _ = bus.read_claims("kube-api-access", issuer)
    cross_leak = (
        cross_claims is not None
        and cross_claims.namespace == "payments"
        and cross_claims.service_account_uid == "sa-pay-naive"
        and billing_token.claims.namespace == "billing"
    )
    pathologies.append({
        "code": "CROSS_NAMESPACE_PATH_REUSE",
        "reproduced": bool(cross_leak),
        "detail": "billing-namespace reader used the same volume name/path and parsed the payments token",
        "observed_namespace": getattr(cross_claims, "namespace", None),
        "expected_namespace": "billing",
        "observed_token_id": getattr(cross_claims, "token_id", None),
        "reader_code": cross_code,
        "shared_path": str(bus.path_for("kube-api-access")),
    })

    api_ids = ["api-1", "api-2", "api-3"]
    apis = {api_id: NaiveAuthApi(api_id, issuer) for api_id in api_ids}
    for api_id in ("api-1", "api-2"):
        apis[api_id].authenticate(payment_old.token_string, audience, 0)

    old_results = [
        apis[api_id].authenticate(payment_old.token_string, audience, 2_700)
        for api_id in api_ids
    ]
    old_accepted = [item["api_id"] for item in old_results if item.get("accepted")]
    pathologies.append({
        "code": "STALE_OLD_TOKEN_ACCEPTED_AFTER_REVOCATION",
        "reproduced": len(old_accepted) == len(api_ids),
        "detail": "control plane revoked generation 1 but naive API caches/validators never received revocation",
        "accepted_api_ids": old_accepted,
        "results": old_results,
    })

    for api in apis.values():
        api.authenticate(payment_new.token_string, audience, 3_000)
    deletion_results = [
        apis[api_id].authenticate(payment_new.token_string, audience, 3_720)
        for api_id in api_ids
    ]
    deletion_accepted = [item["api_id"] for item in deletion_results if item.get("accepted")]
    pathologies.append({
        "code": "SA_DELETION_CACHE_STILL_ACCEPTED",
        "reproduced": len(deletion_accepted) == len(api_ids),
        "detail": "ServiceAccount was deleted but unbounded positive caches and missing revocation fanout still accepted its token",
        "accepted_api_ids": deletion_accepted,
        "results": deletion_results,
    })

    reproduced_codes = [item["code"] for item in pathologies if item["reproduced"]]
    return {
        "pathology_count": len(reproduced_codes),
        "required_pathology_count": 4,
        "control_reproduction_ok": len(reproduced_codes) == 4,
        "codes": reproduced_codes,
        "pathologies": pathologies,
        "deliberate_unbounded_cache_entries": sum(len(api.cache) for api in apis.values()),
    }
