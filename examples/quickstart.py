#!/usr/bin/env python3
"""Minimal end-to-end example for atomic token projection and API validation."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kubelet_projected_token_rotation_validator.apiserver import ApiCluster
from kubelet_projected_token_rotation_validator.models import AuthRequest, VolumeIdentity
from kubelet_projected_token_rotation_validator.projection import ProjectedVolume
from kubelet_projected_token_rotation_validator.tokens import TokenIssuer


def main() -> int:
    audience = "https://kubernetes.default.svc"
    identity = VolumeIdentity(
        namespace="payments",
        service_account="payment-api",
        service_account_uid="sa-pay-quickstart",
        pod_name="payment-api-quickstart",
        pod_uid="pod-pay-quickstart",
        volume_name="kube-api-access",
    )
    issuer = TokenIssuer(secret=b"quickstart-only-test-secret")
    cluster = ApiCluster(issuer, api_ids=["api-1"])

    with tempfile.TemporaryDirectory(prefix="kpt-quickstart-") as temporary:
        volume = ProjectedVolume(identity, Path(temporary), audience=audience)
        old_token = issuer.issue(
            namespace=identity.namespace,
            service_account=identity.service_account,
            service_account_uid=identity.service_account_uid,
            pod_name=identity.pod_name,
            pod_uid=identity.pod_uid,
            volume_name=identity.volume_name,
            audience=audience,
            generation=1,
            issued_at_ms=0,
            ttl_ms=3_600_000,
        )
        volume.publish(old_token, 0)
        first_read = volume.read(10, issuer)

        new_token = issuer.issue(
            namespace=identity.namespace,
            service_account=identity.service_account,
            service_account_uid=identity.service_account_uid,
            pod_name=identity.pod_name,
            pod_uid=identity.pod_uid,
            volume_name=identity.volume_name,
            audience=audience,
            generation=2,
            issued_at_ms=1_000,
            ttl_ms=3_600_000,
        )
        volume.publish(new_token, 1_000)
        new_read = volume.read(1_050, issuer)

        request = AuthRequest(
            request_id="quickstart-auth",
            token_string=new_token.token_string,
            audience=audience,
            now_ms=1_100,
            requested_api_id="api-1",
        )
        decision = cluster.authenticate(request)

    payload = {
        "first_read_generation": first_read.generation,
        "new_read_complete": new_read.complete,
        "new_read_generation": new_read.generation,
        "authentication_accepted": decision.accepted,
        "authentication_code": decision.code,
        "subject": f"system:serviceaccount:{identity.namespace}:{identity.service_account}",
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0 if new_read.accepted and decision.accepted else 1


if __name__ == "__main__":
    raise SystemExit(main())
