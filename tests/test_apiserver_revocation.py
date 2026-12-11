import unittest

from kubelet_projected_token_rotation_validator.apiserver import ApiCluster
from kubelet_projected_token_rotation_validator.config import ValidatorConfig
from kubelet_projected_token_rotation_validator.models import AuthRequest, RevocationRecord
from kubelet_projected_token_rotation_validator.revocation import RevocationManager
from kubelet_projected_token_rotation_validator.tokens import TokenIssuer

AUDIENCE = "https://kubernetes.default.svc"
API_IDS = ["api-1", "api-2", "api-3"]


def make_token(issuer: TokenIssuer, *, namespace: str = "payments", uid: str = "sa-1"):
    return issuer.issue(
        namespace=namespace,
        service_account="payment-api",
        service_account_uid=uid,
        pod_name="payment-pod",
        pod_uid="pod-1",
        volume_name="kube-api-access",
        audience=AUDIENCE,
        generation=1,
        issued_at_ms=0,
        ttl_ms=3_600_000,
    )


def request(token_string: str, now_ms: int, api_id: str, audience: str = AUDIENCE, request_id: str = "req"):
    return AuthRequest(
        request_id=request_id,
        token_string=token_string,
        audience=audience,
        now_ms=now_ms,
        requested_api_id=api_id,
    )


class ApiCacheTests(unittest.TestCase):
    def test_cache_hit_and_wrong_audience_does_not_poison_cache(self) -> None:
        issuer = TokenIssuer(secret=b"api-test-secret")
        cluster = ApiCluster(issuer, api_ids=["api-1"])
        token = make_token(issuer)

        first = cluster.authenticate(request(token.token_string, 10, "api-1", request_id="first"))
        second = cluster.authenticate(request(token.token_string, 11, "api-1", request_id="second"))
        wrong_audience = cluster.authenticate(
            request(token.token_string, 12, "api-1", audience="https://wrong.example", request_id="bad-aud")
        )
        correct_after = cluster.authenticate(request(token.token_string, 13, "api-1", request_id="after-bad"))

        self.assertTrue(first.accepted)
        self.assertFalse(first.cache_hit)
        self.assertTrue(second.accepted)
        self.assertTrue(second.cache_hit)
        self.assertFalse(wrong_audience.accepted)
        self.assertEqual(wrong_audience.code, "AUDIENCE_MISMATCH")
        self.assertTrue(correct_after.accepted)
        self.assertTrue(correct_after.cache_hit)

    def test_restart_clears_cache_but_token_remains_valid(self) -> None:
        issuer = TokenIssuer(secret=b"api-restart-secret")
        cluster = ApiCluster(issuer, api_ids=["api-2"])
        token = make_token(issuer)
        cluster.authenticate(request(token.token_string, 10, "api-2"))
        cluster.restart("api-2", 20)
        decision = cluster.authenticate(request(token.token_string, 30, "api-2"))
        self.assertTrue(decision.accepted)
        self.assertFalse(decision.cache_hit)
        self.assertEqual(cluster.get("api-2").restart_count, 1)

    def test_expired_and_malformed_requests_are_rejected(self) -> None:
        issuer = TokenIssuer(secret=b"api-negative-secret")
        cluster = ApiCluster(issuer, api_ids=["api-1"])
        expired = issuer.issue(
            namespace="payments", service_account="payment-api", service_account_uid="sa-1",
            pod_name="p", pod_uid="pod-1", volume_name="kube-api-access", audience=AUDIENCE,
            generation=1, issued_at_ms=0, ttl_ms=1_000,
        )
        expired_decision = cluster.authenticate(request(expired.token_string, 2_000, "api-1"))
        malformed_decision = cluster.authenticate(request("partial.token", 2_000, "api-1"))
        self.assertEqual(expired_decision.code, "TOKEN_EXPIRED")
        self.assertEqual(malformed_decision.code, "TOKEN_MALFORMED")


class RevocationFanoutTests(unittest.TestCase):
    def test_token_revocation_invalidates_cache(self) -> None:
        issuer = TokenIssuer(secret=b"revocation-token-secret")
        cluster = ApiCluster(issuer, api_ids=["api-1"])
        token = make_token(issuer)
        cluster.authenticate(request(token.token_string, 0, "api-1"))
        record = RevocationRecord(
            revocation_id="rev-token-1", scope="token", reason="rotation", requested_at_ms=100,
            namespace="payments", service_account="payment-api", service_account_uid="sa-1",
            token_id=token.claims.token_id, generation=1,
        )
        invalidated = cluster.get("api-1").apply_revocation(record, 100)
        decision = cluster.authenticate(request(token.token_string, 101, "api-1"))
        self.assertEqual(invalidated, 1)
        self.assertFalse(decision.accepted)
        self.assertEqual(decision.code, "TOKEN_REVOKED")

    def test_service_account_deletion_converges_across_replicas_within_bound(self) -> None:
        issuer = TokenIssuer(secret=b"sa-deletion-secret")
        config = ValidatorConfig()
        cluster = ApiCluster(issuer, config, API_IDS)
        manager = RevocationManager(config)
        token = make_token(issuer)

        for api_id in API_IDS:
            decision = cluster.authenticate(request(token.token_string, 0, api_id, request_id=f"warm-{api_id}"))
            self.assertTrue(decision.accepted)

        record = RevocationRecord(
            revocation_id="rev-sa-1", scope="service_account", reason="serviceaccount_deleted",
            requested_at_ms=0, namespace="payments", service_account="payment-api",
            service_account_uid="sa-1", deletion_epoch=1,
        )
        waiters = manager.request_revocation(
            record, API_IDS, 0,
            delivery_delays_ms={"api-1": 10, "api-2": 30, "api-3": 50},
        )
        self.assertEqual(len(waiters), 3)

        first = manager.drain_due(20, cluster.apply_revocation)
        self.assertEqual([waiter.api_id for waiter in first], ["api-1"])
        wave1 = {api_id: cluster.authenticate(request(token.token_string, 20, api_id, request_id=f"w1-{api_id}"))
                 for api_id in API_IDS}
        self.assertEqual(wave1["api-1"].code, "SERVICE_ACCOUNT_REVOKED")
        self.assertTrue(wave1["api-2"].accepted and wave1["api-3"].accepted)

        second = manager.drain_due(40, cluster.apply_revocation)
        self.assertEqual([waiter.api_id for waiter in second], ["api-2"])
        wave2 = {api_id: cluster.authenticate(request(token.token_string, 40, api_id, request_id=f"w2-{api_id}"))
                 for api_id in API_IDS}
        self.assertEqual(wave2["api-1"].code, "SERVICE_ACCOUNT_REVOKED")
        self.assertEqual(wave2["api-2"].code, "SERVICE_ACCOUNT_REVOKED")
        self.assertTrue(wave2["api-3"].accepted)

        third = manager.drain_due(60, cluster.apply_revocation)
        self.assertEqual([waiter.api_id for waiter in third], ["api-3"])
        final = {api_id: cluster.authenticate(request(token.token_string, 60, api_id, request_id=f"final-{api_id}"))
                 for api_id in API_IDS}
        self.assertTrue(all(not decision.accepted for decision in final.values()))
        self.assertTrue(all(decision.code == "SERVICE_ACCOUNT_REVOKED" for decision in final.values()))
        self.assertLessEqual(60, config.revocation_convergence_deadline_ms)


if __name__ == "__main__":
    unittest.main()
