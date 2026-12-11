import unittest

from kubelet_projected_token_rotation_validator.errors import TokenSignatureError
from kubelet_projected_token_rotation_validator.tokens import TokenIssuer


def make_token(issuer: TokenIssuer | None = None, **overrides):
    issuer = issuer or TokenIssuer(secret=b"test-secret")
    kwargs = dict(
        namespace="payments",
        service_account="payment-api",
        service_account_uid="sa-1",
        pod_name="payment-pod",
        pod_uid="pod-1",
        volume_name="kube-api-access",
        audience="https://kubernetes.default.svc",
        generation=1,
        issued_at_ms=1_000,
        ttl_ms=3_600_000,
    )
    kwargs.update(overrides)
    return issuer.issue(**kwargs)


class TokenModelTests(unittest.TestCase):
    def test_signed_token_round_trips_claims(self) -> None:
        issuer = TokenIssuer(secret=b"test-secret")
        token = make_token(issuer)
        claims = issuer.verify_string(token.token_string)
        self.assertEqual(claims.namespace, "payments")
        self.assertEqual(claims.subject, "system:serviceaccount:payments:payment-api")
        self.assertEqual(claims.identity_key, "payments/sa-1")
        self.assertEqual(claims.generation, 1)
        self.assertEqual(claims.expires_at_ms, 3_601_000)
        self.assertEqual(len(token.sha256_fingerprint), 64)

    def test_tampered_signature_is_rejected(self) -> None:
        issuer = TokenIssuer(secret=b"test-secret")
        token = make_token(issuer)
        header, payload, signature = token.token_string.split(".")
        tampered = ".".join([header, payload, signature[:-2] + ("AA" if not signature.endswith("AA") else "BB")])
        with self.assertRaises(TokenSignatureError):
            issuer.verify_string(tampered)

    def test_other_issuer_secret_rejects_token(self) -> None:
        token = make_token(TokenIssuer(secret=b"one-secret"))
        other = TokenIssuer(secret=b"different-secret")
        with self.assertRaises(TokenSignatureError):
            other.verify_string(token.token_string)

    def test_malformed_and_truncated_tokens_are_rejected(self) -> None:
        issuer = TokenIssuer(secret=b"test-secret")
        token = make_token(issuer)
        with self.assertRaises(Exception):
            issuer.verify_string(token.token_string[: int(len(token.token_string) * 0.42)])
        with self.assertRaises(Exception):
            issuer.verify_string("not-a-jwt")

    def test_audience_and_identity_are_embedded(self) -> None:
        token = make_token(audience="https://metrics.example", namespace="monitoring")
        claims = TokenIssuer(secret=b"test-secret").verify_string(token.token_string)
        self.assertEqual(claims.audience, "https://metrics.example")
        self.assertEqual(claims.namespace, "monitoring")


if __name__ == "__main__":
    unittest.main()
