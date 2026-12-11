import os
import tempfile
import threading
import unittest
from pathlib import Path

from kubelet_projected_token_rotation_validator.projection import KubeletProjector, NaiveProjectionBus, ProjectedVolume
from kubelet_projected_token_rotation_validator.tokens import TokenIssuer
from kubelet_projected_token_rotation_validator.models import VolumeIdentity


def identity(namespace: str, pod_uid: str, service_account_uid: str = "sa-uid") -> VolumeIdentity:
    return VolumeIdentity(
        namespace=namespace,
        service_account=f"{namespace}-sa",
        service_account_uid=service_account_uid,
        pod_name=f"{namespace}-pod",
        pod_uid=pod_uid,
        volume_name="kube-api-access",
    )


def issue(issuer: TokenIssuer, ident: VolumeIdentity, generation: int, now_ms: int = 0):
    return issuer.issue(
        namespace=ident.namespace,
        service_account=ident.service_account,
        service_account_uid=ident.service_account_uid,
        pod_name=ident.pod_name,
        pod_uid=ident.pod_uid,
        volume_name=ident.volume_name,
        audience="https://kubernetes.default.svc",
        generation=generation,
        issued_at_ms=now_ms,
        ttl_ms=3_600_000,
    )


class AtomicProjectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="kpt-projection-test-")
        self.root = Path(self.temp.name)
        self.issuer = TokenIssuer(secret=b"projection-test-secret")
        self.ident = identity("payments", "pod-pay-1")
        self.volume = ProjectedVolume(self.ident, self.root, audience="https://kubernetes.default.svc")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_atomic_symlink_switch_publishes_complete_current_token(self) -> None:
        first = issue(self.issuer, self.ident, 1, 0)
        self.volume.publish(first, 0)
        first_read = self.volume.read(10, self.issuer)
        self.assertTrue(first_read.accepted)
        self.assertEqual(first_read.generation, 1)
        self.assertTrue(self.volume.token_path.is_symlink())
        self.assertTrue(self.volume.data_link.is_symlink())
        self.assertEqual(os.readlink(self.volume.token_path), "..data/token")
        self.assertEqual(self.volume.token_path.read_text(encoding="utf-8").strip(), first.token_string)

        second = issue(self.issuer, self.ident, 2, 1_000)
        self.volume.publish(second, 1_000)
        second_read = self.volume.read(1_050, self.issuer)
        self.assertTrue(second_read.accepted)
        self.assertTrue(second_read.complete)
        self.assertEqual(second_read.generation, 2)
        self.assertEqual(second_read.token_id, second.claims.token_id)
        self.assertEqual(self.volume.real_token_path(), str((self.volume.versions_dir / f"gen-2-{second.claims.token_id}" / "token").resolve()))

    def test_concurrent_readers_never_observe_partial_or_invalid_version(self) -> None:
        initial = issue(self.issuer, self.ident, 1, 0)
        self.volume.publish(initial, 0)
        errors: list[str] = []
        stop = threading.Event()
        read_count = 0
        count_lock = threading.Lock()

        def reader() -> None:
            nonlocal read_count
            while not stop.is_set():
                result = self.volume.read(1_000, self.issuer)
                with count_lock:
                    read_count += 1
                if not result.accepted or not result.complete:
                    errors.append(f"{result.code}: {result.reason}")
                    return
                if result.generation not in {1, 2, 3, 4, 5, 6, 7, 8}:
                    errors.append(f"unexpected generation {result.generation}")
                    return

        threads = [threading.Thread(target=reader, daemon=True) for _ in range(6)]
        for thread in threads:
            thread.start()
        for generation in range(2, 9):
            token = issue(self.issuer, self.ident, generation, generation * 1_000)
            self.volume.publish(token, generation * 1_000)
        stop.set()
        for thread in threads:
            thread.join(timeout=5)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        self.assertGreater(read_count, 100)
        self.assertEqual(self.volume.failed_read_count, 0)

    def test_naive_direct_write_can_be_read_as_partial(self) -> None:
        bus = NaiveProjectionBus(self.root / "naive")
        token = issue(self.issuer, self.ident, 2, 1_000)
        cut = bus.write_partial("kube-api-access", token.token_string, fraction=0.42)
        claims, code, observed = bus.read_claims("kube-api-access", self.issuer)
        self.assertIsNone(claims)
        self.assertEqual(code, "TOKEN_MALFORMED")
        self.assertLess(observed, len(token.token_string.encode()))
        self.assertEqual(cut, len(token.token_string[:cut]))


class NamespaceIsolationTests(unittest.TestCase):
    def test_same_volume_name_has_distinct_pod_namespace_paths_and_claims(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kpt-ns-test-") as temporary:
            projector = KubeletProjector(Path(temporary))
            issuer = TokenIssuer(secret=b"namespace-test-secret")
            payments = identity("payments", "pod-pay-uid", "sa-pay-uid")
            billing = identity("billing", "pod-bil-uid", "sa-bil-uid")
            payments_token = issue(issuer, payments, 1)
            billing_token = issue(issuer, billing, 1)
            projector.publish(payments, payments_token, 0)
            projector.publish(billing, billing_token, 0)

            pay_read = projector.read(payments.key, 10, issuer)
            bil_read = projector.read(billing.key, 10, issuer)
            self.assertTrue(pay_read.accepted and bil_read.accepted)
            self.assertEqual(pay_read.namespace, "payments")
            self.assertEqual(bil_read.namespace, "billing")
            self.assertNotEqual(pay_read.fingerprint, bil_read.fingerprint)
            pay_path = projector.get(payments.key).real_token_path()
            bil_path = projector.get(billing.key).real_token_path()
            self.assertNotEqual(pay_path, bil_path)
            self.assertIn("pod-pay-uid", pay_path)
            self.assertIn("pod-bil-uid", bil_path)


if __name__ == "__main__":
    unittest.main()
