import unittest

from kubelet_projected_token_rotation_validator.bounded import (
    BoundedLRUCache,
    BoundedQueue,
    BoundedRing,
)
from kubelet_projected_token_rotation_validator.errors import CapacityExceeded


class BoundedContainerTests(unittest.TestCase):
    def test_lru_entry_and_byte_caps_are_never_exceeded(self) -> None:
        cache = BoundedLRUCache[str, bytes]("test-cache", max_entries=4, max_bytes=200)
        for index in range(20):
            cache.put(f"key-{index}", b"x" * 32)
        snapshot = cache.memory_snapshot()
        self.assertLessEqual(len(cache), 4)
        self.assertLessEqual(snapshot["peak_entries"], 4)
        self.assertLessEqual(snapshot["peak_bytes"], 200)
        self.assertGreater(snapshot["evictions"], 0)

    def test_lru_evicts_oldest_and_preserves_newest(self) -> None:
        cache = BoundedLRUCache[str, int]("lru", max_entries=2)
        cache.put("a", 1)
        cache.put("b", 2)
        self.assertEqual(cache.get("a"), 1)
        cache.put("c", 3)
        self.assertNotIn("b", cache)
        self.assertIn("a", cache)
        self.assertIn("c", cache)

    def test_queue_hard_cap_rejects_overflow(self) -> None:
        queue = BoundedQueue[str]("queue", max_entries=2)
        queue.append("a")
        queue.append("b")
        with self.assertRaises(CapacityExceeded):
            queue.append("c")
        self.assertEqual(queue.memory_snapshot()["rejections"], 1)
        self.assertEqual(queue.popleft(), "a")
        self.assertEqual(len(queue), 1)

    def test_queue_byte_cap_rejects_oversized_item(self) -> None:
        queue = BoundedQueue[bytes]("byte-queue", max_entries=10, max_bytes=32)
        with self.assertRaises(CapacityExceeded):
            queue.append(b"x" * 128)

    def test_ring_evicts_oldest_by_entry_and_byte_budget(self) -> None:
        ring = BoundedRing[str]("ring", capacity=3, max_bytes=120)
        for index in range(10):
            ring.append(f"event-{index:02d}-" + "y" * 20)
        snapshot = ring.memory_snapshot()
        self.assertLessEqual(len(ring), 3)
        self.assertLessEqual(snapshot["peak_bytes"], 120)
        self.assertTrue(ring.snapshot()[-1].startswith("event-09"))


if __name__ == "__main__":
    unittest.main()
