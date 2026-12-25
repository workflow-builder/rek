import tempfile
import unittest
from pathlib import Path

from rek_agent.control import DurableQueue
from rek_agent.experiments import RequestSpec


class DurableQueueTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "control.db"
        self.queue = DurableQueue(self.path)
        self.addCleanup(lambda: self.queue.close())
        self.run = self.queue.create_run("synthetic-target")

    def test_priority_dedup_and_completion(self):
        low, created_low = self.queue.add_intent(self.run, "worker", "skill", "low", priority=1)
        high, created_high = self.queue.add_intent(self.run, "worker", "skill", "high", priority=10)
        duplicate, created_duplicate = self.queue.add_intent(self.run, "worker", "skill", "high", priority=10)
        self.assertTrue(created_low and created_high)
        self.assertFalse(created_duplicate)
        self.assertEqual(duplicate, high)
        claimed = self.queue.claim(self.run, "worker-a")
        self.assertEqual(claimed.id, high)
        self.queue.complete(high, "worker-a", "done")
        self.assertEqual(self.queue.get_intent(high).result, "done")
        self.assertEqual(self.queue.claim(self.run, "worker-a").id, low)

    def test_dependencies_block_until_parent_completion(self):
        parent, _ = self.queue.add_intent(self.run, "parent", "recon", "parent")
        child, _ = self.queue.add_intent(self.run, "child", "test", "child", depends_on=[parent])
        self.assertEqual(self.queue.claim(self.run, "worker").id, parent)
        self.assertIsNone(self.queue.claim(self.run, "other"))
        self.queue.complete(parent, "worker")
        self.assertEqual(self.queue.claim(self.run, "other").id, child)

    def test_stale_lease_recovers_after_reconnect(self):
        intent, _ = self.queue.add_intent(self.run, "worker", "skill", "recover")
        claimed = self.queue.claim(self.run, "crashed-worker", lease_seconds=0)
        self.assertEqual(claimed.id, intent)
        self.queue.close()
        self.queue = DurableQueue(self.path)
        recovered = self.queue.claim(self.run, "new-worker")
        self.assertEqual(recovered.id, intent)
        self.assertEqual(recovered.attempts, 2)

    def test_retry_attempts_and_failed_run(self):
        intent, _ = self.queue.add_intent(self.run, "worker", "skill", "retry", max_attempts=2)
        self.queue.claim(self.run, "worker")
        self.assertEqual(self.queue.fail(intent, "worker", "transient"), "queued")
        self.assertEqual(self.queue.claim(self.run, "worker").attempts, 2)
        self.assertEqual(self.queue.fail(intent, "worker", "fatal"), "failed")
        self.assertEqual(self.queue.finish(self.run), "failed")

    def test_pause_resume_heartbeat_cancel_and_counters(self):
        intent, _ = self.queue.add_intent(self.run, "worker", "skill", "pause")
        self.queue.pause(self.run)
        self.assertIsNone(self.queue.claim(self.run, "worker"))
        self.queue.resume(self.run)
        self.queue.claim(self.run, "worker")
        self.assertTrue(self.queue.heartbeat(intent, "worker"))
        self.assertEqual(self.queue.increment(self.run, "requests", 4), 4)
        self.queue.complete(intent, "worker")
        self.assertEqual(self.queue.run_snapshot(self.run)["counters"]["requests"], 4)
        other = self.queue.create_run("other-target")
        queued, _ = self.queue.add_intent(other, "worker", "skill", "cancel")
        self.queue.cancel(other)
        self.assertEqual(self.queue.get_intent(queued).state, "cancelled")
        self.assertEqual(self.queue.finish(other), "cancelled")

    def test_negative_memory_is_request_and_identity_specific(self):
        request = RequestSpec("GET", "https://example.com/users/2?q=test", context="alice")
        self.queue.record_negative(self.run, "xss", request, 42)
        self.assertTrue(self.queue.has_negative(self.run, "xss", request))
        self.assertFalse(self.queue.has_negative(self.run, "xss", RequestSpec(
            "GET", "https://example.com/users/2?q=test", context="bob"
        )))
        self.assertFalse(self.queue.has_negative(self.run, "sqli", request))


if __name__ == "__main__":
    unittest.main()
