#!/usr/bin/env python3
import unittest

from engine import RESYNC_SECONDS, Engine


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000.0
        self.error = None
        self.online = True
        self.policy = {"version": "v1", "rules": [{"action": "block"}]}
        self.pushed = []
        self.reports = []
        self.engine = Engine(self.fetch, self.push, self.reports.append, clock=lambda: self.now)

    def fetch(self):
        if not self.online:
            raise OSError("sin backend")
        return self.policy

    def push(self, rules):
        self.pushed.append(rules)
        return self.error

    def test_pushes_on_change_and_periodically(self):
        self.engine.tick()
        self.engine.tick()
        self.assertEqual(len(self.pushed), 1)
        self.now += RESYNC_SECONDS
        self.engine.tick()
        self.assertEqual(len(self.pushed), 2)
        self.policy = {"version": "v2", "rules": []}
        self.engine.tick()
        self.assertEqual(self.pushed[-1], [])
        self.assertEqual(self.reports[-1], {"version": "v2", "error": None})

    def test_retries_until_the_switch_confirms(self):
        self.error = "No hay switches registrados"
        self.engine.tick()
        self.assertEqual(self.reports[-1]["error"], self.error)
        self.error = None
        self.engine.tick()
        self.assertEqual(len(self.pushed), 2)
        self.assertIsNone(self.reports[-1]["error"])

    def test_keeps_the_last_rules_without_backend(self):
        self.engine.tick()
        self.online = False
        self.now += RESYNC_SECONDS
        with self.assertRaises(OSError):
            self.engine.tick()
        self.assertEqual(self.pushed[-1], self.policy["rules"])


if __name__ == "__main__":
    unittest.main()
