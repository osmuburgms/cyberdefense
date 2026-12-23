#!/usr/bin/env python3
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from engine import RESYNC_SECONDS, Engine


class FakeRules:
    def __init__(self, docs):
        self.docs = docs

    def find(self):
        return list(self.docs)


class FakeStatus:
    doc = None

    def update_one(self, _query, update, upsert):
        self.doc = update["$set"]


def rule(rule_id, **extra):
    return {"_id": rule_id, "version": 1, "enabled": True, "expires_at": None,
            "action": "block", "source": "192.168.1.50", "destination": None,
            "protocol": "any", "ports": [], **extra}


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000.0
        self.error = None
        self.pushed = []
        self.rules = FakeRules([])
        self.status = FakeStatus()
        db = SimpleNamespace(firewall_rules=self.rules, firewall_status=self.status)
        self.engine = Engine(db, self.push, clock=lambda: self.now)

    def push(self, rules):
        self.pushed.append(rules)
        return self.error

    def test_only_active_rules_reach_the_switch(self):
        past = datetime.now(timezone.utc) - timedelta(minutes=1)
        self.rules.docs = [
            rule("a"),
            rule("b", enabled=False),
            # PyMongo devuelve fechas UTC sin zona horaria.
            rule("c", expires_at=past.replace(tzinfo=None)),
        ]
        self.engine.tick()
        self.assertEqual(len(self.pushed[-1]), 1)
        self.assertEqual(self.status.doc["rules"], {"a": 1})
        self.assertTrue(self.status.doc["ok"])

    def test_pushes_on_change_and_periodically(self):
        self.rules.docs = [rule("a")]
        self.engine.tick()
        self.engine.tick()
        self.assertEqual(len(self.pushed), 1)
        self.now += RESYNC_SECONDS
        self.engine.tick()
        self.assertEqual(len(self.pushed), 2)
        self.rules.docs = []
        self.engine.tick()
        self.assertEqual(self.pushed[-1], [])

    def test_retries_until_the_switch_confirms(self):
        self.rules.docs = [rule("a")]
        self.error = "No hay switches registrados"
        self.engine.tick()
        self.assertFalse(self.status.doc["ok"])
        self.error = None
        self.engine.tick()
        self.assertEqual(len(self.pushed), 2)
        self.assertTrue(self.status.doc["ok"])


if __name__ == "__main__":
    unittest.main()
