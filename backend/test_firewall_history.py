#!/usr/bin/env python3
import copy
import unittest
from unittest.mock import AsyncMock

from fastapi import BackgroundTasks

from firewall_history import GENESIS, History, entry_hash, first_broken, seal_text


def chain(size):
    entries, previous = [], GENESIS
    for number in range(1, size + 1):
        entry = {
            "_id": number, "at": "2026-12-23T10:00:00+00:00", "user": "admin", "action": "create",
            "kind": "site", "name": f"Regla ñ{number}", "before": None, "after": {"enabled": True},
            "previous": previous,
        }
        previous = entry["hash"] = entry_hash(entry)
        entries.append(entry)
    return entries


class HistoryTests(unittest.TestCase):
    def test_intact_chain(self):
        self.assertIsNone(first_broken([]))
        self.assertIsNone(first_broken(chain(4)))

    def test_detects_any_alteration(self):
        for field, value in (("user", "otro"), ("after", {"enabled": False}), ("at", "2026-01-01"), ("name", "x")):
            with self.subTest(field=field):
                entries = chain(4)
                entries[1][field] = value
                self.assertEqual(first_broken(entries), 2)
                # Recalcular su huella no basta: la siguiente ya no encaja.
                entries[1]["hash"] = entry_hash(entries[1])
                self.assertEqual(first_broken(entries), 3)

    def test_detects_removed_entries(self):
        entries = chain(4)
        self.assertEqual(first_broken(entries[:1] + entries[2:]), 2)
        self.assertEqual(first_broken(entries[1:]), 1)

    def test_rewriting_the_chain_changes_the_sealed_text(self):
        original = chain(3)
        forged = copy.deepcopy(original)
        forged[0]["user"] = "otro"
        for number, entry in enumerate(forged):
            entry["previous"] = forged[number - 1]["hash"] if number else GENESIS
            entry["hash"] = entry_hash(entry)
        self.assertIsNone(first_broken(forged))
        self.assertNotEqual(seal_text(forged[-1]), seal_text(original[-1]))


class SealTests(unittest.IsolatedAsyncioTestCase):
    async def test_background_task_really_seals_the_entry(self):
        collection, sealed, tasks = AsyncMock(), [], BackgroundTasks()
        collection.find_one.return_value = None

        async def publish(text, save):
            sealed.append(text)
            await save({"$set": {"blockchain_status": "confirmed"}})

        # Como en main.py: una función normal que devuelve la corrutina.
        history = History(collection, seal=lambda text, save: publish(text, save))
        await history.record(tasks, "admin", "create", "site", None, {"name": "Regla"})
        await tasks()
        stored = collection.insert_one.await_args.args[0]
        self.assertEqual(sealed, [seal_text(stored)])
        collection.update_one.assert_awaited_once_with({"_id": 1}, {"$set": {"blockchain_status": "confirmed"}})


if __name__ == "__main__":
    unittest.main()
