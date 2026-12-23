#!/usr/bin/env python3
import logging
import tempfile
import unittest
from pathlib import Path

from blocklists import MIN_DOMAINS, REFRESH_SECONDS, RETRY_SECONDS, Blocklists, parse


def sample(*extra):
    return "\n".join(["# comentario", *extra, *(f"sitio{number}.test" for number in range(MIN_DOMAINS))])


class BlocklistTests(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name)
        self.now = 1_000_000.0
        self.text = sample("malo.com")
        self.fetched = []
        self.wanted = [{"id": "threats", "urls": ["https://a", "https://b"]}]
        self.lists = self.create()

    def create(self):
        return Blocklists(self.directory, self.fetch, clock=lambda: self.now)

    def fetch(self, url):
        self.fetched.append(url)
        if self.text is None:
            raise OSError("sin red")
        return self.text

    def test_parses_both_formats_and_rejects_error_pages(self):
        domains = parse(sample("0.0.0.0 Malo.com # nota", "*.otro.net", "com", "1.2.3.4", "<html>"))
        self.assertIn("malo.com", domains)
        self.assertIn("otro.net", domains)
        self.assertEqual(len(domains), MIN_DOMAINS + 2)
        with self.assertRaises(ValueError):
            parse("410 Gone")

    def test_downloads_only_when_due_and_keeps_the_last_good_copy(self):
        self.lists.update(self.wanted)
        self.lists.update(self.wanted)
        self.assertEqual(self.fetched, ["https://a"])
        self.now += REFRESH_SECONDS
        self.text = None
        self.lists.update(self.wanted)
        self.lists.update(self.wanted)
        self.assertEqual(self.fetched, ["https://a", "https://a", "https://b"])
        self.assertIn("malo.com", self.lists.domains["threats"])
        self.assertEqual(self.lists.status["threats"]["error"], "sin red")
        self.now += RETRY_SECONDS
        self.text = sample("nuevo.com")
        self.lists.update(self.wanted)
        self.assertIn("nuevo.com", self.lists.domains["threats"])
        self.assertIsNone(self.lists.status["threats"]["error"])

    def test_restart_uses_the_local_copy_and_disabling_frees_it(self):
        self.lists.update(self.wanted)
        self.text = None
        restarted = self.create()
        restarted.update(self.wanted)
        self.assertEqual(len(self.fetched), 1)
        self.assertIn("malo.com", restarted.domains["threats"])
        restarted.update([])
        self.assertEqual((restarted.domains, restarted.status), ({}, {}))


if __name__ == "__main__":
    unittest.main()
