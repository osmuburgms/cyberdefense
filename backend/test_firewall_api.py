#!/usr/bin/env python3
import unittest
from datetime import datetime, timedelta, timezone

from firewall_api import SiteRuleModel, normalize_domain, site_policy, site_state


NOW = datetime(2026, 12, 23, tzinfo=timezone.utc)


def site(**values):
    return SiteRuleModel(**{"name": "regla", "action": "block", **values}).model_dump()


class SiteRuleTests(unittest.TestCase):
    def test_normalizes_pasted_addresses(self):
        for value in ("https://www.YouTube.com/watch?v=1", "*.youtube.com", "youtube.com:443", " youtube.com. "):
            self.assertEqual(normalize_domain(value), "youtube.com")
        self.assertEqual(normalize_domain("https://m.youtube.com"), "m.youtube.com")

    def test_rejects_invalid_targets(self):
        for values in ({}, {"domains": ["com"]}, {"domains": ["1.1.1.1"]}, {"domains": ["a b.com"]},
                       {"services": ["Inexistente"]}, {"categories": ["nada"]},
                       {"domains": ["x.com"], "source": "lab1"}):
            with self.subTest(values=values), self.assertRaises(ValueError):
                site(**values)

    def test_policy_expands_catalog_and_skips_inactive(self):
        policy = site_policy([
            site(categories=["videos"], domains=["youtube.com", "ejemplo.com"], source="192.168.20.0/24"),
            site(domains=["a.com"], enabled=False),
            site(domains=["b.com"], expires_at=NOW - timedelta(seconds=1)),
        ], NOW)
        self.assertEqual(len(policy["rules"]), 1)
        domains = policy["rules"][0]["domains"]
        self.assertEqual(domains["googlevideo.com"], "YouTube")
        self.assertEqual(domains["youtube.com"], "YouTube")
        self.assertEqual(domains["ejemplo.com"], "ejemplo.com")

    def test_state_requires_the_loaded_version(self):
        rule = site(domains=["a.com"])
        self.assertEqual(site_state(rule, None, "v2", NOW), "unknown")
        self.assertEqual(site_state(rule, {"checked_at": NOW, "version": "v1"}, "v2", NOW), "pending")
        self.assertEqual(site_state(rule, {"checked_at": NOW, "version": "v2"}, "v2", NOW), "applied")
        self.assertEqual(site_state({**rule, "enabled": False}, {"checked_at": NOW, "version": "v2"}, "v2", NOW), "disabled")


if __name__ == "__main__":
    unittest.main()
