#!/usr/bin/env python3
import unittest
from datetime import datetime, timedelta, timezone

from firewall_api import GroupModel, RuleModel, SiteRuleModel, rule_state
from firewall_policy import TIMEZONE, in_schedule, network_policy, normalize_domain, rule_phase, sensor_policy, site_policy


# Miércoles 23 de diciembre de 2026, 10:00 en Guayaquil.
NOW = datetime(2026, 12, 23, 10, 0, tzinfo=TIMEZONE).astimezone(timezone.utc)


def stored(model, rule_id="r1", **values):
    rule = model(**{"name": "regla", "action": "block", **values}).model_dump()
    return {**rule, "_id": rule_id, "version": 1}


class ValidationTests(unittest.TestCase):
    def test_normalizes_pasted_addresses(self):
        for value in ("https://www.YouTube.com/watch?v=1", "*.youtube.com", "youtube.com:443", " youtube.com. "):
            self.assertEqual(normalize_domain(value), "youtube.com")
        self.assertEqual(normalize_domain("https://m.youtube.com"), "m.youtube.com")

    def test_rejects_invalid_rules(self):
        for model, values in (
            (SiteRuleModel, {}),
            (SiteRuleModel, {"domains": ["com"]}),
            (SiteRuleModel, {"domains": ["1.1.1.1"]}),
            (SiteRuleModel, {"domains": ["a b.com"]}),
            (SiteRuleModel, {"services": ["Inexistente"]}),
            (SiteRuleModel, {"categories": ["nada"]}),
            (SiteRuleModel, {"domains": ["x.com"], "source": "lab1"}),
            (SiteRuleModel, {"domains": ["x.com"], "source": "192.168.1.1", "source_group": "g"}),
            (SiteRuleModel, {"domains": ["x.com"], "schedule": {"days": [], "start": "08:00", "end": "09:00"}}),
            (SiteRuleModel, {"domains": ["x.com"], "schedule": {"days": [1], "start": "8:00", "end": "25:00"}}),
            (RuleModel, {}),
            (RuleModel, {"source": "0.0.0.0/0"}),
            (RuleModel, {"destination": "1.1.1.1", "ports": [80]}),
        ):
            with self.subTest(values=values), self.assertRaises(ValueError):
                stored(model, **values)
        with self.assertRaises(ValueError):
            GroupModel(name="todos", members=["0.0.0.0/0"])


class ScheduleTests(unittest.TestCase):
    def at(self, day, hour, minute=0):
        return datetime(2026, 12, day, hour, minute, tzinfo=TIMEZONE)

    def test_working_hours(self):
        schedule = {"days": [0, 1, 2, 3, 4], "start": "08:00", "end": "17:00"}
        self.assertTrue(in_schedule(schedule, self.at(23, 8)))
        self.assertFalse(in_schedule(schedule, self.at(23, 7, 59)))
        self.assertFalse(in_schedule(schedule, self.at(23, 17)))
        self.assertFalse(in_schedule(schedule, self.at(26, 10)))  # sábado

    def test_overnight_belongs_to_the_starting_day(self):
        schedule = {"days": [4], "start": "22:00", "end": "06:00"}  # viernes
        self.assertTrue(in_schedule(schedule, self.at(25, 23)))
        self.assertTrue(in_schedule(schedule, self.at(26, 5, 59)))
        self.assertFalse(in_schedule(schedule, self.at(26, 23)))
        self.assertFalse(in_schedule(schedule, self.at(25, 5)))

    def test_whole_day(self):
        schedule = {"days": [2], "start": "00:00", "end": "00:00"}
        self.assertTrue(in_schedule(schedule, self.at(23, 23, 59)))
        self.assertFalse(in_schedule(schedule, self.at(24, 0)))


class PolicyTests(unittest.TestCase):
    def test_sites_expand_catalog_and_skip_inactive(self):
        off_hours = {"days": [2], "start": "18:00", "end": "20:00"}
        policy = site_policy([
            stored(SiteRuleModel, categories=["videos"], domains=["youtube.com", "ejemplo.com"], source="192.168.20.0/24"),
            stored(SiteRuleModel, "r2", domains=["a.com"], enabled=False),
            stored(SiteRuleModel, "r3", domains=["b.com"], expires_at=NOW - timedelta(seconds=1)),
            stored(SiteRuleModel, "r4", domains=["c.com"], schedule=off_hours),
        ], {}, set(), NOW)
        self.assertEqual(len(policy["rules"]), 1)
        self.assertEqual(policy["rules"][0]["sources"], ["192.168.20.0/24"])
        domains = policy["rules"][0]["domains"]
        self.assertEqual(domains["googlevideo.com"], "YouTube")
        self.assertEqual(domains["youtube.com"], "YouTube")
        self.assertEqual(domains["ejemplo.com"], "ejemplo.com")

    def test_groups_expand_and_never_become_everyone(self):
        groups = {"g1": {"members": ["192.168.1.10/32", "192.168.20.11/32"]}, "g2": {"members": []}}
        rule = stored(RuleModel, source_group="g1", destination="1.1.1.1")
        self.assertEqual(
            [item["source"] for item in network_policy([rule], groups, set(), NOW)["rules"]], groups["g1"]["members"]
        )
        for missing in ("g2", "borrado"):
            rule = stored(RuleModel, source_group=missing, destination="1.1.1.1")
            self.assertEqual(network_policy([rule], groups, set(), NOW)["rules"], [])
            rule = stored(SiteRuleModel, source_group=missing, domains=["a.com"])
            self.assertEqual(site_policy([rule], groups, set(), NOW)["rules"][0]["sources"], [])

    def test_protections(self):
        self.assertEqual(site_policy([], {}, set(), NOW)["lists"], [])
        active = site_policy([], {}, {"threats"}, NOW)
        self.assertEqual([item["id"] for item in active["lists"]], ["threats"])
        self.assertNotEqual(active["version"], site_policy([], {}, set(), NOW)["version"])
        self.assertEqual(network_policy([], {}, {"threats"}, NOW)["rules"], [])
        blocked = {(rule["protocol"], *rule["ports"]) for rule in network_policy([], {}, {"vpn"}, NOW)["rules"]}
        self.assertIn(("gre",), blocked)
        self.assertTrue(any(51820 in rule for rule in blocked))

    def test_state_requires_the_current_version(self):
        rule = stored(SiteRuleModel, domains=["a.com"])
        policy = {"version": "v2"}
        service = {"checked_at": NOW, "version": "v2"}
        self.assertEqual(rule_state(rule, None, policy, NOW), "unknown")
        self.assertEqual(rule_state(rule, {**service, "version": "v1"}, policy, NOW), "pending")
        self.assertEqual(rule_state(rule, {**service, "error": "sin switch"}, policy, NOW), "pending")
        self.assertEqual(rule_state(rule, service, policy, NOW), "applied")
        self.assertEqual(rule_state({**rule, "enabled": False}, service, policy, NOW), "disabled")
        self.assertEqual(rule_phase({**rule, "schedule": {"days": [0], "start": "08:00", "end": "09:00"}}, NOW), "scheduled")

    def test_the_sensor_receives_active_exceptions(self):
        allow = stored(RuleModel, action="allow", destination="203.0.113.10")
        block = stored(RuleModel, destination="1.1.1.1")
        off = {**allow, "enabled": False}
        policy = sensor_policy([allow, block, off], {}, {"vpn"}, NOW)
        self.assertEqual([rule["destination"] for rule in policy["allow"]], ["203.0.113.10/32"])
        self.assertIn({"protocol": "gre", "ports": []}, policy["vpn"])
        self.assertEqual(sensor_policy([allow], {}, set(), NOW)["vpn"], [])

    def test_a_change_only_leaves_its_own_rule_pending(self):
        rule = stored(SiteRuleModel, domains=["x.com"])
        policy = {"version": "v2"}
        applied_at = NOW - timedelta(seconds=3)
        service = {"checked_at": NOW, "version": "v1", "applied_at": applied_at}
        before, after = applied_at - timedelta(hours=1), applied_at + timedelta(seconds=1)

        def state(changed_at, rule=rule, **values):
            return rule_state(rule, {**service, **values}, policy, NOW, changed_at)

        self.assertEqual(state(after), "pending")
        self.assertEqual(state(before), "applied")
        self.assertEqual(state(before, {**rule, "enabled": False}), "disabled")
        # MongoDB devuelve las fechas sin zona horaria.
        self.assertEqual(state(before.replace(tzinfo=None), applied_at=applied_at.replace(tzinfo=None)), "applied")
        # Una falla o un reinicio del servicio sí afecta a todas.
        self.assertEqual(state(before, error="sin switch"), "pending")
        self.assertEqual(state(before, version=""), "pending")
        # Empieza su horario y el servicio todavía no lo confirma.
        starting = {**rule, "schedule": {"days": [2], "start": "10:00", "end": "11:00"}}
        self.assertEqual(state(before, starting), "pending")


if __name__ == "__main__":
    unittest.main()
