#!/usr/bin/env python3
import threading
import unittest
from logging import getLogger
from types import SimpleNamespace
from unittest.mock import patch

import ryu_ips_controller as controller


class FakeMessage:
    def __init__(self, kind, args, kwargs):
        self.kind = kind
        self.args = args
        self.kwargs = kwargs
        self.xid = 0


class FakeMatch:
    def __init__(self, fields):
        self.fields = fields

    def items(self):
        return self.fields.items()


class FakeParser:
    @staticmethod
    def OFPMatch(**fields):
        return FakeMatch(fields)

    @staticmethod
    def OFPFlowMod(*args, **kwargs):
        return FakeMessage("flow_mod", args, kwargs)

    @staticmethod
    def OFPBarrierRequest(*args, **kwargs):
        return FakeMessage("barrier", args, kwargs)

    @staticmethod
    def OFPFlowStatsRequest(*args, **kwargs):
        return FakeMessage("stats", args, kwargs)


class FakeDatapath:
    id = 1

    class Ofproto:
        OFPFC_DELETE_STRICT = 4
        OFP_NO_BUFFER = 0xFFFFFFFF
        OFPP_ANY = 0xFFFFFFFF
        OFPG_ANY = 0xFFFFFFFF
        OFPIT_APPLY_ACTIONS = 4
        OFPMPF_REPLY_MORE = 1

    ofproto = Ofproto()
    ofproto_parser = FakeParser()

    def __init__(self, app, sources):
        self.app = app
        self.sources = set(sources)
        self.next_xid = 1

    def set_xid(self, message):
        message.xid = self.next_xid
        self.next_xid += 1

    def send_msg(self, message):
        if message.kind == "flow_mod":
            values = message.kwargs
            self.assert_delete_scope(values)
            source = values["match"].fields["ipv4_src"]
            if values["command"] == self.ofproto.OFPFC_DELETE_STRICT:
                self.sources.discard(source)
        elif message.kind == "barrier":
            self.app._barrier_reply(SimpleNamespace(
                msg=SimpleNamespace(datapath=self, xid=message.xid)
            ))
        elif message.kind == "stats":
            match = message.kwargs["match"].fields
            requested_source = match.get("ipv4_src")
            sources = self.sources if requested_source is None else self.sources & {requested_source}
            body = [
                SimpleNamespace(
                    cookie=controller.MITIGATION_COOKIE,
                    table_id=controller.MITIGATION_TABLE,
                    priority=controller.MITIGATION_PRIORITY,
                    match=FakeMatch({"eth_type": 0x0800, "ipv4_src": source}),
                    instructions=[],
                )
                for source in sources
            ]
            self.app._flow_stats_reply(SimpleNamespace(msg=SimpleNamespace(
                datapath=self,
                xid=message.xid,
                body=body,
                flags=0,
            )))
        return True

    @staticmethod
    def assert_delete_scope(values):
        if "command" in values:
            assert values["cookie"] == controller.MITIGATION_COOKIE
            assert values["cookie_mask"] == 0xFFFFFFFFFFFFFFFF
            assert values["table_id"] == controller.MITIGATION_TABLE
            assert values["priority"] == controller.MITIGATION_PRIORITY


class FakeDatapathSet:
    def __init__(self, datapath):
        self.datapath = datapath

    def get_all(self):
        return [(self.datapath.id, self.datapath)]

    def get(self, datapath_id):
        return self.datapath if datapath_id == self.datapath.id else None


class FakeTimeout(Exception):
    def __init__(self, _seconds):
        pass

    def __enter__(self):
        return self

    def __exit__(self, _kind, _value, _traceback):
        return False


class SelectiveMitigationTests(unittest.TestCase):
    def setUp(self):
        self.app = object.__new__(controller.IPSSDNController)
        self.app.pending_mitigations = {}
        self.app.pending_flow_lists = {}
        self.app.logger = getLogger("test-ryu-ips-controller")
        self.datapath = FakeDatapath(self.app, {"192.168.1.50", "192.168.1.10"})
        self.app.dpset = FakeDatapathSet(self.datapath)
        self.stack = (
            patch.object(controller.hub, "Event", threading.Event),
            patch.object(controller.hub, "Timeout", FakeTimeout),
        )
        for patcher in self.stack:
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_unblock_removes_only_the_selected_source_and_reports_remaining_rules(self):
        status, result = self.app.remove_mitigation("192.168.1.50")

        self.assertEqual(status, 200)
        self.assertEqual(result["status"], "unblocked")
        self.assertEqual(self.datapath.sources, {"192.168.1.10"})

        status, result = self.app.list_mitigations()

        self.assertEqual(status, 200)
        self.assertEqual(result["blocked"], [
            {"ip": "192.168.1.10", "switches": ["0000000000000001"]},
        ])


if __name__ == "__main__":
    unittest.main()
