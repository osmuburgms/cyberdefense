import hmac
import ipaddress
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from ryu.app.wsgi import ControllerBase, WSGIApplication, route
from ryu.base import app_manager
from ryu.controller import dpset, ofp_event
from ryu.controller.handler import DEAD_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib import hub
from ryu.ofproto import ofproto_v1_3
from webob import Response


MITIGATION_COOKIE = 0x4359444546450001
MITIGATION_TABLE = 0
MITIGATION_PRIORITY = 100
MITIGATION_TIMEOUT_SECONDS = 3


@dataclass
class MitigationConfirmation:
    source: str
    barrier_xid: int
    stats_xid: int
    expect_present: bool = True
    barrier_received: hub.Event = field(default_factory=hub.Event)
    stats_received: hub.Event = field(default_factory=hub.Event)
    flow_found: bool = False
    matched: bool = False
    error: str | None = None

    def fail(self, reason):
        self.error = reason
        self.barrier_received.set()
        self.stats_received.set()


@dataclass
class FlowListConfirmation:
    stats_xid: int
    event: hub.Event = field(default_factory=hub.Event)
    sources: set[str] = field(default_factory=set)
    error: str | None = None


def load_engine_key():
    key = os.environ.get("IPS_API_KEY", "").strip()
    key_file = os.environ.get("IPS_API_KEY_FILE")
    if not key and key_file:
        key = Path(key_file).read_text(encoding="utf-8").strip()
    if not key and os.environ.get("IPS_DEPLOYMENT") == "container":
        raise RuntimeError("Configura IPS_API_KEY o IPS_API_KEY_FILE para iniciar Ryu")
    return key.encode("utf-8")


class IPSController(ControllerBase):
    def __init__(self, req, link, data, **config):
        super(IPSController, self).__init__(req, link, data, **config)
        self.my_app_ins = data['my_app']

    @route('health', '/health', methods=['GET'])
    def health(self, req, **kwargs):
        return Response(json_body={"status": "ok"})

    @route('ips', '/ips/block', methods=['POST'])
    def block_ip(self, req, **kwargs):
        key = self.my_app_ins.engine_key
        provided = req.headers.get("X-API-Key", "").encode("utf-8")
        if key and not hmac.compare_digest(key, provided):
            return Response(status=401, json_body={"error": "Clave de motor inválida"})

        source, error = self._source_ip(req)
        if error:
            return error

        status, result = self.my_app_ins.apply_mitigation(source)
        return Response(status=status, json_body=result)

    @route('ips', '/ips/unblock', methods=['POST'])
    def unblock_ip(self, req, **kwargs):
        key = self.my_app_ins.engine_key
        provided = req.headers.get("X-API-Key", "").encode("utf-8")
        if key and not hmac.compare_digest(key, provided):
            return Response(status=401, json_body={"error": "Clave de motor inválida"})

        source, error = self._source_ip(req)
        if error:
            return error

        status, result = self.my_app_ins.remove_mitigation(source)
        return Response(status=status, json_body=result)

    @route('ips', '/ips/blocked', methods=['GET'])
    def blocked_ips(self, req, **kwargs):
        key = self.my_app_ins.engine_key
        provided = req.headers.get("X-API-Key", "").encode("utf-8")
        if key and not hmac.compare_digest(key, provided):
            return Response(status=401, json_body={"error": "Clave de motor inválida"})

        status, result = self.my_app_ins.list_mitigations()
        return Response(status=status, json_body=result)

    @staticmethod
    def _source_ip(req):
        try:
            body = json.loads(req.body)
            ip = body.get("ip") if isinstance(body, dict) else None
            if not isinstance(ip, str):
                raise ValueError
            return str(ipaddress.IPv4Address(ip)), None
        except (ValueError, json.JSONDecodeError):
            return None, Response(status=400, json_body={"error": "Se requiere una dirección IPv4 válida"})


class IPSSDNController(app_manager.RyuApp):
    """Controlador IPS; OVS_NORMAL aplica el aprendizaje y las VLAN de acceso."""
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {
        'wsgi': WSGIApplication,
        'dpset': dpset.DPSet
    }

    def __init__(self, *args, **kwargs):
        super(IPSSDNController, self).__init__(*args, **kwargs)
        self.engine_key = load_engine_key()
        self.wsgi = kwargs['wsgi']
        self.dpset = kwargs['dpset']
        self.pending_mitigations = {}
        self.pending_flow_lists = {}
        self.wsgi.register(IPSController, {'my_app': self})

    @set_ev_cls(dpset.EventDP, dpset.DPSET_EV_DISPATCHER)
    def _event_dp_handler(self, ev):
        dp = ev.dp
        if ev.enter:
            print(f"✅ [SDN] Switch OVS conectado y registrado (DPID: {dp.id})")
            self.install_table_miss(dp)
        else:
            print(f"❌ [SDN] Switch OVS desconectado (DPID: {dp.id})")

    def install_table_miss(self, datapath):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        match = parser.OFPMatch()
        # El pipeline NORMAL de OVS respeta los tags de acceso y aprende por
        # VLAN. El aprendizaje manual/FLOOD del controlador podría mezclar L2.
        actions = [parser.OFPActionOutput(ofproto.OFPP_NORMAL)]
        datapath.send_msg(self._flow_mod(datapath, 0, match, actions))

    def _flow_mod(self, datapath, priority, match, actions, *, cookie=0):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        instructions = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        return parser.OFPFlowMod(
            datapath=datapath,
            cookie=cookie,
            table_id=MITIGATION_TABLE,
            priority=priority,
            match=match,
            instructions=instructions,
        )

    def apply_mitigation(self, source):
        switches = self.dpset.get_all()
        result = {"status": "unverified", "ip": source, "switches": []}
        if not switches:
            result["error"] = "No hay switches registrados"
            return 503, result

        try:
            with hub.Timeout(MITIGATION_TIMEOUT_SECONDS):
                for dpid, datapath in switches:
                    error = self._confirm_mitigation(datapath, source)
                    if error:
                        result["error"] = error
                        self.logger.warning("Mitigación sin confirmar para %s en %016x: %s", source, dpid, error)
                        return 502, result
                    result["switches"].append(f"{dpid:016x}")
        except hub.Timeout:
            result["error"] = "Venció el plazo de confirmación OpenFlow"
            self.logger.warning("Mitigación sin confirmar para %s: %s", source, result["error"])
            return 504, result

        result["status"] = "applied"
        self.logger.info("Mitigación DROP verificada para %s en %s", source, ", ".join(result["switches"]))
        return 200, result

    def remove_mitigation(self, source):
        switches = self.dpset.get_all()
        result = {"status": "unverified", "ip": source, "switches": []}
        if not switches:
            result["error"] = "No hay switches registrados"
            return 503, result

        try:
            with hub.Timeout(MITIGATION_TIMEOUT_SECONDS):
                for dpid, datapath in switches:
                    error = self._confirm_mitigation(datapath, source, install=False)
                    if error:
                        result["error"] = error
                        self.logger.warning("Desbloqueo sin confirmar para %s en %016x: %s", source, dpid, error)
                        return 502, result
                    result["switches"].append(f"{dpid:016x}")
        except hub.Timeout:
            result["error"] = "Venció el plazo de confirmación OpenFlow"
            self.logger.warning("Desbloqueo sin confirmar para %s: %s", source, result["error"])
            return 504, result

        result["status"] = "unblocked"
        self.logger.info("Regla DROP retirada para %s en %s", source, ", ".join(result["switches"]))
        return 200, result

    def list_mitigations(self):
        switches = self.dpset.get_all()
        if not switches:
            return 503, {"status": "unverified", "error": "No hay switches registrados", "blocked": []}

        blocked = {}
        try:
            with hub.Timeout(MITIGATION_TIMEOUT_SECONDS):
                for dpid, datapath in switches:
                    parser = datapath.ofproto_parser
                    request = parser.OFPFlowStatsRequest(
                        datapath,
                        table_id=MITIGATION_TABLE,
                        cookie=MITIGATION_COOKIE,
                        cookie_mask=0xFFFFFFFFFFFFFFFF,
                        match=parser.OFPMatch(),
                    )
                    datapath.set_xid(request)
                    confirmation = FlowListConfirmation(request.xid)
                    self.pending_flow_lists[(datapath, request.xid)] = confirmation
                    try:
                        if not datapath.send_msg(request):
                            return 503, {
                                "status": "unverified",
                                "error": "El switch se desconectó al consultar las reglas",
                                "blocked": [],
                            }
                        confirmation.event.wait()
                        if confirmation.error:
                            return 502, {
                                "status": "unverified",
                                "error": confirmation.error,
                                "blocked": [],
                            }
                        for source in confirmation.sources:
                            blocked.setdefault(source, set()).add(f"{dpid:016x}")
                    finally:
                        self.pending_flow_lists.pop((datapath, request.xid), None)
        except hub.Timeout:
            return 504, {
                "status": "unverified",
                "error": "Venció el plazo al consultar las reglas OpenFlow",
                "blocked": [],
            }

        return 200, {
            "status": "ok",
            "blocked": [
                {"ip": source, "switches": sorted(switch_ids)}
                for source, switch_ids in sorted(blocked.items())
            ],
        }

    def _confirm_mitigation(self, datapath, source, *, install=True):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        match = parser.OFPMatch(eth_type=0x0800, ipv4_src=source)
        if install:
            flow_mod = self._flow_mod(
                datapath, MITIGATION_PRIORITY, match, [], cookie=MITIGATION_COOKIE
            )
        else:
            flow_mod = parser.OFPFlowMod(
                datapath=datapath,
                cookie=MITIGATION_COOKIE,
                cookie_mask=0xFFFFFFFFFFFFFFFF,
                table_id=MITIGATION_TABLE,
                command=ofproto.OFPFC_DELETE_STRICT,
                idle_timeout=0,
                hard_timeout=0,
                priority=MITIGATION_PRIORITY,
                buffer_id=ofproto.OFP_NO_BUFFER,
                out_port=ofproto.OFPP_ANY,
                out_group=ofproto.OFPG_ANY,
                flags=0,
                match=match,
            )
        barrier = parser.OFPBarrierRequest(datapath)
        stats = parser.OFPFlowStatsRequest(
            datapath,
            table_id=MITIGATION_TABLE,
            cookie=MITIGATION_COOKIE,
            cookie_mask=0xFFFFFFFFFFFFFFFF,
            match=match,
        )
        messages = (flow_mod, barrier, stats)
        for message in messages:
            datapath.set_xid(message)
        confirmation = MitigationConfirmation(
            source,
            barrier.xid,
            stats.xid,
            expect_present=install,
        )
        for message in messages:
            self.pending_mitigations[(datapath, message.xid)] = confirmation

        try:
            if not datapath.send_msg(flow_mod) or not datapath.send_msg(barrier):
                return "El switch se desconectó al enviar la mitigación"
            # La barrera ordena la verificación después del FlowMod. Las
            # estadísticas comprueban que el switch realmente instaló el DROP.
            confirmation.barrier_received.wait()
            if confirmation.error:
                return confirmation.error
            if not datapath.send_msg(stats):
                return "El switch se desconectó al consultar la regla"
            confirmation.stats_received.wait()
            if confirmation.error:
                return confirmation.error
            if self.dpset.get(datapath.id) is not datapath:
                return "La conexión del switch cambió durante la verificación"
            if not confirmation.matched:
                return (
                    "El switch no reportó la regla DROP esperada"
                    if install else "La regla DROP de la IP sigue instalada"
                )
            return None
        finally:
            for message in messages:
                self.pending_mitigations.pop((datapath, message.xid), None)

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def _barrier_reply(self, ev):
        msg = ev.msg
        confirmation = self.pending_mitigations.get((msg.datapath, msg.xid))
        if confirmation and msg.xid == confirmation.barrier_xid:
            confirmation.barrier_received.set()

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply(self, ev):
        msg = ev.msg
        flow_list = self.pending_flow_lists.get((msg.datapath, msg.xid))
        if flow_list and msg.xid == flow_list.stats_xid:
            for flow in msg.body:
                source = self._mitigation_source(flow, msg.datapath)
                if source:
                    flow_list.sources.add(source)
            if not msg.flags & msg.datapath.ofproto.OFPMPF_REPLY_MORE:
                flow_list.event.set()
            return

        confirmation = self.pending_mitigations.get((msg.datapath, msg.xid))
        if not confirmation or msg.xid != confirmation.stats_xid:
            return
        confirmation.flow_found = confirmation.flow_found or any(
            self._mitigation_source(flow, msg.datapath) == confirmation.source
            for flow in msg.body
        )
        ofproto = msg.datapath.ofproto
        if not msg.flags & ofproto.OFPMPF_REPLY_MORE:
            confirmation.matched = confirmation.flow_found == confirmation.expect_present
            confirmation.stats_received.set()

    @staticmethod
    def _mitigation_source(flow, datapath):
        if (
            flow.cookie != MITIGATION_COOKIE
            or flow.table_id != MITIGATION_TABLE
            or flow.priority != MITIGATION_PRIORITY
        ):
            return None
        match = dict(flow.match.items())
        if set(match) != {"eth_type", "ipv4_src"} or match.get("eth_type") != 0x0800:
            return None
        if not all(
            instruction.type == datapath.ofproto.OFPIT_APPLY_ACTIONS
            and not instruction.actions
            for instruction in flow.instructions
        ):
            return None
        try:
            return str(ipaddress.IPv4Address(match["ipv4_src"]))
        except ipaddress.AddressValueError:
            return None

    @set_ev_cls(ofp_event.EventOFPErrorMsg, MAIN_DISPATCHER)
    def _openflow_error(self, ev):
        msg = ev.msg
        flow_list = self.pending_flow_lists.get((msg.datapath, msg.xid))
        if flow_list:
            flow_list.error = f"El switch rechazó la consulta OpenFlow (tipo {msg.type}, código {msg.code})"
            flow_list.event.set()
            return

        confirmation = self.pending_mitigations.get((msg.datapath, msg.xid))
        if confirmation:
            confirmation.fail(f"El switch rechazó la operación OpenFlow (tipo {msg.type}, código {msg.code})")

    @set_ev_cls(ofp_event.EventOFPStateChange, DEAD_DISPATCHER)
    def _switch_disconnected(self, ev):
        for (datapath, xid), flow_list in self.pending_flow_lists.items():
            if datapath is ev.datapath:
                flow_list.error = "El switch se desconectó durante la consulta"
                flow_list.event.set()
        for (datapath, xid), confirmation in self.pending_mitigations.items():
            if datapath is ev.datapath and xid == confirmation.barrier_xid:
                confirmation.fail("El switch se desconectó durante la verificación")

